"""
Enterprise-grade Stream Broker (Redis Streams + API-compatible MemoryStreamBroker fallback).
"""
from __future__ import annotations

import json
import logging
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any, Deque, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

import redis
from redis.exceptions import RedisError, ResponseError

from .config import IngestionConfig

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class StreamMessage:
    """Normalized message envelope returned by `StreamBroker.read_batch()`."""

    message_id: str
    stream: str
    payload: Dict[str, Any]


class StreamBroker:
    """Abstract interface for Layer 2 stream brokers."""

    backend_name: str = "base"

    def publish(self, stream: str, payload: Dict[str, Any]) -> str:
        raise NotImplementedError

    def ensure_group(self, stream: str, group: str) -> None:
        raise NotImplementedError

    def read_batch(
        self,
        stream: str,
        group: str,
        consumer: str,
        count: int = 64,
        block_ms: int = 25,
    ) -> List[StreamMessage]:
        raise NotImplementedError

    def ack(self, stream: str, group: str, message_ids: List[str]) -> int:
        raise NotImplementedError

    def publish_pubsub(self, channel: str, payload: Dict[str, Any]) -> int:
        raise NotImplementedError

    def health(self) -> Dict[str, Any]:
        raise NotImplementedError

    def close(self) -> None:
        pass


class RedisStreamBroker(StreamBroker):
    """Production Redis Streams broker (`XADD`, `XGROUP CREATE`, `XREADGROUP`, `XACK`)."""

    backend_name = "redis"

    def __init__(
        self,
        config: IngestionConfig,
        redis_client: Optional[Any] = None,
    ) -> None:
        self.config = config
        if redis_client is not None:
            self.client = redis_client
        else:
            connection_options = {
                "decode_responses": True,
                "socket_connect_timeout": 1.5,
                "socket_timeout": 2.5,
                "health_check_interval": 30,
            }
            if urlsplit(config.redis_url).scheme == "rediss":
                connection_options.update({
                    "ssl_check_hostname": True,
                    "ssl_cert_reqs": "required",
                })
            self.client = redis.Redis.from_url(
                config.redis_url,
                **connection_options,
            )

    def publish(self, stream: str, payload: Dict[str, Any]) -> str:
        serialized = json.dumps(payload, separators=(",", ":"), default=str)
        msg_id = self.client.xadd(
            stream,
            {"data": serialized},
            maxlen=self.config.stream_maxlen,
            approximate=True,
        )
        return msg_id.decode("utf-8") if isinstance(msg_id, bytes) else str(msg_id)

    def ensure_group(self, stream: str, group: str) -> None:
        try:
            self.client.xgroup_create(stream, group, id="0", mkstream=True)
        except ResponseError as exc:
            if "BUSYGROUP" not in str(exc):
                raise

    def read_batch(
        self,
        stream: str,
        group: str,
        consumer: str,
        count: int = 64,
        block_ms: int = 25,
    ) -> List[StreamMessage]:
        self.ensure_group(stream, group)
        raw = self.client.xreadgroup(
            groupname=group,
            consumername=consumer,
            streams={stream: ">"},
            count=count,
            block=block_ms if block_ms and block_ms > 0 else None,
        )
        messages: List[StreamMessage] = []
        if not raw:
            return messages

        for stream_key, entries in raw:
            stream_name = stream_key.decode("utf-8") if isinstance(stream_key, bytes) else str(stream_key)
            for raw_id, fields in entries:
                msg_id = raw_id.decode("utf-8") if isinstance(raw_id, bytes) else str(raw_id)
                raw_data = fields.get("data") if "data" in fields else fields.get(b"data")
                if isinstance(raw_data, bytes):
                    raw_data = raw_data.decode("utf-8")
                payload = json.loads(raw_data) if raw_data else {}
                messages.append(StreamMessage(message_id=msg_id, stream=stream_name, payload=payload))
        return messages

    def ack(self, stream: str, group: str, message_ids: List[str]) -> int:
        if not message_ids:
            return 0
        return int(self.client.xack(stream, group, *message_ids))

    def publish_pubsub(self, channel: str, payload: Dict[str, Any]) -> int:
        serialized = json.dumps(payload, separators=(",", ":"), default=str)
        return int(self.client.publish(channel, serialized))

    def health(self) -> Dict[str, Any]:
        ok = bool(self.client.ping())
        persistence: Dict[str, Any] = {}
        persistence_error: Optional[str] = None
        try:
            persistence_info = self.client.info(section="persistence")
            if isinstance(persistence_info, dict):
                persistence = persistence_info
        except RedisError as exc:
            persistence_error = f"{type(exc).__name__}: {exc}"
        return {
            "backend": self.backend_name,
            "connected": ok,
            "flow_stream_len": int(self.client.xlen(self.config.flow_stream)),
            "alert_stream_len": int(self.client.xlen(self.config.alert_stream)),
            "aof_enabled": str(persistence.get("aof_enabled", "")).lower() in {"1", "true"},
            "aof_last_write_status": persistence.get("aof_last_write_status"),
            "persistence_error": persistence_error,
        }

    def close(self) -> None:
        close_fn = getattr(self.client, "close", None)
        if callable(close_fn):
            close_fn()


class MemoryStreamBroker(StreamBroker):
    """
    Bounded in-memory stream broker implementing the exact `RedisStreamBroker` contract.
    Used when `backend='memory'` or as a graceful fallback in `backend='auto'`.
    """

    backend_name = "memory"

    def __init__(self, config: IngestionConfig, fallback_reason: Optional[str] = None) -> None:
        self.config = config
        self.fallback_reason = fallback_reason
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._streams: Dict[str, Deque[StreamMessage]] = {}
        self._pending: Dict[Tuple[str, str], Dict[str, StreamMessage]] = defaultdict(dict)
        self._pubsub_subscribers: Dict[str, List[Deque[Dict[str, Any]]]] = defaultdict(list)
        self._seq = 0

    def _get_deque(self, stream: str) -> Deque[StreamMessage]:
        if stream not in self._streams:
            self._streams[stream] = deque(maxlen=self.config.stream_maxlen)
        return self._streams[stream]

    def publish(self, stream: str, payload: Dict[str, Any]) -> str:
        with self._cond:
            self._seq += 1
            msg_id = f"{int(time.time() * 1000)}-{self._seq}"
            self._get_deque(stream).append(
                StreamMessage(message_id=msg_id, stream=stream, payload=dict(payload))
            )
            self._cond.notify_all()
            return msg_id

    def ensure_group(self, stream: str, group: str) -> None:
        with self._lock:
            self._get_deque(stream)
            _ = self._pending[(stream, group)]

    def read_batch(
        self,
        stream: str,
        group: str,
        consumer: str,
        count: int = 64,
        block_ms: int = 25,
    ) -> List[StreamMessage]:
        deadline = time.monotonic() + (max(0, block_ms) / 1000.0)
        with self._cond:
            q = self._get_deque(stream)
            while not q:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return []
                self._cond.wait(timeout=remaining)
            batch: List[StreamMessage] = []
            pending_map = self._pending[(stream, group)]
            while q and len(batch) < count:
                msg = q.popleft()
                pending_map[msg.message_id] = msg
                batch.append(msg)
            return batch

    def ack(self, stream: str, group: str, message_ids: List[str]) -> int:
        if not message_ids:
            return 0
        with self._lock:
            pending_map = self._pending[(stream, group)]
            acked = 0
            for mid in message_ids:
                if pending_map.pop(mid, None) is not None:
                    acked += 1
            return acked

    def publish_pubsub(self, channel: str, payload: Dict[str, Any]) -> int:
        with self._lock:
            subs = self._pubsub_subscribers.get(channel, [])
            for sub_q in subs:
                sub_q.append(dict(payload))
            return len(subs)

    def health(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "backend": self.backend_name,
                "connected": True,
                "fallback_reason": self.fallback_reason,
                "flow_stream_len": len(self._streams.get(self.config.flow_stream, ())),
                "alert_stream_len": len(self._streams.get(self.config.alert_stream, ())),
            }


def create_broker(config: Optional[IngestionConfig] = None) -> StreamBroker:
    """
    Create a Layer 2 `StreamBroker`:
      - `backend='redis'`: requires a reachable Redis server (raises ConnectionError if down).
      - `backend='memory'`: returns `MemoryStreamBroker`.
      - `backend='auto'`: uses `RedisStreamBroker` if reachable, else falls back cleanly.
    """
    cfg = config or IngestionConfig()
    if cfg.backend == "memory":
        return MemoryStreamBroker(cfg)

    redis_broker = RedisStreamBroker(cfg)
    try:
        redis_broker.health()
        return redis_broker
    except (RedisError, OSError) as exc:
        redis_broker.close()
        if cfg.backend == "redis":
            endpoint = urlsplit(cfg.redis_url)
            host = endpoint.hostname or "configured Redis endpoint"
            port = endpoint.port
            address = f"{host}:{port}" if port is not None else host
            raise ConnectionError(
                f"Redis backend required but unreachable at {address} ({type(exc).__name__})."
            ) from exc
        logger.warning("Redis unreachable (%s); falling back to MemoryStreamBroker.", exc)
        return MemoryStreamBroker(cfg, fallback_reason=str(exc))
