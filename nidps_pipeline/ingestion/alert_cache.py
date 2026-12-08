"""Thread-safe bounded LRU + TTL cache correlating Suricata alerts/drops by flow_id."""
from __future__ import annotations

import threading
import time
from collections import OrderedDict
from typing import Any, Callable, Dict, Optional, Tuple


class FlowAlertCache:
    """
    Bounded LRU + TTL cache keyed by `flow_id`.

    Suricata emits `alert`/`drop` events immediately on packet match, whereas `flow`
    records arrive when the flow closes. This cache holds the highest-precedence
    Suricata verdict per `flow_id` until the matching `flow` record reaches Layer 3.
    """

    def __init__(
        self,
        ttl_s: float = 120.0,
        maxsize: int = 50_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if ttl_s <= 0 or maxsize <= 0:
            raise ValueError("ttl_s and maxsize must be positive.")
        self.ttl_s = float(ttl_s)
        self.maxsize = int(maxsize)
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: "OrderedDict[Any, Tuple[float, Dict[str, Any]]]" = OrderedDict()
        self._hits = 0
        self._misses = 0
        self._evictions = 0

    @staticmethod
    def _is_higher_precedence(candidate: Dict[str, Any], existing: Dict[str, Any]) -> bool:
        cand_drop = str(candidate.get("action", "")).upper() == "DROP"
        exist_drop = str(existing.get("action", "")).upper() == "DROP"
        if cand_drop != exist_drop:
            return cand_drop
        cand_sev = int(candidate.get("severity", 3) or 3)
        exist_sev = int(existing.get("severity", 3) or 3)
        return cand_sev < exist_sev

    def _prune_unlocked(self, now: float) -> int:
        removed = 0
        expired_keys = [k for k, (exp, _) in self._entries.items() if exp <= now]
        for k in expired_keys:
            del self._entries[k]
            removed += 1
        while len(self._entries) > self.maxsize:
            self._entries.popitem(last=False)
            self._evictions += 1
            removed += 1
        return removed

    def put(self, alert_dict: Dict[str, Any]) -> None:
        """Store or upgrade the alert/drop entry for `alert_dict['flow_id']`."""
        flow_id = alert_dict.get("flow_id")
        if flow_id is None:
            return
        now = self._clock()
        expires_at = now + self.ttl_s
        with self._lock:
            self._prune_unlocked(now)
            if flow_id in self._entries:
                _, existing = self._entries[flow_id]
                chosen = alert_dict if self._is_higher_precedence(alert_dict, existing) else existing
                self._entries[flow_id] = (expires_at, dict(chosen))
                self._entries.move_to_end(flow_id)
            else:
                self._entries[flow_id] = (expires_at, dict(alert_dict))
                if len(self._entries) > self.maxsize:
                    self._entries.popitem(last=False)
                    self._evictions += 1

    def get(self, flow_id: Any) -> Optional[Dict[str, Any]]:
        """Peek at a non-expired alert for `flow_id` without removing it."""
        if flow_id is None:
            return None
        now = self._clock()
        with self._lock:
            item = self._entries.get(flow_id)
            if item is None:
                self._misses += 1
                return None
            exp, payload = item
            if exp <= now:
                del self._entries[flow_id]
                self._misses += 1
                return None
            self._entries.move_to_end(flow_id)
            self._hits += 1
            return dict(payload)

    def pop(self, flow_id: Any) -> Optional[Dict[str, Any]]:
        """Retrieve and remove a non-expired alert for `flow_id`."""
        if flow_id is None:
            return None
        now = self._clock()
        with self._lock:
            item = self._entries.pop(flow_id, None)
            if item is None:
                self._misses += 1
                return None
            exp, payload = item
            if exp <= now:
                self._misses += 1
                return None
            self._hits += 1
            return dict(payload)

    def prune_expired(self) -> int:
        """Evict all expired entries and return the number removed."""
        with self._lock:
            return self._prune_unlocked(self._clock())

    def stats(self) -> Dict[str, int]:
        with self._lock:
            return {
                "size": len(self._entries),
                "maxsize": self.maxsize,
                "hits": self._hits,
                "misses": self._misses,
                "evictions": self._evictions,
            }
