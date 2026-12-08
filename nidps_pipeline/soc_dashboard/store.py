"""Thread-safe SQLite (WAL) SIEM Store for Layer 6."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shlex
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from uuid import uuid4


class SIEMStore:
    """Persistent SQLite store for fused decisions, TreeSHAP bundles, IPS rules, and analyst feedback."""

    def __init__(self, db_path: Path, log_retention_days: int = 30) -> None:
        if not 1 <= int(log_retention_days) <= 3650:
            raise ValueError("log_retention_days must be between 1 and 3650.")
        self.db_path = Path(db_path)
        self.log_retention_days = int(log_retention_days)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._last_cleanup_at = 0.0
        self._last_integrity_check_at = 0.0
        self._integrity_result = "not_checked"
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        self.prune_expired_logs(force=True)

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS decisions (
                    decision_id TEXT PRIMARY KEY,
                    flow_id INTEGER,
                    timestamp TEXT,
                    src_ip TEXT,
                    dst_ip TEXT,
                    src_port INTEGER,
                    dst_port INTEGER,
                    proto TEXT,
                    final_verdict TEXT,
                    severity TEXT,
                    risk_score REAL,
                    canonical_attack_class TEXT,
                    recommended_action TEXT,
                    conflict_resolved INTEGER,
                    occurrence_count INTEGER,
                    fusion_ms REAL,
                    payload_json TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_decisions_created ON decisions(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_decisions_sev ON decisions(severity);
                CREATE INDEX IF NOT EXISTS idx_decisions_verdict ON decisions(final_verdict);

                CREATE TABLE IF NOT EXISTS xai_bundles (
                    decision_id TEXT PRIMARY KEY,
                    flow_id INTEGER,
                    xai_ms REAL,
                    bundle_json TEXT NOT NULL,
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS enforced_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    decision_id TEXT NOT NULL,
                    sid INTEGER NOT NULL,
                    src_ip TEXT NOT NULL,
                    rule_text TEXT NOT NULL,
                    platform TEXT NOT NULL,
                    status TEXT NOT NULL,
                    approved_by_role TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_rules_status ON enforced_rules(status);

                CREATE TABLE IF NOT EXISTS analyst_feedback (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    decision_id TEXT NOT NULL,
                    flow_id INTEGER,
                    label TEXT NOT NULL,
                    analyst_role TEXT NOT NULL,
                    notes TEXT,
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS event_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at REAL NOT NULL,
                    category TEXT NOT NULL,
                    level TEXT NOT NULL,
                    source TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    flow_id TEXT,
                    message TEXT NOT NULL,
                    details_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_event_logs_created ON event_logs(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_event_logs_category ON event_logs(category, created_at DESC);

                CREATE TABLE IF NOT EXISTS auth_sessions (
                    session_hash TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    authenticated INTEGER NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_auth_sessions_expiry ON auth_sessions(expires_at);
                """
            )
            self._conn.commit()

    def prune_expired_logs(self, force: bool = False) -> None:
        now = time.time()
        if not force and now - self._last_cleanup_at < 3600:
            return
        cutoff = now - self.log_retention_days * 24 * 60 * 60
        with self._lock:
            self._conn.execute(
                "DELETE FROM xai_bundles WHERE created_at < ? OR decision_id IN "
                "(SELECT decision_id FROM decisions WHERE created_at < ?)",
                (cutoff, cutoff),
            )
            self._conn.execute("DELETE FROM decisions WHERE created_at < ?", (cutoff,))
            self._conn.execute("DELETE FROM event_logs WHERE created_at < ?", (cutoff,))
            self._conn.commit()
            self._last_cleanup_at = now

    @staticmethod
    def _auth_session_hash(session_token: str) -> str:
        return hashlib.sha256(session_token.encode("utf-8")).hexdigest()

    def load_auth_session(self, session_token: str) -> Optional[Dict[str, Any]]:
        session_hash = self._auth_session_hash(session_token)
        now = time.time()
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json, expires_at FROM auth_sessions WHERE session_hash = ?",
                (session_hash,),
            ).fetchone()
            if row is None:
                return None
            if float(row["expires_at"]) <= now:
                self._conn.execute(
                    "DELETE FROM auth_sessions WHERE session_hash = ?",
                    (session_hash,),
                )
                self._conn.commit()
                return None
            payload = json.loads(row["payload_json"])
            if not isinstance(payload, dict):
                raise ValueError("Stored authentication session is not an object.")
            return payload

    def save_auth_session(
        self,
        session_token: str,
        payload: Dict[str, Any],
        expires_at: float,
    ) -> None:
        now = time.time()
        session_hash = self._auth_session_hash(session_token)
        serialized = json.dumps(payload, separators=(",", ":"), ensure_ascii=True)
        authenticated = int(isinstance(payload.get("user"), dict))
        with self._lock:
            self._conn.execute(
                "DELETE FROM auth_sessions WHERE expires_at <= ?",
                (now,),
            )
            self._conn.execute(
                """
                INSERT OR REPLACE INTO auth_sessions (
                    session_hash, payload_json, authenticated, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (session_hash, serialized, authenticated, now, expires_at),
            )
            self._conn.commit()

    def delete_auth_session(self, session_token: str) -> None:
        session_hash = self._auth_session_hash(session_token)
        with self._lock:
            self._conn.execute(
                "DELETE FROM auth_sessions WHERE session_hash = ?",
                (session_hash,),
            )
            self._conn.commit()

    def count_authenticated_sessions(self) -> int:
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload_json FROM auth_sessions "
                "WHERE authenticated = 1 AND expires_at > ?",
                (time.time(),),
            ).fetchall()
        valid_roles = {"tier1", "tier2", "tier3"}
        total = 0
        for row in rows:
            payload = json.loads(row["payload_json"])
            if not isinstance(payload, dict):
                raise ValueError("Stored authentication session is not an object.")
            user = payload.get("user")
            if isinstance(user, dict) and user.get("role") in valid_roles:
                total += 1
        return total

    def database_integrity(self) -> str:
        now = time.monotonic()
        with self._lock:
            if now - self._last_integrity_check_at < 300:
                return self._integrity_result
            row = self._conn.execute("PRAGMA quick_check").fetchone()
            self._integrity_result = str(row[0]) if row else "unknown"
            self._last_integrity_check_at = now
            return self._integrity_result

    def create_backup(self, destination: Path) -> Path:
        """Create and verify an atomic SQLite snapshot, including WAL-backed data."""
        target = Path(destination)
        if target.resolve() == self.db_path.resolve():
            raise ValueError("Backup destination must differ from the live database.")
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_name(f".{target.name}.{uuid4().hex}.tmp")
        try:
            backup = sqlite3.connect(str(temporary))
            try:
                with self._lock:
                    self._conn.backup(backup)
            finally:
                backup.close()

            verification = sqlite3.connect(str(temporary))
            try:
                row = verification.execute("PRAGMA quick_check").fetchone()
            finally:
                verification.close()
            if not row or str(row[0]).lower() != "ok":
                raise sqlite3.DatabaseError("SQLite backup failed its quick_check.")
            os.replace(temporary, target)
            return target
        finally:
            if temporary.exists():
                temporary.unlink()

    def _insert_event_log_locked(
        self,
        created_at: float,
        category: str,
        level: str,
        source: str,
        event_type: str,
        message: str,
        flow_id: Optional[str],
        details: Any,
    ) -> int:
        cur = self._conn.execute(
            """
            INSERT INTO event_logs (
                created_at, category, level, source, event_type, flow_id, message, details_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                created_at,
                category,
                level,
                source,
                event_type,
                flow_id,
                message,
                json.dumps(details, default=str),
            ),
        )
        return int(cur.lastrowid)

    def save_system_log(
        self,
        level: str,
        source: str,
        event_type: str,
        message: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> int:
        self.prune_expired_logs()
        now = time.time()
        with self._lock:
            log_id = self._insert_event_log_locked(
                now,
                "system",
                level.upper(),
                source,
                event_type,
                message,
                None,
                details or {},
            )
            self._conn.commit()
        return log_id

    def save_network_event_logs(self, lines: List[str]) -> int:
        if not lines:
            return 0
        self.prune_expired_logs()
        now = time.time()
        saved = 0
        with self._lock:
            for line in lines:
                raw_line = line.strip()
                if not raw_line:
                    continue
                try:
                    event = json.loads(raw_line)
                    if not isinstance(event, dict):
                        event = {"value": event}
                except json.JSONDecodeError:
                    event = {"raw_line": raw_line}
                event_type = str(event.get("event_type") or "unparsed")
                alert = event.get("alert") if isinstance(event.get("alert"), dict) else {}
                message = str(alert.get("signature") or f"Suricata {event_type} event")
                level = "WARNING" if event_type in {"alert", "drop"} else "INFO"
                self._insert_event_log_locked(
                    now,
                    "network",
                    level,
                    "suricata_eve",
                    event_type,
                    message,
                    str(event.get("flow_id")) if event.get("flow_id") is not None else None,
                    event,
                )
                saved += 1
            self._conn.commit()
        return saved

    def save_decision(self, decision: Dict[str, Any]) -> None:
        self.prune_expired_logs()
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO decisions (
                    decision_id, flow_id, timestamp, src_ip, dst_ip, src_port, dst_port,
                    proto, final_verdict, severity, risk_score, canonical_attack_class,
                    recommended_action, conflict_resolved, occurrence_count, fusion_ms,
                    payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    decision.get("decision_id"),
                    decision.get("flow_id"),
                    decision.get("timestamp"),
                    decision.get("src_ip"),
                    decision.get("dst_ip"),
                    decision.get("src_port"),
                    decision.get("dst_port"),
                    decision.get("proto"),
                    decision.get("final_verdict"),
                    decision.get("severity"),
                    float(decision.get("risk_score", 0.0) or 0.0),
                    decision.get("canonical_attack_class"),
                    decision.get("recommended_action"),
                    1 if decision.get("conflict_resolved") else 0,
                    int(decision.get("occurrence_count", 1) or 1),
                    float(decision.get("fusion_ms", 0.0) or 0.0),
                    json.dumps(decision, default=str),
                    now,
                ),
            )
            self._conn.commit()

    def save_decisions_batch(self, decisions: List[Dict[str, Any]]) -> None:
        if not decisions:
            return
        self.prune_expired_logs()
        now = time.time()
        rows = [
            (
                d.get("decision_id"),
                d.get("flow_id"),
                d.get("timestamp"),
                d.get("src_ip"),
                d.get("dst_ip"),
                d.get("src_port"),
                d.get("dst_port"),
                d.get("proto"),
                d.get("final_verdict"),
                d.get("severity"),
                float(d.get("risk_score", 0.0) or 0.0),
                d.get("canonical_attack_class"),
                d.get("recommended_action"),
                1 if d.get("conflict_resolved") else 0,
                int(d.get("occurrence_count", 1) or 1),
                float(d.get("fusion_ms", 0.0) or 0.0),
                json.dumps(d, default=str),
                now,
            )
            for d in decisions
        ]
        with self._lock:
            self._conn.executemany(
                """
                INSERT OR REPLACE INTO decisions (
                    decision_id, flow_id, timestamp, src_ip, dst_ip, src_port, dst_port,
                    proto, final_verdict, severity, risk_score, canonical_attack_class,
                    recommended_action, conflict_resolved, occurrence_count, fusion_ms,
                    payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
            self._conn.commit()

    def save_xai_bundles_batch(self, bundles: List[Dict[str, Any]]) -> None:
        if not bundles:
            return
        now = time.time()
        rows = [
            (
                b.get("decision_id"),
                b.get("flow_id"),
                float(b.get("xai_ms", 0.0) or 0.0),
                json.dumps(b, default=str),
                now,
            )
            for b in bundles
        ]
        with self._lock:
            self._conn.executemany(
                """
                INSERT OR REPLACE INTO xai_bundles (
                    decision_id, flow_id, xai_ms, bundle_json, created_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                rows,
            )
            self._conn.commit()

    def save_xai_bundle(self, bundle: Dict[str, Any]) -> None:
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO xai_bundles (
                    decision_id, flow_id, xai_ms, bundle_json, created_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    bundle.get("decision_id"),
                    bundle.get("flow_id"),
                    float(bundle.get("xai_ms", 0.0) or 0.0),
                    json.dumps(bundle, default=str),
                    now,
                ),
            )
            self._conn.commit()

    def list_decisions(
        self,
        limit: int = 100,
        severity: Optional[str] = None,
        verdict: Optional[str] = None,
        proto: Optional[str] = None,
        search: Optional[str] = None,
        threats_only: bool = False,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if threats_only:
            clauses.append("UPPER(final_verdict) != 'BENIGN'")
        if severity:
            clauses.append("UPPER(severity) = UPPER(?)")
            params.append(severity.strip())
        if verdict:
            clauses.append("UPPER(final_verdict) = UPPER(?)")
            params.append(verdict.strip())
        if proto:
            clauses.append("UPPER(proto) = UPPER(?)")
            params.append(proto.strip())
        if search:
            like = f"%{search.strip()}%"
            clauses.append(
                "(src_ip LIKE ? OR dst_ip LIKE ? OR canonical_attack_class LIKE ? OR final_verdict LIKE ?)"
            )
            params.extend([like, like, like, like])

        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = f"""
            SELECT d.*, (x.decision_id IS NOT NULL) AS has_xai
            FROM decisions d
            LEFT JOIN xai_bundles x ON d.decision_id = x.decision_id
            {where_sql}
            ORDER BY d.created_at DESC
            LIMIT ?
        """
        params.append(max(1, min(500, int(limit))))

        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()

        results: List[Dict[str, Any]] = []
        for r in rows:
            results.append({
                "decision_id": r["decision_id"],
                "flow_id": r["flow_id"],
                "timestamp": r["timestamp"],
                "src_ip": r["src_ip"],
                "dst_ip": r["dst_ip"],
                "src_port": r["src_port"],
                "dst_port": r["dst_port"],
                "proto": r["proto"],
                "final_verdict": r["final_verdict"],
                "severity": r["severity"],
                "risk_score": r["risk_score"],
                "canonical_attack_class": r["canonical_attack_class"],
                "recommended_action": r["recommended_action"],
                "conflict_resolved": bool(r["conflict_resolved"]),
                "occurrence_count": r["occurrence_count"],
                "fusion_ms": r["fusion_ms"],
                "has_xai": bool(r["has_xai"]),
                "created_at": r["created_at"],
            })
        return results

    def get_decision_detail(self, decision_id: str, role: str = "tier1") -> Optional[Dict[str, Any]]:
        role_norm = role.lower().strip()
        if role_norm not in ("tier1", "tier2", "tier3"):
            role_norm = "tier1"

        with self._lock:
            d_row = self._conn.execute(
                "SELECT payload_json FROM decisions WHERE decision_id = ?",
                (decision_id,),
            ).fetchone()
            if d_row is None:
                return None
            x_row = self._conn.execute(
                "SELECT bundle_json FROM xai_bundles WHERE decision_id = ?",
                (decision_id,),
            ).fetchone()

        decision = json.loads(d_row["payload_json"])
        xai_bundle = json.loads(x_row["bundle_json"]) if x_row else None
        role_view = (xai_bundle or {}).get("roles", {}).get(role_norm)

        return {
            "decision_id": decision_id,
            "requested_role": role_norm,
            "decision": decision,
            "xai_available": xai_bundle is not None,
            "role_view": role_view,
            "all_roles": (xai_bundle or {}).get("roles", {}) if role_norm == "tier3" else None,
        }

    @staticmethod
    def _logs_filter(
        category: Optional[str],
        level: Optional[str],
        search: Optional[str],
    ) -> Tuple[str, List[Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if category:
            normalized_category = category.strip().lower()
            if normalized_category not in {"decision", "network", "system"}:
                raise ValueError("category must be decision, network, or system.")
            clauses.append("category = ?")
            params.append(normalized_category)
        if level:
            clauses.append("UPPER(level) = UPPER(?)")
            params.append(level.strip())
        if search and search.strip():
            like = f"%{search.strip()}%"
            clauses.append(
                "(source LIKE ? OR event_type LIKE ? OR message LIKE ? OR flow_id LIKE ? OR details_json LIKE ?)"
            )
            params.extend([like, like, like, like, like])
        return ("WHERE " + " AND ".join(clauses)) if clauses else "", params

    def list_logs(
        self,
        limit: int = 50,
        offset: int = 0,
        category: Optional[str] = None,
        level: Optional[str] = None,
        search: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], int]:
        self.prune_expired_logs()
        where_sql, filter_params = self._logs_filter(category, level, search)
        with self._lock:
            total = int(self._conn.execute(
                f"""
                WITH all_logs AS (
                    SELECT
                        'decision:' || d.decision_id AS log_id,
                        d.created_at,
                        'decision' AS category,
                        d.severity AS level,
                        'decision_fusion' AS source,
                        d.final_verdict AS event_type,
                        d.flow_id AS flow_id,
                        d.canonical_attack_class AS message,
                        d.payload_json AS details_json
                    FROM decisions d
                    UNION ALL
                    SELECT
                        'event:' || e.id AS log_id,
                        e.created_at,
                        e.category,
                        e.level,
                        e.source,
                        e.event_type,
                        e.flow_id,
                        e.message,
                        e.details_json
                    FROM event_logs e
                )
                SELECT COUNT(*) FROM all_logs {where_sql}
                """,
                filter_params,
            ).fetchone()[0])
            rows = self._conn.execute(
                f"""
                WITH all_logs AS (
                    SELECT
                        'decision:' || d.decision_id AS log_id,
                        d.created_at,
                        'decision' AS category,
                        d.severity AS level,
                        'decision_fusion' AS source,
                        d.final_verdict AS event_type,
                        d.flow_id AS flow_id,
                        d.canonical_attack_class AS message,
                        d.payload_json AS details_json
                    FROM decisions d
                    UNION ALL
                    SELECT
                        'event:' || e.id AS log_id,
                        e.created_at,
                        e.category,
                        e.level,
                        e.source,
                        e.event_type,
                        e.flow_id,
                        e.message,
                        e.details_json
                    FROM event_logs e
                )
                SELECT log_id, created_at, category, level, source, event_type, flow_id, message, details_json
                FROM all_logs {where_sql}
                ORDER BY created_at DESC, log_id DESC
                LIMIT ? OFFSET ?
                """,
                filter_params + [max(1, min(200, int(limit))), max(0, int(offset))],
            ).fetchall()

            flow_ids = []
            for row in rows:
                if row["category"] == "network" and row["flow_id"] is not None:
                    try:
                        flow_ids.append(int(row["flow_id"]))
                    except (TypeError, ValueError):
                        pass
            ai_by_flow: Dict[int, Tuple[str, str]] = {}
            if flow_ids:
                unique_fids = list(dict.fromkeys(flow_ids))
                placeholders = ",".join("?" for _ in unique_fids)
                d_rows = self._conn.execute(
                    f"SELECT flow_id, final_verdict, canonical_attack_class FROM decisions WHERE flow_id IN ({placeholders})",
                    unique_fids,
                ).fetchall()
                for dr in d_rows:
                    if dr["flow_id"] is not None:
                        ai_by_flow[int(dr["flow_id"])] = (
                            str(dr["final_verdict"] or ""),
                            str(dr["canonical_attack_class"] or ""),
                        )

        results: List[Dict[str, Any]] = []
        for row in rows:
            item: Dict[str, Any] = {
                "log_id": row["log_id"],
                "created_at": row["created_at"],
                "category": row["category"],
                "level": row["level"],
                "source": row["source"],
                "event_type": row["event_type"],
                "flow_id": row["flow_id"],
                "message": row["message"],
            }
            if row["category"] == "network":
                try:
                    det = json.loads(row["details_json"] or "{}")
                except json.JSONDecodeError:
                    det = {}
                if not isinstance(det, dict):
                    det = {}
                flow_obj = det.get("flow") if isinstance(det.get("flow"), dict) else {}
                alert_obj = det.get("alert") if isinstance(det.get("alert"), dict) else {}
                pkts = int(flow_obj.get("pkts_toserver", 0) or 0) + int(flow_obj.get("pkts_toclient", 0) or 0)
                total_bytes = int(flow_obj.get("bytes_toserver", 0) or 0) + int(flow_obj.get("bytes_toclient", 0) or 0)
                fid_int = None
                if row["flow_id"] is not None:
                    try:
                        fid_int = int(row["flow_id"])
                    except (TypeError, ValueError):
                        fid_int = None
                ai_pair = ai_by_flow.get(fid_int, ("", "")) if fid_int is not None else ("", "")
                item.update({
                    "proto": det.get("proto") or "—",
                    "src_ip": det.get("src_ip") or "—",
                    "src_port": det.get("src_port"),
                    "dst_ip": det.get("dest_ip") or det.get("dst_ip") or "—",
                    "dst_port": det.get("dest_port") or det.get("dst_port"),
                    "pkts": pkts,
                    "bytes": total_bytes,
                    "ml_verdict": ai_pair[0],
                    "ml_class": ai_pair[1],
                    "signature": alert_obj.get("signature") or "",
                })
            results.append(item)
        return results, total

    def get_log_detail(self, log_id: str) -> Optional[Dict[str, Any]]:
        prefix, separator, identifier = log_id.partition(":")
        if not separator:
            return None
        if prefix == "decision":
            with self._lock:
                row = self._conn.execute(
                    "SELECT payload_json, created_at, severity, final_verdict, flow_id, canonical_attack_class "
                    "FROM decisions WHERE decision_id = ?",
                    (identifier,),
                ).fetchone()
            if row is None:
                return None
            return {
                "log_id": log_id,
                "category": "decision",
                "created_at": row["created_at"],
                "level": row["severity"],
                "source": "decision_fusion",
                "event_type": row["final_verdict"],
                "flow_id": row["flow_id"],
                "message": row["canonical_attack_class"],
                "details": json.loads(row["payload_json"]),
            }
        if prefix != "event" or not identifier.isdigit():
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM event_logs WHERE id = ?",
                (int(identifier),),
            ).fetchone()
        if row is None:
            return None
        return {
            "log_id": log_id,
            "category": row["category"],
            "created_at": row["created_at"],
            "level": row["level"],
            "source": row["source"],
            "event_type": row["event_type"],
            "flow_id": row["flow_id"],
            "message": row["message"],
            "details": json.loads(row["details_json"]),
        }

    def save_enforced_rule(
        self,
        decision_id: str,
        sid: int,
        src_ip: str,
        rule_text: str,
        platform: str,
        approved_by_role: str,
        ttl_minutes: int,
    ) -> Dict[str, Any]:
        self.prune_expired_logs()
        now = time.time()
        expires_at = now + ttl_minutes * 60.0
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO enforced_rules (
                    decision_id, sid, src_ip, rule_text, platform, status,
                    approved_by_role, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?, ?, ?)
                """,
                (decision_id, sid, src_ip, rule_text, platform, approved_by_role, now, expires_at),
            )
            self._insert_event_log_locked(
                now,
                "system",
                "INFO",
                "ips_enforcer",
                "rule_created",
                f"IPS rule SID {sid} created for decision {decision_id}.",
                None,
                {"rule_id": int(cur.lastrowid), "decision_id": decision_id, "src_ip": src_ip},
            )
            self._conn.commit()
            rule_id = int(cur.lastrowid)
        return {
            "id": rule_id,
            "decision_id": decision_id,
            "sid": sid,
            "src_ip": src_ip,
            "rule_text": rule_text,
            "platform": platform,
            "status": "ACTIVE",
            "approved_by_role": approved_by_role,
            "created_at": now,
            "expires_at": expires_at,
        }

    def list_enforced_rules(self, active_only: bool = False) -> List[Dict[str, Any]]:
        now = time.time()
        with self._lock:
            self._conn.execute(
                "UPDATE enforced_rules SET status = 'EXPIRED' WHERE status = 'ACTIVE' AND expires_at <= ?",
                (now,),
            )
            self._conn.commit()
            sql = (
                "SELECT * FROM enforced_rules WHERE status = 'ACTIVE' ORDER BY created_at DESC"
                if active_only
                else "SELECT * FROM enforced_rules ORDER BY created_at DESC LIMIT 200"
            )
            rows = self._conn.execute(sql).fetchall()
        return [dict(r) for r in rows]

    def revoke_rule(self, rule_id: int) -> Optional[Dict[str, Any]]:
        self.prune_expired_logs()
        with self._lock:
            row = self._conn.execute("SELECT * FROM enforced_rules WHERE id = ?", (int(rule_id),)).fetchone()
            if row is None:
                return None
            self._conn.execute(
                "UPDATE enforced_rules SET status = 'REVOKED' WHERE id = ?",
                (int(rule_id),),
            )
            self._insert_event_log_locked(
                time.time(),
                "system",
                "INFO",
                "ips_enforcer",
                "rule_revoked",
                f"IPS rule SID {row['sid']} revoked.",
                None,
                {"rule_id": int(rule_id), "decision_id": row["decision_id"], "src_ip": row["src_ip"]},
            )
            self._conn.commit()
            row = self._conn.execute("SELECT * FROM enforced_rules WHERE id = ?", (int(rule_id),)).fetchone()
        return dict(row) if row else None

    def save_feedback(
        self,
        decision_id: str,
        flow_id: Optional[int],
        label: str,
        analyst_role: str,
        notes: str = "",
    ) -> Dict[str, Any]:
        self.prune_expired_logs()
        now = time.time()
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO analyst_feedback (decision_id, flow_id, label, analyst_role, notes, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (decision_id, flow_id, label, analyst_role, notes, now),
            )
            self._conn.commit()
            fb_id = int(cur.lastrowid)
            self._insert_event_log_locked(
                now,
                "system",
                "INFO",
                "analyst_feedback",
                "feedback_recorded",
                f"Analyst feedback recorded with label {label}.",
                str(flow_id) if flow_id is not None else None,
                {"feedback_id": fb_id, "decision_id": decision_id, "analyst_role": analyst_role},
            )
            self._conn.commit()
        return {
            "id": fb_id,
            "decision_id": decision_id,
            "flow_id": flow_id,
            "label": label,
            "analyst_role": analyst_role,
            "notes": notes,
            "created_at": now,
        }

    def list_feedback(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM analyst_feedback ORDER BY created_at DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
        return [dict(r) for r in rows]

    def summary_kpis(self, since_seconds: Optional[int] = None) -> Dict[str, Any]:
        now = time.time()
        window_sec = int(since_seconds) if since_seconds is not None else 24 * 60 * 60
        since_24h = now - window_sec
        with self._lock:
            total = self._conn.execute("SELECT COUNT(*) FROM decisions").fetchone()[0]
            non_benign = self._conn.execute(
                "SELECT COUNT(*) FROM decisions WHERE final_verdict != 'BENIGN'"
            ).fetchone()[0]
            critical = self._conn.execute(
                "SELECT COUNT(*) FROM decisions WHERE severity = 'CRITICAL'"
            ).fetchone()[0]
            high = self._conn.execute(
                "SELECT COUNT(*) FROM decisions WHERE severity = 'HIGH'"
            ).fetchone()[0]
            medium = self._conn.execute(
                "SELECT COUNT(*) FROM decisions WHERE severity = 'MEDIUM'"
            ).fetchone()[0]
            conflicts = self._conn.execute(
                "SELECT COUNT(*) FROM decisions WHERE conflict_resolved = 1"
            ).fetchone()[0]
            active_rules = self._conn.execute(
                "SELECT COUNT(*) FROM enforced_rules WHERE status = 'ACTIVE' AND expires_at > ?",
                (now,),
            ).fetchone()[0]
            feedback_cnt = self._conn.execute("SELECT COUNT(*) FROM analyst_feedback").fetchone()[0]
            avg_fusion = self._conn.execute(
                "SELECT COALESCE(AVG(CASE WHEN fusion_ms >= 0 AND fusion_ms < 5000 THEN fusion_ms END), 0.0) FROM decisions"
            ).fetchone()[0]
            recent = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS decisions,
                    COALESCE(SUM(CASE WHEN final_verdict != 'BENIGN' THEN 1 ELSE 0 END), 0) AS threats,
                    COALESCE(SUM(CASE WHEN severity IN ('CRITICAL', 'HIGH') THEN 1 ELSE 0 END), 0) AS high_critical,
                    COALESCE(SUM(CASE WHEN final_verdict = 'ZERO_DAY_SUSPECT' THEN 1 ELSE 0 END), 0) AS anomaly_reviews,
                    COALESCE(AVG(CASE WHEN fusion_ms >= 0 AND fusion_ms < 5000 THEN fusion_ms END), 0.0) AS avg_fusion_ms
                FROM decisions
                WHERE created_at >= ?
                """,
                (since_24h,),
            ).fetchone()

        return {
            "total_flows": int(total),
            "active_alerts": int(non_benign),
            "critical_count": int(critical),
            "high_count": int(high),
            "medium_count": int(medium),
            "conflicts_resolved": int(conflicts),
            "active_ips_rules": int(active_rules),
            "analyst_feedback_count": int(feedback_cnt),
            "avg_fusion_ms": round(float(avg_fusion or 0.0), 3),
            "decisions_last_24h": int(recent["decisions"]),
            "threat_decisions_last_24h": int(recent["threats"]),
            "high_critical_last_24h": int(recent["high_critical"]),
            "anomaly_reviews_last_24h": int(recent["anomaly_reviews"]),
            "avg_fusion_ms_last_24h": round(float(recent["avg_fusion_ms"] or 0.0), 3),
        }

    @staticmethod
    def _map_ip_geo(ip: Optional[str]) -> Dict[str, Any]:
        """Deterministically classify an IP to Protected LAN or an IANA RIR macro-region."""
        if not ip:
            return {"region": "Unknown", "lat": 20.0, "lon": 0.0, "is_private": False}
        try:
            addr = ipaddress.ip_address(str(ip).strip())
        except ValueError:
            return {"region": "Unknown", "lat": 20.0, "lon": 0.0, "is_private": False}

        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
            return {
                "region": "Protected LAN (HOME_NET)",
                "lat": 24.86,
                "lon": 67.00,
                "is_private": True,
            }

        if addr.version == 6:
            first_hextet = int(addr.packed[0]) << 8 | int(addr.packed[1])
            jitter_lat = ((addr.packed[2] % 11) - 5) * 1.4
            jitter_lon = ((addr.packed[3] % 15) - 7) * 1.8
            if 0x2600 <= first_hextet <= 0x262F:
                return {"region": "North America (ARIN)", "lat": 39.0 + jitter_lat, "lon": -98.0 + jitter_lon, "is_private": False}
            if 0x2A00 <= first_hextet <= 0x2A0F:
                return {"region": "Europe (RIPE)", "lat": 50.0 + jitter_lat, "lon": 10.0 + jitter_lon, "is_private": False}
            if 0x2400 <= first_hextet <= 0x240F:
                return {"region": "Asia-Pacific (APNIC)", "lat": 31.0 + jitter_lat, "lon": 114.0 + jitter_lon, "is_private": False}
            return {"region": "Global IPv6", "lat": 25.0 + jitter_lat, "lon": 15.0 + jitter_lon, "is_private": False}

        octets = addr.packed
        first = octets[0]
        j_lat = ((octets[1] % 13) - 6) * 1.5
        j_lon = ((octets[2] % 17) - 8) * 1.8

        # Deterministic IANA RIR macro-region assignment by first octet
        if first in {1, 14, 27, 36, 39, 42, 43, 49, 58, 59, 60, 61, 101, 103, 106, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 175, 180, 182, 183, 202, 203, 210, 211, 218, 219, 220, 221, 222, 223}:
            return {"region": "Asia-Pacific (APNIC)", "lat": 32.0 + j_lat, "lon": 112.0 + j_lon, "is_private": False}
        if first in {2, 5, 31, 37, 46, 62, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 109, 141, 145, 151, 176, 178, 185, 188, 193, 194, 195, 212, 213, 217}:
            return {"region": "Europe / RIPE", "lat": 50.0 + j_lat * 0.7, "lon": 12.0 + j_lon * 1.1, "is_private": False}
        if first in {41, 102, 105, 154, 196, 197}:
            return {"region": "Africa (AFRINIC)", "lat": 4.0 + j_lat, "lon": 20.0 + j_lon, "is_private": False}
        if first in {177, 179, 181, 186, 187, 189, 190, 191, 200, 201}:
            return {"region": "South America (LACNIC)", "lat": -16.0 + j_lat, "lon": -58.0 + j_lon, "is_private": False}
        return {"region": "North America (ARIN)", "lat": 38.0 + j_lat, "lon": -96.0 + j_lon, "is_private": False}

    def analytics_summary(self, since_seconds: Optional[int] = None) -> Dict[str, Any]:
        """Compute multi-chart & multi-table SIEM analytics from stored decisions."""
        now = time.time()
        cutoff = (now - int(since_seconds)) if since_seconds is not None else 0.0
        time_clause = "created_at >= ?"
        with self._lock:
            sev_rows = self._conn.execute(
                f"SELECT severity, COUNT(*) AS cnt FROM decisions WHERE {time_clause} GROUP BY severity",
                (cutoff,),
            ).fetchall()
            verdict_rows = self._conn.execute(
                f"SELECT final_verdict, COUNT(*) AS cnt FROM decisions WHERE {time_clause} GROUP BY final_verdict ORDER BY cnt DESC",
                (cutoff,),
            ).fetchall()
            cls_rows = self._conn.execute(
                f"""
                SELECT canonical_attack_class, COUNT(*) AS cnt
                FROM decisions
                WHERE {time_clause} AND final_verdict != 'BENIGN'
                GROUP BY canonical_attack_class
                ORDER BY cnt DESC
                """,
                (cutoff,),
            ).fetchall()
            ip_rows = self._conn.execute(
                f"""
                SELECT src_ip, COUNT(*) AS hits, MAX(risk_score) AS max_risk,
                       MAX(final_verdict) AS top_verdict, MAX(severity) AS top_severity
                FROM decisions
                WHERE {time_clause} AND final_verdict != 'BENIGN' AND src_ip IS NOT NULL
                GROUP BY src_ip
                ORDER BY hits DESC, max_risk DESC
                LIMIT 10
                """,
                (cutoff,),
            ).fetchall()
            port_rows = self._conn.execute(
                f"""
                SELECT dst_port, proto, COUNT(*) AS hits, MAX(severity) AS top_severity
                FROM decisions
                WHERE {time_clause} AND final_verdict != 'BENIGN'
                GROUP BY dst_port, proto
                ORDER BY hits DESC
                LIMIT 10
                """,
                (cutoff,),
            ).fetchall()
            proto_rows = self._conn.execute(
                f"""
                SELECT COALESCE(UPPER(proto), 'UNKNOWN') AS proto,
                       COUNT(*) AS cnt,
                       COALESCE(SUM(CASE WHEN final_verdict != 'BENIGN' THEN 1 ELSE 0 END), 0) AS threats
                FROM decisions
                WHERE {time_clause}
                GROUP BY COALESCE(UPPER(proto), 'UNKNOWN')
                ORDER BY cnt DESC
                """,
                (cutoff,),
            ).fetchall()
            edge_rows = self._conn.execute(
                f"""
                SELECT src_ip, dst_ip, dst_port, COALESCE(UPPER(proto), 'TCP') AS proto,
                       COUNT(*) AS hits,
                       COALESCE(SUM(CASE WHEN final_verdict != 'BENIGN' THEN 1 ELSE 0 END), 0) AS threats,
                       MAX(risk_score) AS max_risk,
                       MAX(final_verdict) AS top_verdict,
                       MAX(CASE severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 ELSE 1 END) AS sev_rank
                FROM decisions
                WHERE {time_clause} AND src_ip IS NOT NULL AND dst_ip IS NOT NULL
                GROUP BY src_ip, dst_ip, dst_port, COALESCE(UPPER(proto), 'TCP')
                ORDER BY threats DESC, hits DESC
                LIMIT 24
                """,
                (cutoff,),
            ).fetchall()
            risk_rows = self._conn.execute(
                f"""
                SELECT
                    COALESCE(SUM(CASE WHEN risk_score < 20 THEN 1 ELSE 0 END), 0) AS b0,
                    COALESCE(SUM(CASE WHEN risk_score >= 20 AND risk_score < 40 THEN 1 ELSE 0 END), 0) AS b1,
                    COALESCE(SUM(CASE WHEN risk_score >= 40 AND risk_score < 60 THEN 1 ELSE 0 END), 0) AS b2,
                    COALESCE(SUM(CASE WHEN risk_score >= 60 AND risk_score < 80 THEN 1 ELSE 0 END), 0) AS b3,
                    COALESCE(SUM(CASE WHEN risk_score >= 80 THEN 1 ELSE 0 END), 0) AS b4
                FROM decisions
                WHERE {time_clause}
                """,
                (cutoff,),
            ).fetchone()
            recent_incident_rows = self._conn.execute(
                f"""
                SELECT decision_id, created_at, timestamp, severity, final_verdict,
                       canonical_attack_class, src_ip, dst_ip, dst_port, proto, risk_score
                FROM decisions
                WHERE {time_clause} AND final_verdict != 'BENIGN'
                ORDER BY created_at DESC
                LIMIT 6
                """,
                (cutoff,),
            ).fetchall()
            active_rules_cnt = self._conn.execute(
                "SELECT COUNT(*) FROM enforced_rules WHERE status = 'ACTIVE' AND expires_at > ?",
                (now,),
            ).fetchone()[0]
            mitre_rows = self._conn.execute(
                f"""
                SELECT payload_json, severity
                FROM decisions
                WHERE {time_clause} AND final_verdict != 'BENIGN'
                ORDER BY created_at DESC
                LIMIT 500
                """,
                (cutoff,),
            ).fetchall()
            timeline_rows = self._conn.execute(
                f"""
                SELECT created_at, final_verdict
                FROM decisions
                WHERE {time_clause}
                ORDER BY created_at DESC
                LIMIT 120
                """,
                (cutoff,),
            ).fetchall()

        sev_map = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "INFO": 0}
        for r in sev_rows:
            key = str(r["severity"] or "INFO").upper()
            sev_map[key] = int(r["cnt"])

        total_decisions = sum(sev_map.values())
        penalty = (sev_map["CRITICAL"] * 12) + (sev_map["HIGH"] * 6) + (sev_map["MEDIUM"] * 2)
        if total_decisions > 0:
            weighted_risk = (penalty / max(1, total_decisions)) * 12.0
            mitigation_bonus = min(10.0, float(active_rules_cnt) * 2.5)
            posture_score = int(max(15, min(100, round(100.0 - weighted_risk + mitigation_bonus))))
        else:
            posture_score = 100

        mitre_agg: Dict[str, Dict[str, Any]] = {}
        sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "INFO": 1}
        rank_to_sev = {4: "CRITICAL", 3: "HIGH", 2: "MEDIUM", 1: "INFO"}
        for r in mitre_rows:
            try:
                payload = json.loads(r["payload_json"])
            except json.JSONDecodeError:
                continue
            mitre = payload.get("mitre_attack") or {}
            tid = str(mitre.get("technique_id") or "N/A")
            if tid not in mitre_agg:
                mitre_agg[tid] = {
                    "technique_id": tid,
                    "technique_name": mitre.get("technique_name", "Unknown"),
                    "tactic": mitre.get("tactic", "Unknown"),
                    "count": 0,
                    "max_severity": r["severity"],
                }
            mitre_agg[tid]["count"] += 1
            if sev_rank.get(r["severity"], 0) > sev_rank.get(mitre_agg[tid]["max_severity"], 0):
                mitre_agg[tid]["max_severity"] = r["severity"]

        # Build up to 12 chronological buckets for the live pulse chart
        timeline_list = list(reversed(timeline_rows))
        buckets: List[Dict[str, Any]] = []
        if timeline_list:
            chunk_size = max(1, (len(timeline_list) + 11) // 12)
            for idx in range(0, len(timeline_list), chunk_size):
                chunk = timeline_list[idx : idx + chunk_size]
                alerts_in_chunk = sum(1 for item in chunk if item["final_verdict"] != "BENIGN")
                benign_in_chunk = len(chunk) - alerts_in_chunk
                buckets.append({
                    "label": time.strftime("%H:%M:%S", time.localtime(chunk[-1]["created_at"])),
                    "alerts": alerts_in_chunk,
                    "benign": benign_in_chunk,
                })

        top_ips_list = [
            {
                "src_ip": r["src_ip"],
                "hits": int(r["hits"]),
                "max_risk": float(r["max_risk"] or 0.0),
                "top_verdict": r["top_verdict"],
                "top_severity": r["top_severity"] or "MEDIUM",
            }
            for r in ip_rows
        ]

        threat_origins = []
        for entry in top_ips_list:
            geo = self._map_ip_geo(entry["src_ip"])
            threat_origins.append({
                "src_ip": entry["src_ip"],
                "region": geo["region"],
                "lat": geo["lat"],
                "lon": geo["lon"],
                "is_private": geo["is_private"],
                "hits": entry["hits"],
                "max_risk": entry["max_risk"],
                "top_verdict": entry["top_verdict"],
                "severity": entry["top_severity"],
            })

        return {
            "severity_breakdown": sev_map,
            "verdict_breakdown": [
                {"verdict": r["final_verdict"], "count": int(r["cnt"])} for r in verdict_rows
            ],
            "attack_class_breakdown": [
                {"attack_class": r["canonical_attack_class"], "count": int(r["cnt"])}
                for r in cls_rows
            ],
            "top_source_ips": top_ips_list,
            "top_target_ports": [
                {
                    "dst_port": r["dst_port"],
                    "proto": r["proto"],
                    "hits": int(r["hits"]),
                    "top_severity": r["top_severity"],
                }
                for r in port_rows
            ],
            "mitre_breakdown": sorted(
                mitre_agg.values(),
                key=lambda x: x["count"],
                reverse=True,
            ),
            "timeline": buckets,
            "protocol_breakdown": [
                {
                    "proto": r["proto"],
                    "count": int(r["cnt"]),
                    "threats": int(r["threats"]),
                }
                for r in proto_rows
            ],
            "network_edges": [
                {
                    "src_ip": r["src_ip"],
                    "dst_ip": r["dst_ip"],
                    "dst_port": r["dst_port"],
                    "proto": r["proto"],
                    "hits": int(r["hits"]),
                    "threats": int(r["threats"]),
                    "max_risk": float(r["max_risk"] or 0.0),
                    "top_verdict": r["top_verdict"],
                    "max_severity": rank_to_sev.get(int(r["sev_rank"] or 1), "INFO"),
                }
                for r in edge_rows
            ],
            "threat_origins": threat_origins,
            "risk_histogram": [
                {"bucket": "0-19", "count": int(risk_rows["b0"]) if risk_rows else 0},
                {"bucket": "20-39", "count": int(risk_rows["b1"]) if risk_rows else 0},
                {"bucket": "40-59", "count": int(risk_rows["b2"]) if risk_rows else 0},
                {"bucket": "60-79", "count": int(risk_rows["b3"]) if risk_rows else 0},
                {"bucket": "80-100", "count": int(risk_rows["b4"]) if risk_rows else 0},
            ],
            "posture_score": posture_score,
            "recent_incidents": [
                {
                    "decision_id": r["decision_id"],
                    "created_at": r["created_at"],
                    "timestamp": r["timestamp"],
                    "severity": r["severity"],
                    "final_verdict": r["final_verdict"],
                    "canonical_attack_class": r["canonical_attack_class"],
                    "src_ip": r["src_ip"],
                    "dst_ip": r["dst_ip"],
                    "dst_port": r["dst_port"],
                    "proto": r["proto"],
                    "risk_score": float(r["risk_score"] or 0.0),
                }
                for r in recent_incident_rows
            ],
        }

    def export_verified_feedback(self, limit: int = 500) -> List[Dict[str, Any]]:
        """Join analyst feedback with raw flow telemetry for safe offline retraining."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT f.id, f.decision_id, f.flow_id, f.label, f.analyst_role,
                       f.notes, f.created_at, d.payload_json
                FROM analyst_feedback f
                LEFT JOIN decisions d ON f.decision_id = d.decision_id
                ORDER BY f.created_at DESC
                LIMIT ?
                """,
                (int(limit),),
            ).fetchall()

        exported: List[Dict[str, Any]] = []
        for r in rows:
            raw_flow = None
            verdict = None
            if r["payload_json"]:
                try:
                    dec = json.loads(r["payload_json"])
                    raw_flow = dec.get("raw_flow")
                    verdict = dec.get("final_verdict")
                except json.JSONDecodeError:
                    pass
            exported.append({
                "feedback_id": r["id"],
                "decision_id": r["decision_id"],
                "flow_id": r["flow_id"],
                "verified_label": r["label"],
                "original_verdict": verdict,
                "analyst_role": r["analyst_role"],
                "notes": r["notes"],
                "created_at": r["created_at"],
                "raw_flow": raw_flow,
            })
        return exported

    _SPL_FIELD_MAP: Dict[str, Tuple[str, str]] = {
        "severity": ("severity", "text"),
        "verdict": ("final_verdict", "text"),
        "final_verdict": ("final_verdict", "text"),
        "class": ("canonical_attack_class", "text"),
        "attack_class": ("canonical_attack_class", "text"),
        "canonical_attack_class": ("canonical_attack_class", "text"),
        "src_ip": ("src_ip", "text"),
        "dst_ip": ("dst_ip", "text"),
        "src_port": ("src_port", "num"),
        "dst_port": ("dst_port", "num"),
        "proto": ("proto", "text"),
        "risk": ("risk_score", "num"),
        "risk_score": ("risk_score", "num"),
        "action": ("recommended_action", "text"),
        "recommended_action": ("recommended_action", "text"),
    }

    def run_spl_query(
        self,
        query: str,
        since_seconds: Optional[int] = None,
        limit: int = 200,
    ) -> Dict[str, Any]:
        """Safely parse and execute a Splunk-style SPL query over stored decisions."""
        t0 = time.perf_counter()
        raw_query = (query or "").strip()
        segments = [seg.strip() for seg in raw_query.split("|") if seg.strip()]
        base_expr = segments[0] if segments else ""
        pipe_cmds = segments[1:] if len(segments) > 1 else []

        clauses: List[str] = []
        params: List[Any] = []
        if since_seconds is not None:
            clauses.append("d.created_at >= ?")
            params.append(time.time() - int(since_seconds))

        if base_expr and base_expr != "*":
            try:
                tokens = shlex.split(base_expr)
            except ValueError:
                tokens = base_expr.split()
            cond_re = re.compile(r"^([A-Za-z0-9_]+)\s*(!=|>=|<=|=|>|<)\s*(.+)$")
            for tok in tokens:
                if tok.upper() in {"AND", "OR", "*"}:
                    continue
                m = cond_re.match(tok)
                if m:
                    field_key, op, raw_val = m.group(1).lower(), m.group(2), m.group(3).strip("\"'")
                    if field_key == "index":
                        continue
                    mapped = self._SPL_FIELD_MAP.get(field_key)
                    if not mapped:
                        # Unknown field cannot match any record safely
                        clauses.append("1 = 0")
                        continue
                    col_name, col_type = mapped
                    if col_type == "num":
                        try:
                            num_val = float(raw_val)
                        except ValueError:
                            clauses.append("1 = 0")
                            continue
                        clauses.append(f"{col_name} {op} ?")
                        params.append(num_val)
                    else:
                        if "*" in raw_val:
                            like_val = raw_val.replace("*", "%")
                            sql_op = "NOT LIKE" if op == "!=" else "LIKE"
                            clauses.append(f"UPPER(COALESCE({col_name}, '')) {sql_op} UPPER(?)")
                            params.append(like_val)
                        elif op == "!=":
                            clauses.append(f"UPPER(COALESCE({col_name}, '')) != UPPER(?)")
                            params.append(raw_val)
                        else:
                            clauses.append(f"UPPER(COALESCE({col_name}, '')) = UPPER(?)")
                            params.append(raw_val)
                else:
                    clean_tok = tok.strip("\"'")
                    if clean_tok:
                        like = f"%{clean_tok}%"
                        clauses.append(
                            "(src_ip LIKE ? OR dst_ip LIKE ? OR canonical_attack_class LIKE ? "
                            "OR final_verdict LIKE ? OR recommended_action LIKE ?)"
                        )
                        params.extend([like, like, like, like, like])

        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        fetch_limit = max(250, min(1000, int(limit) * 3))
        sql = f"""
            SELECT d.*, (x.decision_id IS NOT NULL) AS has_xai
            FROM decisions d
            LEFT JOIN xai_bundles x ON d.decision_id = x.decision_id
            {where_sql}
            ORDER BY d.created_at DESC
            LIMIT ?
        """
        with self._lock:
            total_matched = int(
                self._conn.execute(f"SELECT COUNT(*) FROM decisions d {where_sql}", params).fetchone()[0]
            )
            rows = self._conn.execute(sql, params + [fetch_limit]).fetchall()

        events: List[Dict[str, Any]] = [
            {
                "decision_id": r["decision_id"],
                "flow_id": r["flow_id"],
                "timestamp": r["timestamp"],
                "src_ip": r["src_ip"],
                "dst_ip": r["dst_ip"],
                "src_port": r["src_port"],
                "dst_port": r["dst_port"],
                "proto": r["proto"],
                "final_verdict": r["final_verdict"],
                "severity": r["severity"],
                "risk_score": float(r["risk_score"] or 0.0),
                "canonical_attack_class": r["canonical_attack_class"],
                "recommended_action": r["recommended_action"],
                "occurrence_count": int(r["occurrence_count"] or 1),
                "fusion_ms": float(r["fusion_ms"] or 0.0),
                "has_xai": bool(r["has_xai"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

        # Build Interesting Fields sidebar summary
        field_keys = [
            "src_ip",
            "dst_ip",
            "dst_port",
            "proto",
            "severity",
            "final_verdict",
            "canonical_attack_class",
        ]
        fields_summary: List[Dict[str, Any]] = []
        sample_len = max(1, len(events))
        for fk in field_keys:
            counts: Dict[str, int] = {}
            for ev in events:
                val = str(ev.get(fk) if ev.get(fk) is not None else "—")
                counts[val] = counts.get(val, 0) + 1
            top_vals = sorted(counts.items(), key=lambda x: x[1], reverse=True)[:5]
            fields_summary.append({
                "field": fk,
                "distinct": len(counts),
                "top_values": [
                    {"value": v, "count": c, "percent": round((c / sample_len) * 100.0, 1)}
                    for v, c in top_vals
                ],
            })

        # Build 16-bucket Timeline Histogram from matched events
        chron = list(reversed(events[:160]))
        timeline: List[Dict[str, Any]] = []
        if chron:
            csize = max(1, (len(chron) + 15) // 16)
            for idx in range(0, len(chron), csize):
                chunk = chron[idx : idx + csize]
                alerts_cnt = sum(1 for item in chunk if item["final_verdict"] != "BENIGN")
                timeline.append({
                    "label": time.strftime("%H:%M:%S", time.localtime(chunk[-1]["created_at"])),
                    "alerts": alerts_cnt,
                    "benign": len(chunk) - alerts_cnt,
                })

        # Execute safe pipe commands
        mode = "events"
        stats_columns: List[str] = []
        stats_rows: List[Dict[str, Any]] = []
        head_limit = min(int(limit), len(events))

        for cmd in pipe_cmds:
            lower = cmd.lower().strip()
            if lower.startswith("stats "):
                mode = "stats"
                by_match = re.search(r"\bby\s+(.+)$", cmd, re.IGNORECASE)
                by_cols = []
                if by_match:
                    for raw_c in by_match.group(1).split(","):
                        ck = raw_c.strip().lower()
                        mapped = self._SPL_FIELD_MAP.get(ck)
                        by_cols.append(mapped[0] if mapped else ck)
                if not by_cols:
                    by_cols = ["final_verdict"]
                want_max_risk = "max(risk" in lower
                grouped: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
                for ev in events:
                    key = tuple(ev.get(c, "—") for c in by_cols)
                    if key not in grouped:
                        row_dict = {c: key[i] for i, c in enumerate(by_cols)}
                        row_dict["count"] = 0
                        if want_max_risk:
                            row_dict["max_risk"] = 0.0
                        grouped[key] = row_dict
                    grouped[key]["count"] += 1
                    if want_max_risk:
                        grouped[key]["max_risk"] = max(
                            grouped[key]["max_risk"], float(ev.get("risk_score") or 0.0)
                        )
                stats_columns = list(by_cols) + ["count"] + (["max_risk"] if want_max_risk else [])
                stats_rows = sorted(grouped.values(), key=lambda x: x["count"], reverse=True)
            elif lower.startswith("top "):
                mode = "stats"
                parts = cmd.split()[1:]
                top_n = 10
                target_field = "src_ip"
                for p in parts:
                    if p.isdigit():
                        top_n = max(1, min(50, int(p)))
                    else:
                        mapped = self._SPL_FIELD_MAP.get(p.lower())
                        target_field = mapped[0] if mapped else p.lower()
                counts: Dict[Any, int] = {}
                for ev in events:
                    val = ev.get(target_field, "—")
                    counts[val] = counts.get(val, 0) + 1
                sorted_counts = sorted(counts.items(), key=lambda x: x[1], reverse=True)[:top_n]
                stats_columns = [target_field, "count", "percent"]
                stats_rows = [
                    {
                        target_field: k,
                        "count": c,
                        "percent": round((c / sample_len) * 100.0, 1),
                    }
                    for k, c in sorted_counts
                ]
            elif lower.startswith("head "):
                arg = cmd.split()[1] if len(cmd.split()) > 1 else ""
                if arg.isdigit():
                    n_val = max(1, min(500, int(arg)))
                    if mode == "stats":
                        stats_rows = stats_rows[:n_val]
                    else:
                        head_limit = min(head_limit, n_val)
            elif lower.startswith("sort "):
                arg = cmd.split()[1] if len(cmd.split()) > 1 else ""
                desc = arg.startswith("-")
                sort_key = arg.lstrip("+-").lower()
                mapped = self._SPL_FIELD_MAP.get(sort_key)
                actual_key = mapped[0] if mapped else sort_key
                target_list = stats_rows if mode == "stats" else events
                target_list.sort(key=lambda r: (r.get(actual_key) is None, r.get(actual_key)), reverse=desc)

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "query": raw_query,
            "total_matched": total_matched,
            "elapsed_ms": elapsed_ms,
            "mode": mode,
            "events": events[:head_limit],
            "stats_columns": stats_columns,
            "stats_rows": stats_rows[:200],
            "fields": fields_summary,
            "timeline": timeline,
        }

    def close(self) -> None:
        with self._lock:
            self._conn.close()
