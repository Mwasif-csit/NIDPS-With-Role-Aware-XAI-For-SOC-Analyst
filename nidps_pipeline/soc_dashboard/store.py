"""Thread-safe SQLite (WAL) SIEM Store for Layer 6."""
from __future__ import annotations

import json
import hashlib
import os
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
                SELECT log_id, created_at, category, level, source, event_type, flow_id, message
                FROM all_logs {where_sql}
                ORDER BY created_at DESC, log_id DESC
                LIMIT ? OFFSET ?
                """,
                filter_params + [max(1, min(200, int(limit))), max(0, int(offset))],
            ).fetchall()
        return [dict(row) for row in rows], total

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

    def summary_kpis(self) -> Dict[str, Any]:
        now = time.time()
        since_24h = now - 24 * 60 * 60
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
            avg_fusion = self._conn.execute("SELECT COALESCE(AVG(fusion_ms), 0.0) FROM decisions").fetchone()[0]
            recent = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS decisions,
                    COALESCE(SUM(CASE WHEN final_verdict != 'BENIGN' THEN 1 ELSE 0 END), 0) AS threats,
                    COALESCE(SUM(CASE WHEN severity IN ('CRITICAL', 'HIGH') THEN 1 ELSE 0 END), 0) AS high_critical,
                    COALESCE(SUM(CASE WHEN final_verdict = 'ZERO_DAY_SUSPECT' THEN 1 ELSE 0 END), 0) AS anomaly_reviews,
                    COALESCE(AVG(fusion_ms), 0.0) AS avg_fusion_ms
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

    def analytics_summary(self) -> Dict[str, Any]:
        """Compute multi-chart & multi-table SIEM analytics from stored decisions."""
        with self._lock:
            sev_rows = self._conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM decisions GROUP BY severity"
            ).fetchall()
            verdict_rows = self._conn.execute(
                "SELECT final_verdict, COUNT(*) AS cnt FROM decisions GROUP BY final_verdict ORDER BY cnt DESC"
            ).fetchall()
            cls_rows = self._conn.execute(
                """
                SELECT canonical_attack_class, COUNT(*) AS cnt
                FROM decisions
                WHERE final_verdict != 'BENIGN'
                GROUP BY canonical_attack_class
                ORDER BY cnt DESC
                """
            ).fetchall()
            ip_rows = self._conn.execute(
                """
                SELECT src_ip, COUNT(*) AS hits, MAX(risk_score) AS max_risk,
                       MAX(final_verdict) AS top_verdict
                FROM decisions
                WHERE final_verdict != 'BENIGN' AND src_ip IS NOT NULL
                GROUP BY src_ip
                ORDER BY hits DESC, max_risk DESC
                LIMIT 10
                """
            ).fetchall()
            port_rows = self._conn.execute(
                """
                SELECT dst_port, proto, COUNT(*) AS hits, MAX(severity) AS top_severity
                FROM decisions
                WHERE final_verdict != 'BENIGN'
                GROUP BY dst_port, proto
                ORDER BY hits DESC
                LIMIT 10
                """
            ).fetchall()
            mitre_rows = self._conn.execute(
                """
                SELECT payload_json, severity
                FROM decisions
                WHERE final_verdict != 'BENIGN'
                ORDER BY created_at DESC
                LIMIT 500
                """
            ).fetchall()
            timeline_rows = self._conn.execute(
                """
                SELECT created_at, final_verdict
                FROM decisions
                ORDER BY created_at DESC
                LIMIT 120
                """
            ).fetchall()

        sev_map = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "INFO": 0}
        for r in sev_rows:
            key = str(r["severity"] or "INFO").upper()
            sev_map[key] = int(r["cnt"])

        mitre_agg: Dict[str, Dict[str, Any]] = {}
        sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "INFO": 1}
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

        return {
            "severity_breakdown": sev_map,
            "verdict_breakdown": [
                {"verdict": r["final_verdict"], "count": int(r["cnt"])} for r in verdict_rows
            ],
            "attack_class_breakdown": [
                {"attack_class": r["canonical_attack_class"], "count": int(r["cnt"])}
                for r in cls_rows
            ],
            "top_source_ips": [
                {
                    "src_ip": r["src_ip"],
                    "hits": int(r["hits"]),
                    "max_risk": float(r["max_risk"] or 0.0),
                    "top_verdict": r["top_verdict"],
                }
                for r in ip_rows
            ],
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

    def close(self) -> None:
        with self._lock:
            self._conn.close()
