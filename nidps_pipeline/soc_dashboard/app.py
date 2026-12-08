"""
Layer 6: FastAPI Enterprise SIEM Backend, Live `eve.json` Tailer & WebSocket Stream.
"""
from __future__ import annotations

import argparse
import asyncio
from contextlib import asynccontextmanager
import csv
import io
import json
import secrets
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Set
from urllib.parse import urlencode
from uuid import UUID

from authlib.integrations.base_client.errors import OAuthError
from authlib.integrations.starlette_client import OAuth
from fastapi import FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.responses import Response

_PIPELINE_DIR = str(Path(__file__).resolve().parent.parent)
if _PIPELINE_DIR not in sys.path:
    sys.path.insert(0, _PIPELINE_DIR)

from ingestion import IngestionConfig
from .config import DashboardConfig
from .auth import DashboardSessionMiddleware
from .orchestrator import PipelineOrchestrator

STATIC_DIR = Path(__file__).resolve().parent / "static"


class ApproveRuleRequest(BaseModel):
    role: str = Field(default="tier2")
    ttl_minutes: int = Field(default=30, ge=1, le=1440)


class FeedbackRequest(BaseModel):
    label: str = Field(pattern="^(CONFIRMED_ATTACK|FALSE_POSITIVE)$")
    role: str = Field(default="tier1")
    notes: str = Field(default="")


class IngestEveRequest(BaseModel):
    lines: List[str]


class LiveCaptureRequest(BaseModel):
    interface: str = Field(default="auto")


_ROLE_RANK = {"tier1": 1, "tier2": 2, "tier3": 3}
_ENTRA_APP_ROLES = {
    "DefenseGuard.Tier1": "tier1",
    "DefenseGuard.Tier2": "tier2",
    "DefenseGuard.Tier3": "tier3",
}


def _require_minimum_role(
    request: Request,
    config: DashboardConfig,
    minimum_role: str,
) -> str:
    if not config.production_mode:
        return "tier3"
    user = request.session.get("user")
    role = user.get("role") if isinstance(user, dict) else None
    if role not in _ROLE_RANK or _ROLE_RANK[role] < _ROLE_RANK[minimum_role]:
        request.app.state.orchestrator.store.save_system_log(
            "WARNING",
            "authorization",
            "role_action_rejected",
            "Dashboard action rejected because the assigned role was insufficient.",
            {"minimum_role": minimum_role, "assigned_role": role, "path": request.url.path},
        )
        raise HTTPException(status_code=403, detail="Your assigned role cannot perform this action.")
    return role


class _WSManager:
    def __init__(self) -> None:
        self._connections: Set[WebSocket] = set()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self._connections.add(ws)

    def disconnect(self, ws: WebSocket) -> None:
        self._connections.discard(ws)

    async def broadcast(self, event_type: str, data: Any) -> None:
        if not self._connections:
            return
        payload = json.dumps({"event": event_type, "data": data}, default=str)
        dead: List[WebSocket] = []
        for ws in list(self._connections):
            try:
                await ws.send_text(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self._connections.discard(ws)


def create_app(
    orchestrator: Optional[PipelineOrchestrator] = None,
    enable_live_tail: bool = True,
) -> FastAPI:
    """Create and configure the Layer 6 Enterprise SIEM FastAPI application."""
    orch = orchestrator or PipelineOrchestrator()
    cfg = orch.dashboard_config
    ws_manager = _WSManager()
    oauth = OAuth()
    if cfg.oidc_configured:
        oauth.register(
            name="entra",
            client_id=cfg.entra_client_id,
            client_secret=cfg.entra_client_secret,
            server_metadata_url=(
                f"https://login.microsoftonline.com/{cfg.entra_tenant_id}"
                "/v2.0/.well-known/openid-configuration"
            ),
            client_kwargs={
                "scope": "openid profile email",
                "code_challenge_method": "S256",
            },
        )

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI):
        stop_flag = asyncio.Event()
        tail_task: Optional[asyncio.Task[None]] = None
        last_tailer_error: Optional[str] = None

        orch.store.save_system_log(
            "INFO",
            "dashboard",
            "service_started",
            "Defense Guard dashboard service started.",
            {"log_retention_days": orch.dashboard_config.log_retention_days},
        )

        async def _live_eve_tailer() -> None:
            nonlocal last_tailer_error
            while not stop_flag.is_set():
                try:
                    new_lines = orch.read_new_eve_lines()
                    if new_lines:
                        res = orch.process_eve_lines(new_lines)
                        if res["decisions"]:
                            await ws_manager.broadcast("batch_processed", {
                                "decisions_count": len(res["decisions"]),
                                "xai_count": len(res["xai_bundles"]),
                                "kpis": orch.store.summary_kpis(),
                            })
                    last_tailer_error = None
                except Exception as exc:
                    error_message = f"{type(exc).__name__}: {exc}"
                    if error_message != last_tailer_error:
                        orch.store.save_system_log(
                            "ERROR",
                            "eve_tailer",
                            "processing_failed",
                            error_message,
                        )
                        last_tailer_error = error_message
                try:
                    await asyncio.wait_for(stop_flag.wait(), timeout=0.01)
                except asyncio.TimeoutError:
                    continue

        if enable_live_tail:
            tail_task = asyncio.create_task(_live_eve_tailer())

        try:
            yield
        finally:
            stop_flag.set()
            if tail_task is not None:
                await tail_task
            orch.store.save_system_log(
                "INFO",
                "dashboard",
                "service_stopped",
                "Defense Guard dashboard service stopped.",
            )

    app = FastAPI(
        title="Defense Guard | Hybrid Suricata + ML-NIDPS",
        version="2.0.0",
        description="Defense Guard SOC dashboard for Suricata, ML decision fusion, and role-aware XAI.",
        lifespan=lifespan,
    )
    allowed_hosts = ["127.0.0.1", "localhost"]
    if cfg.production_mode and cfg.public_hostname:
        allowed_hosts.append(cfg.public_hostname)
    else:
        allowed_hosts.extend(["testserver", "testserver.local"])
    app.add_middleware(
        DashboardSessionMiddleware,
        config=cfg,
        store=orch.store,
    )
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts)
    app.state.orchestrator = orch
    app.state.ws_manager = ws_manager

    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/healthz", include_in_schema=False)
    async def healthz() -> Dict[str, str]:
        return {"status": "ok"}

    @app.get("/auth/login", include_in_schema=False)
    async def auth_login(request: Request) -> Response:
        if not cfg.production_mode or not cfg.oidc_configured:
            raise HTTPException(status_code=404, detail="Entra OIDC is not configured.")
        if request.session.get("user"):
            return RedirectResponse("/", status_code=303)
        request.session.clear()
        request.session["login_started_at"] = time.time()
        callback_uri = f"{cfg.public_base_url}/auth/callback"
        return await oauth.entra.authorize_redirect(request, callback_uri)

    @app.get("/auth/callback", include_in_schema=False)
    async def auth_callback(request: Request) -> Response:
        if not cfg.production_mode or not cfg.oidc_configured:
            raise HTTPException(status_code=404, detail="Entra OIDC is not configured.")
        login_started_at = request.session.get("login_started_at")
        if (
            not isinstance(login_started_at, (int, float))
            or time.time() - float(login_started_at) > 600
        ):
            request.session.clear()
            raise HTTPException(status_code=400, detail="Sign-in request expired; start again.")
        try:
            token = await oauth.entra.authorize_access_token(request)
        except OAuthError as exc:
            request.session.clear()
            orch.store.save_system_log(
                "WARNING",
                "authorization",
                "oidc_callback_rejected",
                "Entra OIDC callback was rejected.",
                {"error_type": type(exc).__name__},
            )
            raise HTTPException(
                status_code=401,
                detail="Identity provider sign-in failed or expired.",
            ) from exc

        claims = token.get("userinfo")
        if not isinstance(claims, Mapping):
            request.session.clear()
            raise HTTPException(status_code=401, detail="Identity token has no verified user claims.")
        try:
            claim_tenant_id = str(UUID(str(claims.get("tid", ""))))
        except ValueError:
            claim_tenant_id = ""
        if claim_tenant_id != cfg.entra_tenant_id:
            request.session.clear()
            orch.store.save_system_log(
                "WARNING",
                "authorization",
                "oidc_tenant_rejected",
                "Sign-in token was issued by an unconfigured Entra tenant.",
            )
            raise HTTPException(status_code=403, detail="This organization is not allowed.")

        claimed_roles = claims.get("roles", [])
        if isinstance(claimed_roles, str):
            claimed_roles = [claimed_roles]
        if not isinstance(claimed_roles, list):
            claimed_roles = []
        user_roles = [
            _ENTRA_APP_ROLES[role]
            for role in claimed_roles
            if isinstance(role, str) and role in _ENTRA_APP_ROLES
        ]
        if not user_roles:
            request.session.clear()
            orch.store.save_system_log(
                "WARNING",
                "authorization",
                "oidc_role_missing",
                "Entra user has no assigned Defense Guard app role.",
            )
            raise HTTPException(status_code=403, detail="An approved Defense Guard role is required.")

        role = max(user_roles, key=lambda value: _ROLE_RANK[value])
        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject:
            request.session.clear()
            raise HTTPException(status_code=401, detail="Identity token is missing a subject.")
        display_name = (
            claims.get("preferred_username")
            or claims.get("email")
            or claims.get("name")
            or subject
        )
        request.session.clear()
        request.session["user"] = {
            "sub": subject,
            "name": str(display_name)[:200],
            "role": role,
        }
        request.session["csrf_token"] = secrets.token_urlsafe(32)
        request.scope["rotate_auth_session"] = True
        cfg.last_oidc_login_at = time.time()
        orch.store.save_system_log(
            "INFO",
            "authorization",
            "oidc_login_succeeded",
            "Entra sign-in completed with an assigned Defense Guard role.",
            {"role": role},
        )
        return RedirectResponse("/", status_code=303)

    @app.post("/auth/logout", include_in_schema=False)
    async def auth_logout(request: Request) -> Dict[str, str]:
        request.session.clear()
        orch.store.save_system_log(
            "INFO",
            "authorization",
            "session_signed_out",
            "Defense Guard browser session signed out.",
        )
        end_session = (
            f"https://login.microsoftonline.com/{cfg.entra_tenant_id}/oauth2/v2.0/logout?"
            + urlencode({
                "post_logout_redirect_uri": f"{cfg.public_base_url}/auth/signed-out",
                "client_id": cfg.entra_client_id,
            })
        )
        return {"status": "signed_out", "logout_url": end_session}

    @app.get("/auth/signed-out", include_in_schema=False)
    async def auth_signed_out() -> Response:
        return RedirectResponse("/", status_code=303)

    @app.get("/api/session")
    async def api_session(request: Request) -> Dict[str, Any]:
        user = request.session.get("user")
        return {
            "authenticated": isinstance(user, dict),
            "auth_required": cfg.production_mode,
            "user": user if isinstance(user, dict) else None,
            "csrf_token": request.session.get("csrf_token") if isinstance(user, dict) else None,
        }

    @app.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        return FileResponse(str(STATIC_DIR / "index.html"), headers={"Cache-Control": "no-store"})

    @app.get("/api/health")
    async def api_health() -> Dict[str, Any]:
        return orch.system_health()

    @app.get("/api/kpis")
    async def api_kpis(
        window: Optional[int] = Query(default=None, ge=60, le=2592000),
    ) -> Dict[str, Any]:
        return orch.store.summary_kpis(since_seconds=window)

    @app.get("/api/analytics")
    async def api_analytics(
        window: Optional[int] = Query(default=None, ge=60, le=2592000),
    ) -> Dict[str, Any]:
        return orch.store.analytics_summary(since_seconds=window)

    @app.get("/api/spl/search")
    async def api_spl_search(
        q: str = Query(default="", max_length=500),
        window: Optional[int] = Query(default=None, ge=60, le=2592000),
        limit: int = Query(default=150, ge=1, le=500),
    ) -> Dict[str, Any]:
        return orch.store.run_spl_query(q, since_seconds=window, limit=limit)

    @app.get("/api/alerts")
    async def api_list_alerts(
        limit: int = Query(default=100, ge=1, le=500),
        severity: Optional[str] = Query(default=None),
        verdict: Optional[str] = Query(default=None),
        proto: Optional[str] = Query(default=None),
        search: Optional[str] = Query(default=None),
        threats_only: bool = Query(default=False),
    ) -> Dict[str, Any]:
        items = orch.store.list_decisions(
            limit=limit,
            severity=severity,
            verdict=verdict,
            proto=proto,
            search=search,
            threats_only=threats_only,
        )
        return {"items": items, "count": len(items)}

    @app.get("/api/alerts/export.csv")
    async def api_export_alerts_csv(
        limit: int = Query(default=500, ge=1, le=2000),
        severity: Optional[str] = Query(default=None),
        verdict: Optional[str] = Query(default=None),
        proto: Optional[str] = Query(default=None),
        search: Optional[str] = Query(default=None),
        threats_only: bool = Query(default=False),
    ) -> Response:
        items = orch.store.list_decisions(
            limit=limit,
            severity=severity,
            verdict=verdict,
            proto=proto,
            search=search,
            threats_only=threats_only,
        )
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow([
            "decision_id",
            "timestamp",
            "severity",
            "final_verdict",
            "canonical_attack_class",
            "src_ip",
            "src_port",
            "dst_ip",
            "dst_port",
            "proto",
            "risk_score",
            "occurrence_count",
            "recommended_action",
        ])
        for item in items:
            writer.writerow([
                item.get("decision_id", ""),
                item.get("timestamp", ""),
                item.get("severity", ""),
                item.get("final_verdict", ""),
                item.get("canonical_attack_class", ""),
                item.get("src_ip", ""),
                item.get("src_port", ""),
                item.get("dst_ip", ""),
                item.get("dst_port", ""),
                item.get("proto", ""),
                item.get("risk_score", 0.0),
                item.get("occurrence_count", 1),
                item.get("recommended_action", ""),
            ])
        return Response(
            content=buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="defense_guard_alerts.csv"'},
        )

    @app.get("/api/alerts/{decision_id}")
    async def api_alert_detail(
        request: Request,
        decision_id: str,
        role: str = Query(default="tier1"),
    ) -> Dict[str, Any]:
        principal = request.session.get("user")
        requested_role = (
            str(principal.get("role"))
            if cfg.production_mode and isinstance(principal, dict)
            else role
        )
        detail = orch.store.get_decision_detail(decision_id, role=requested_role)
        if detail is None:
            raise HTTPException(status_code=404, detail="Decision not found.")
        return detail

    @app.get("/api/logs")
    async def api_list_logs(
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        category: Optional[str] = Query(default=None),
        level: Optional[str] = Query(default=None),
        search: Optional[str] = Query(default=None, max_length=200),
    ) -> Dict[str, Any]:
        try:
            items, total = orch.store.list_logs(
                limit=limit,
                offset=offset,
                category=category,
                level=level,
                search=search,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "items": items,
            "count": len(items),
            "total": total,
            "limit": limit,
            "offset": offset,
            "retention_days": orch.dashboard_config.log_retention_days,
        }

    @app.get("/api/logs/detail")
    async def api_log_detail(log_id: str = Query(min_length=3, max_length=256)) -> Dict[str, Any]:
        detail = orch.store.get_log_detail(log_id)
        if detail is None:
            raise HTTPException(status_code=404, detail="Log record not found.")
        return detail

    @app.post("/api/alerts/{decision_id}/approve")
    async def api_approve_rule(
        request: Request,
        decision_id: str,
        body: ApproveRuleRequest,
    ) -> Dict[str, Any]:
        authorized_role = _require_minimum_role(request, cfg, "tier2")
        detail = orch.store.get_decision_detail(decision_id, role="tier3")
        if detail is None:
            raise HTTPException(status_code=404, detail="Decision not found.")
        xai_bundle = {"roles": detail.get("all_roles") or {}}
        try:
            rule = orch.enforcer.approve_and_enforce(
                decision=detail["decision"],
                xai_bundle=xai_bundle,
                approved_by_role=authorized_role if cfg.production_mode else body.role,
                ttl_minutes=body.ttl_minutes,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        await ws_manager.broadcast("rule_enforced", rule)
        return {"status": "enforced", "rule": rule}

    @app.post("/api/alerts/{decision_id}/feedback")
    async def api_feedback(
        request: Request,
        decision_id: str,
        body: FeedbackRequest,
    ) -> Dict[str, Any]:
        principal = request.session.get("user")
        analyst_role = (
            str(principal.get("role"))
            if cfg.production_mode and isinstance(principal, dict)
            else body.role
        )
        detail = orch.store.get_decision_detail(decision_id, role="tier1")
        if detail is None:
            raise HTTPException(status_code=404, detail="Decision not found.")
        fb = orch.store.save_feedback(
            decision_id=decision_id,
            flow_id=detail["decision"].get("flow_id"),
            label=body.label,
            analyst_role=analyst_role,
            notes=body.notes,
        )
        return {"status": "recorded", "feedback": fb}

    @app.get("/api/feedback")
    async def api_list_feedback(limit: int = Query(default=100, ge=1, le=500)) -> Dict[str, Any]:
        items = orch.store.list_feedback(limit=limit)
        return {"items": items, "count": len(items)}

    @app.get("/api/feedback/export")
    async def api_export_feedback(
        request: Request,
        limit: int = Query(default=500, ge=1, le=2000),
    ) -> JSONResponse:
        _require_minimum_role(request, cfg, "tier3")
        rows = orch.store.export_verified_feedback(limit=limit)
        return JSONResponse(
            content={"count": len(rows), "items": rows},
            headers={"Content-Disposition": 'attachment; filename="verified_nidps_feedback.json"'},
        )

    @app.get("/api/rules")
    async def api_list_rules(active_only: bool = Query(default=False)) -> Dict[str, Any]:
        rules = orch.store.list_enforced_rules(active_only=active_only)
        return {
            "items": rules,
            "count": len(rules),
            "allowlist_ips": list(orch.dashboard_config.allowlist_ips),
        }

    @app.post("/api/rules/{rule_id}/revoke")
    async def api_revoke_rule(request: Request, rule_id: int) -> Dict[str, Any]:
        _require_minimum_role(request, cfg, "tier3")
        revoked = orch.enforcer.revoke_rule(rule_id)
        if revoked is None:
            raise HTTPException(status_code=404, detail="Rule not found.")
        await ws_manager.broadcast("rule_revoked", revoked)
        return {"status": "revoked", "rule": revoked}

    @app.post("/api/suricata/start")
    async def api_suricata_start(request: Request, body: LiveCaptureRequest) -> Dict[str, Any]:
        _require_minimum_role(request, cfg, "tier3")
        res = orch.start_live_suricata(interface=body.interface)
        await ws_manager.broadcast("sensor_status", res)
        return res

    @app.post("/api/suricata/stop")
    async def api_suricata_stop(request: Request) -> Dict[str, Any]:
        _require_minimum_role(request, cfg, "tier3")
        res = orch.stop_live_suricata()
        await ws_manager.broadcast("sensor_status", res)
        return res

    @app.post("/api/ingest/eve")
    async def api_ingest_eve(request: Request, body: IngestEveRequest) -> Dict[str, Any]:
        if cfg.production_mode and not (
            cfg.ingest_token and request.scope.get("service_ingest_authorized")
        ):
            raise HTTPException(status_code=404, detail="Service ingestion endpoint is disabled.")
        res = orch.process_eve_lines(body.lines)
        await ws_manager.broadcast("batch_processed", {
            "decisions_count": len(res["decisions"]),
            "xai_count": len(res["xai_bundles"]),
            "kpis": orch.store.summary_kpis(),
        })
        return {
            "status": "ok",
            "ingested_lines": res["ingested_lines"],
            "decisions_count": len(res["decisions"]),
            "xai_count": len(res["xai_bundles"]),
        }

    @app.websocket("/ws/alerts")
    async def ws_alerts(websocket: WebSocket) -> None:
        await ws_manager.connect(websocket)
        try:
            await websocket.send_text(json.dumps({
                "event": "connected",
                "data": {"kpis": orch.store.summary_kpis()},
            }))
            while True:
                try:
                    await asyncio.wait_for(websocket.receive_text(), timeout=30.0)
                except asyncio.TimeoutError:
                    await websocket.send_text(json.dumps({"event": "heartbeat", "data": {}}))
        except WebSocketDisconnect:
            ws_manager.disconnect(websocket)
        except Exception:
            ws_manager.disconnect(websocket)

    return app


def _cli_main() -> int:
    import uvicorn

    cfg = DashboardConfig()
    parser = argparse.ArgumentParser(description="Layer 6 Enterprise SIEM Dashboard Server")
    parser.add_argument("--host", default=cfg.host, help="Loopback bind host; remote access requires configured authentication")
    parser.add_argument("--port", type=int, default=cfg.port, help="Bind port (default 8000)")
    args = parser.parse_args()

    cfg = DashboardConfig(host=args.host, port=args.port)
    ingestion_config = IngestionConfig()
    if cfg.production_mode and ingestion_config.backend != "redis":
        raise ValueError("Production mode requires NIDPS_STREAM_BACKEND=redis.")
    app = create_app(
        orchestrator=PipelineOrchestrator(
            dashboard_config=cfg,
            ingestion_config=ingestion_config,
        )
    )
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


if __name__ == "__main__":
    sys.exit(_cli_main())
