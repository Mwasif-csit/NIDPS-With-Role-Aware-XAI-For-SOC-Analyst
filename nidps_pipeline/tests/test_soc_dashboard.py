import json
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

import fakeredis
from fastapi.testclient import TestClient

_PIPELINE_DIR = Path(__file__).resolve().parent.parent
if str(_PIPELINE_DIR) not in sys.path:
    sys.path.insert(0, str(_PIPELINE_DIR))

from ingestion import IngestionConfig, RedisStreamBroker
from config import ATTACK_ML_CLASS_NAMES
from predictor import NIDPSPipeline
from soc_dashboard import (
    DashboardConfig,
    PipelineOrchestrator,
    SIEMStore,
    SafeIPSEnforcer,
    create_app,
)
from soc_dashboard.backup import create_scheduled_backup
from suricata_layer import SuricataConfig, SuricataEngine


class TestSOCDashboard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.shared_pipeline = NIDPSPipeline(enable_xai=True, enable_window_state=True)

    def setUp(self):
        self.shared_pipeline.reset_window_state()
        self.tmpdir = tempfile.TemporaryDirectory()
        tmp = Path(self.tmpdir.name)
        self.db_path = tmp / "test_siem.db"
        self.rules_path = tmp / "ml_dynamic.rules"
        self.rules_path.write_text("# test dynamic rules\n", encoding="utf-8")

        self.dash_cfg = DashboardConfig(
            db_path=self.db_path,
            validate_suricata_on_approve=False,
            allow_unauthenticated_local_actions=True,
            log_retention_days=30,
        )
        self.ing_cfg = IngestionConfig(backend="redis")
        self.fake_redis = fakeredis.FakeRedis(decode_responses=True)
        self.broker = RedisStreamBroker(self.ing_cfg, redis_client=self.fake_redis)
        self.sur_engine = SuricataEngine(SuricataConfig(dynamic_rules_path=self.rules_path))

        self.orch = PipelineOrchestrator(
            dashboard_config=self.dash_cfg,
            ingestion_config=self.ing_cfg,
            broker=self.broker,
            pipeline_with_xai=self.shared_pipeline,
            suricata_engine=self.sur_engine,
        )
        self.app = create_app(self.orch, enable_live_tail=False)
        self.client = TestClient(self.app)

    def tearDown(self):
        self.orch.store.close()
        self.tmpdir.cleanup()

    def test_remote_dashboard_bind_is_rejected_without_auth(self):
        with self.assertRaisesRegex(ValueError, "Remote dashboard binding is disabled"):
            DashboardConfig(host="0.0.0.0", db_path=self.db_path)

    def test_production_configuration_requires_encrypted_oidc_and_service_credentials(self):
        production_values = {
            "environment": "production",
            "public_base_url": "https://soc.example.test",
            "entra_tenant_id": "123e4567-e89b-12d3-a456-426614174000",
            "entra_client_id": "test-client-id",
            "entra_client_secret": "test-client-secret",
            "ingest_token": "x" * 32,
            "db_path": self.db_path,
        }
        config = DashboardConfig(**production_values)
        self.assertTrue(config.production_mode)
        self.assertTrue(config.oidc_configured)

        invalid_values = dict(production_values)
        invalid_values["ingest_token"] = ""
        with self.assertRaisesRegex(ValueError, "NIDPS_INGEST_TOKEN"):
            DashboardConfig(**invalid_values)

        invalid_values = dict(production_values)
        invalid_values["db_path"] = Path(__file__).resolve().parents[1] / "source-data.db"
        with self.assertRaisesRegex(ValueError, "outside the source repository"):
            DashboardConfig(**invalid_values)

    def test_production_requests_enforce_session_csrf_roles_and_service_token(self):
        cfg = DashboardConfig(
            environment="production",
            public_base_url="https://soc.example.test",
            entra_tenant_id="123e4567-e89b-12d3-a456-426614174000",
            entra_client_id="test-client-id",
            entra_client_secret="test-client-secret",
            ingest_token="x" * 32,
            db_path=self.db_path,
        )
        production_ingestion = IngestionConfig(
            backend="redis",
            redis_url="redis://nidps:test-password@127.0.0.1:6379/0",
        )
        production_orch = PipelineOrchestrator(
            dashboard_config=cfg,
            ingestion_config=production_ingestion,
            broker=self.broker,
            pipeline_with_xai=self.shared_pipeline,
            suricata_engine=self.sur_engine,
        )
        production_app = create_app(production_orch, enable_live_tail=False)
        client = TestClient(
            production_app,
            base_url=cfg.public_base_url,
            follow_redirects=False,
            client=("127.0.0.1", 54321),
        )
        try:
            self.assertEqual(client.get("/").status_code, 303)
            self.assertEqual(client.get("/api/alerts").status_code, 401)

            session_token = "server-side-tier1-session"
            csrf_token = "session-csrf-token"
            production_orch.store.save_auth_session(
                session_token,
                {
                    "user": {"sub": "analyst-1", "name": "Analyst", "role": "tier1"},
                    "csrf_token": csrf_token,
                },
                time.time() + 3600,
            )
            client.cookies.set(
                "__Host-defenseguard_session",
                session_token,
                domain="soc.example.test",
                path="/",
            )
            session_response = client.get("/api/session")
            self.assertEqual(session_response.status_code, 200)
            self.assertEqual(session_response.json()["user"]["role"], "tier1")

            denied_csrf = client.post(
                "/api/rules/999/revoke",
                headers={"Origin": cfg.public_base_url, "X-CSRF-Token": "wrong"},
            )
            self.assertEqual(denied_csrf.status_code, 403)
            denied_role = client.post(
                "/api/rules/999/revoke",
                headers={"Origin": cfg.public_base_url, "X-CSRF-Token": csrf_token},
            )
            self.assertEqual(denied_role.status_code, 403)
            denied_escalation = client.post(
                "/api/alerts/nonexistent/approve",
                json={"role": "tier3", "ttl_minutes": 30},
                headers={"Origin": cfg.public_base_url, "X-CSRF-Token": csrf_token},
            )
            self.assertEqual(denied_escalation.status_code, 403)
            system_logs, _ = production_orch.store.list_logs(category="system")
            self.assertTrue(any(log["event_type"] == "role_action_rejected" for log in system_logs))

            remote_client = TestClient(
                production_app,
                base_url=cfg.public_base_url,
                follow_redirects=False,
                client=("203.0.113.10", 54323),
            )
            remote_client.cookies.set(
                "__Host-defenseguard_session",
                session_token,
                domain="soc.example.test",
                path="/",
            )
            remote_health = remote_client.get(
                "/api/health",
                headers={"X-Forwarded-Proto": "https"},
            ).json()
            remote_tls = next(
                check for check in remote_health["production_readiness"]["checks"]
                if check["name"] == "TLS termination"
            )
            self.assertEqual(remote_tls["status"], "NOT_VERIFIED")

            health = client.get("/api/health", headers={"X-Forwarded-Proto": "https"}).json()
            check_statuses = {
                check["name"]: check["status"]
                for check in health["production_readiness"]["checks"]
            }
            self.assertEqual(check_statuses["TLS termination"], "PASS")
            self.assertEqual(check_statuses["Entra role authorization"], "PASS")
            self.assertEqual(check_statuses["Database backup"], "BLOCKED")
            self.assertEqual(check_statuses["Disaster recovery restore test"], "BLOCKED")
            self.assertEqual(check_statuses["Model validation and calibration"], "BLOCKED")
            self.assertEqual(check_statuses["Single-node availability risk"], "BLOCKED")
            self.assertEqual(check_statuses["Durable stream broker"], "BLOCKED")
            self.assertEqual(health["production_readiness"]["status"], "NOT_PRODUCTION_READY")

            production_orch.store.delete_auth_session(session_token)
            production_orch.store.save_decision({
                "decision_id": "role-approval-test",
                "src_ip": "185.220.101.44",
                "dst_port": 80,
                "proto": "TCP",
                "final_verdict": "DUAL_CONFIRMED_ATTACK",
                "canonical_attack_class": "web-attack",
            })
            tier2_token = "server-side-tier2-session"
            tier2_csrf = "tier2-csrf-token"
            production_orch.store.save_auth_session(
                tier2_token,
                {
                    "user": {"sub": "analyst-2", "name": "Responder", "role": "tier2"},
                    "csrf_token": tier2_csrf,
                },
                time.time() + 3600,
            )
            client.cookies.set(
                "__Host-defenseguard_session",
                tier2_token,
                domain="soc.example.test",
                path="/",
            )
            approved = client.post(
                "/api/alerts/role-approval-test/approve",
                json={"role": "tier3", "ttl_minutes": 30},
                headers={"Origin": cfg.public_base_url, "X-CSRF-Token": tier2_csrf},
            )
            self.assertEqual(approved.status_code, 200)
            rule = approved.json()["rule"]
            self.assertEqual(rule["approved_by_role"], "tier2")

            production_orch.store.delete_auth_session(tier2_token)
            tier3_token = "server-side-tier3-session"
            tier3_csrf = "tier3-csrf-token"
            production_orch.store.save_auth_session(
                tier3_token,
                {
                    "user": {"sub": "analyst-3", "name": "Administrator", "role": "tier3"},
                    "csrf_token": tier3_csrf,
                },
                time.time() + 3600,
            )
            client.cookies.set(
                "__Host-defenseguard_session",
                tier3_token,
                domain="soc.example.test",
                path="/",
            )
            revoked = client.post(
                f"/api/rules/{rule['id']}/revoke",
                headers={"Origin": cfg.public_base_url, "X-CSRF-Token": tier3_csrf},
            )
            self.assertEqual(revoked.status_code, 200)

            ingest_client = TestClient(
                production_app,
                base_url=cfg.public_base_url,
                follow_redirects=False,
                client=("127.0.0.1", 54322),
            )
            denied_ingest = ingest_client.post(
                "/api/ingest/eve",
                json={"lines": []},
                headers={"Authorization": "Bearer invalid-token"},
            )
            self.assertEqual(denied_ingest.status_code, 401)
            system_logs, _ = production_orch.store.list_logs(category="system")
            self.assertTrue(any(log["event_type"] == "service_ingest_rejected" for log in system_logs))

            ingest_response = ingest_client.post(
                "/api/ingest/eve",
                json={"lines": []},
                headers={"Authorization": f"Bearer {cfg.ingest_token}"},
            )
            self.assertEqual(ingest_response.status_code, 200)

            logout = client.post(
                "/auth/logout",
                headers={"Origin": cfg.public_base_url, "X-CSRF-Token": tier3_csrf},
            )
            self.assertEqual(logout.status_code, 200)
            self.assertIn("Secure", logout.headers["set-cookie"])
            self.assertEqual(production_orch.store.count_authenticated_sessions(), 0)
        finally:
            production_orch.store.close()

    def test_database_backup_and_model_release_evidence_are_verified(self):
        backup_dir = Path(self.tmpdir.name) / "backups"
        self.orch.store.save_system_log("INFO", "test", "backup", "backup test marker")
        self.dash_cfg.backup_dir = backup_dir
        backup_path = create_scheduled_backup(self.dash_cfg)
        self.assertTrue(backup_path.is_file())
        self.assertEqual(self.orch._backup_check()["status"], "PASS")
        bad_backup_dir = Path(self.tmpdir.name) / "invalid-backup"
        bad_backup_dir.mkdir()
        (bad_backup_dir / "siem-invalid.sqlite3").write_text("not a database", encoding="utf-8")
        self.dash_cfg.backup_dir = bad_backup_dir
        self.assertEqual(self.orch._backup_check()["status"], "FAIL")
        self.dash_cfg.backup_dir = backup_dir
        self.assertEqual(self.orch._backup_check()["status"], "PASS")
        self.assertEqual(self.orch._restore_test_check()["status"], "BLOCKED")
        restore_test_at = datetime.now(timezone.utc).isoformat()
        self.dash_cfg.last_restore_test_at = restore_test_at
        self.assertEqual(self.orch._restore_test_check()["status"], "PASS")
        self.dash_cfg.last_restore_test_at = "2000-01-01T00:00:00+00:00"
        self.assertEqual(self.orch._restore_test_check()["status"], "BLOCKED")

        now = datetime.now(timezone.utc).isoformat()
        report_path = Path(self.tmpdir.name) / "model-validation.json"
        report = {
            "schema_version": 1,
            "release_id": "test-release",
            "evaluated_at": now,
            "model_artifacts": self.orch._model_artifact_hashes,
            "dataset": {"dataset_id": "independent-test", "independent_test_set": True},
            "metrics": {
                "binary": {"false_positive_rate": 0.01},
                "multiclass": {
                    "macro_f1": 0.9,
                    "per_class_recall": {name: 0.8 for name in ATTACK_ML_CLASS_NAMES},
                },
                "calibration": {"expected_calibration_error": 0.02},
            },
            "approval": {"status": "approved", "reviewer": "SOC reviewer", "approved_at": now},
        }
        report_path.write_text(json.dumps(report), encoding="utf-8")
        self.dash_cfg.model_validation_report = report_path
        self.assertEqual(self.orch._model_validation_check()["status"], "PASS")

        report["model_artifacts"] = {"unrecognized": "hash-mismatch"}
        report_path.write_text(json.dumps(report), encoding="utf-8")
        self.assertEqual(self.orch._model_validation_check()["status"], "BLOCKED")

    def test_api_mutations_are_disabled_without_auth_by_default(self):
        self.assertFalse(DashboardConfig(db_path=self.db_path).allow_unauthenticated_local_actions)
        self.orch.dashboard_config.allow_unauthenticated_local_actions = False
        response = self.client.post("/api/ingest/eve", json={"lines": []})
        self.assertEqual(response.status_code, 503)
        self.orch.dashboard_config.allow_unauthenticated_local_actions = True

    def test_enforcer_allowlist_and_approve_revoke(self):
        enforcer = SafeIPSEnforcer(self.dash_cfg, self.orch.store, self.sur_engine)

        # Allowlisted IPs must be rejected
        with self.assertRaises(ValueError):
            enforcer.approve_and_enforce({"decision_id": "d1", "src_ip": "127.0.0.1", "final_verdict": "ML_EVASION_ATTACK"})
        with self.assertRaises(ValueError):
            enforcer.approve_and_enforce({"decision_id": "d2", "src_ip": "8.8.8.8", "final_verdict": "ML_EVASION_ATTACK"})

        # Valid attacker IP succeeds and revokes cleanly
        rule = enforcer.approve_and_enforce(
            {
                "decision_id": "d3",
                "src_ip": "185.220.101.44",
                "dst_port": 80,
                "proto": "TCP",
                "final_verdict": "DUAL_CONFIRMED_ATTACK",
                "canonical_attack_class": "web-attack",
            },
            approved_by_role="tier2",
            ttl_minutes=15,
        )
        self.assertEqual(rule["status"], "ACTIVE")
        self.assertGreaterEqual(rule["sid"], 9001000)
        self.assertIn(f"sid:{rule['sid']};", self.rules_path.read_text(encoding="utf-8"))

        revoked = enforcer.revoke_rule(rule["id"])
        self.assertEqual(revoked["status"], "REVOKED")
        self.assertNotIn(f"sid:{rule['sid']};", self.rules_path.read_text(encoding="utf-8"))

    def test_rest_api_6_layer_simulate_roles_approve_and_feedback(self):
        # 1. Index HTML
        r_home = self.client.get("/")
        self.assertEqual(r_home.status_code, 200)
        self.assertIn("Defense Guard", r_home.text)
        self.assertIn('id="tab-logs"', r_home.text)

        # 2. 6-Layer Health
        r_health = self.client.get("/api/health")
        self.assertEqual(r_health.status_code, 200)
        health = r_health.json()
        layers = health["layers"]
        self.assertEqual(health["production_readiness"]["status"], "NOT_PRODUCTION_READY")
        self.assertEqual(health["security"]["authentication"], "not_configured")
        self.assertTrue(health["security"]["local_mutations_enabled"])
        for key in (
            "layer1_suricata",
            "layer2_ingestion",
            "layer3_ml_inference",
            "layer4_decision_fusion",
            "layer5_async_xai",
            "layer6_siem_dashboard",
        ):
            self.assertIn(key, layers)

        # 3. Verify simulation endpoint removed & ingest live eve.json lines across all 6 layers
        self.assertEqual(self.client.post("/api/simulate").status_code, 404)
        live_lines = [
            json.dumps({
                "event_type": "alert",
                "flow_id": 7701,
                "timestamp": "2026-12-08T08:10:00Z",
                "src_ip": "185.220.101.44",
                "dest_ip": "10.0.0.15",
                "src_port": 44123,
                "dest_port": 80,
                "proto": "TCP",
                "alert": {"signature_id": 2024901, "signature": "ET WEB_SERVER SQLi", "category": "Web Application Attack", "severity": 1, "action": "allowed"},
            }),
            json.dumps({
                "event_type": "flow",
                "flow_id": 7701,
                "timestamp": "2026-12-08T08:10:01Z",
                "src_ip": "185.220.101.44",
                "dest_ip": "10.0.0.15",
                "src_port": 44123,
                "dest_port": 80,
                "proto": "TCP",
                "flow": {"age": 0.08, "pkts_toserver": 5, "pkts_toclient": 2, "bytes_toserver": 850, "bytes_toclient": 320},
                "tcp": {"syn": True, "ack": True, "psh": True},
            }),
            json.dumps({
                "event_type": "flow",
                "flow_id": 7702,
                "timestamp": "2026-12-08T08:10:02Z",
                "src_ip": "192.168.1.17",
                "dest_ip": "1.1.1.1",
                "src_port": 55432,
                "dest_port": 443,
                "proto": "TCP",
                "flow": {"age": 1.25, "pkts_toserver": 12, "pkts_toclient": 18, "bytes_toserver": 1500, "bytes_toclient": 18000},
                "tcp": {"syn": True, "ack": True, "psh": True, "fin": True},
            }),
        ]
        r_ing = self.client.post("/api/ingest/eve", json={"lines": live_lines})
        self.assertEqual(r_ing.status_code, 200)
        ing_data = r_ing.json()
        self.assertEqual(ing_data["decisions_count"], 2)
        self.assertGreaterEqual(ing_data["xai_count"], 1)

        network_page = self.client.get(
            "/api/logs",
            params={"limit": 2, "category": "network"},
        ).json()
        self.assertEqual(network_page["total"], 3)
        self.assertEqual(network_page["count"], 2)
        self.assertEqual(network_page["retention_days"], 30)
        self.assertTrue(all(item["category"] == "network" for item in network_page["items"]))
        next_network_page = self.client.get(
            "/api/logs",
            params={"limit": 2, "offset": 2, "category": "network"},
        ).json()
        self.assertEqual(next_network_page["count"], 1)
        log_detail = self.client.get(
            "/api/logs/detail",
            params={"log_id": network_page["items"][0]["log_id"]},
        )
        self.assertEqual(log_detail.status_code, 200)
        self.assertIn("event_type", log_detail.json()["details"])
        self.assertGreater(
            self.client.get("/api/logs", params={"category": "system"}).json()["total"],
            0,
        )
        self.assertEqual(self.client.get("/api/logs", params={"category": "invalid"}).status_code, 400)

        # 4. List Alerts & Inspect Role-Aware Views (Tier-1, Tier-2, Tier-3)
        r_alerts = self.client.get("/api/alerts")
        self.assertEqual(r_alerts.status_code, 200)
        items = r_alerts.json()["items"]
        self.assertEqual(len(items), 2)

        r_threats = self.client.get("/api/alerts?threats_only=true")
        threat_items = r_threats.json()["items"]
        self.assertTrue(threat_items)
        self.assertTrue(all(x["final_verdict"] != "BENIGN" for x in threat_items))

        kpis = self.client.get("/api/kpis").json()
        self.assertEqual(kpis["decisions_last_24h"], 2)
        self.assertEqual(kpis["threat_decisions_last_24h"], 1)

        non_benign = next(x for x in items if x["final_verdict"] != "BENIGN")
        did = non_benign["decision_id"]

        r_t1 = self.client.get(f"/api/alerts/{did}?role=tier1").json()
        r_t2 = self.client.get(f"/api/alerts/{did}?role=tier2").json()
        r_t3 = self.client.get(f"/api/alerts/{did}?role=tier3").json()
        self.assertIn("headline", r_t1["role_view"])
        self.assertIn("enforcement_templates", r_t2["role_view"])
        self.assertIn("latency_breakdown_ms", r_t3["role_view"])

        # 5. Approve & Enforce IPS Rule + Revoke
        r_app = self.client.post(f"/api/alerts/{did}/approve", json={"role": "tier2", "ttl_minutes": 30})
        self.assertEqual(r_app.status_code, 200)
        rule_id = r_app.json()["rule"]["id"]

        r_rules = self.client.get("/api/rules?active_only=true").json()
        self.assertEqual(r_rules["count"], 1)

        r_rev = self.client.post(f"/api/rules/{rule_id}/revoke")
        self.assertEqual(r_rev.status_code, 200)
        self.assertEqual(r_rev.json()["rule"]["status"], "REVOKED")

        # 6. Analyst Feedback + Export + Analytics
        r_fb = self.client.post(
            f"/api/alerts/{did}/feedback",
            json={"label": "CONFIRMED_ATTACK", "role": "tier1", "notes": "Verified SQLi payload"},
        )
        self.assertEqual(r_fb.status_code, 200)
        self.assertEqual(r_fb.json()["feedback"]["label"], "CONFIRMED_ATTACK")

        r_fb_list = self.client.get("/api/feedback")
        self.assertEqual(r_fb_list.status_code, 200)
        self.assertEqual(r_fb_list.json()["count"], 1)

        r_fb_exp = self.client.get("/api/feedback/export")
        self.assertEqual(r_fb_exp.status_code, 200)
        self.assertEqual(r_fb_exp.json()["count"], 1)

        r_ana = self.client.get("/api/analytics")
        self.assertEqual(r_ana.status_code, 200)
        ana = r_ana.json()
        self.assertIn("severity_breakdown", ana)
        self.assertIn("top_source_ips", ana)
        self.assertIn("top_target_ports", ana)
        self.assertIn("mitre_breakdown", ana)
        self.assertIn("protocol_breakdown", ana)
        self.assertIn("network_edges", ana)
        self.assertIn("threat_origins", ana)
        self.assertIn("risk_histogram", ana)
        self.assertIn("posture_score", ana)
        self.assertIn("recent_incidents", ana)
        self.assertGreater(len(ana["timeline"]), 0)
        self.assertGreater(len(ana["protocol_breakdown"]), 0)
        self.assertGreater(len(ana["network_edges"]), 0)
        self.assertTrue(0 <= ana["posture_score"] <= 100)

        r_proto = self.client.get("/api/alerts?proto=TCP")
        self.assertEqual(r_proto.status_code, 200)
        self.assertEqual(r_proto.json()["count"], 2)

        r_csv = self.client.get("/api/alerts/export.csv?threats_only=true")
        self.assertEqual(r_csv.status_code, 200)
        self.assertIn("text/csv", r_csv.headers["content-type"])
        self.assertIn("decision_id,timestamp,severity", r_csv.text)
        self.assertIn("185.220.101.44", r_csv.text)

        # 7. Splunk-style SPL Search & Time Window
        r_spl = self.client.get("/api/spl/search", params={"q": "index=nidps verdict!=BENIGN proto=TCP", "window": 3600})
        self.assertEqual(r_spl.status_code, 200)
        spl_data = r_spl.json()
        self.assertEqual(spl_data["mode"], "events")
        self.assertEqual(spl_data["total_matched"], 1)
        self.assertTrue(len(spl_data["fields"]) >= 5)

        r_spl_stats = self.client.get(
            "/api/spl/search",
            params={"q": "index=nidps verdict!=BENIGN | stats count max(risk_score) by src_ip"},
        )
        self.assertEqual(r_spl_stats.status_code, 200)
        stats_data = r_spl_stats.json()
        self.assertEqual(stats_data["mode"], "stats")
        self.assertEqual(stats_data["stats_rows"][0]["src_ip"], "185.220.101.44")
        self.assertEqual(stats_data["stats_rows"][0]["count"], 1)

        r_spl_top = self.client.get("/api/spl/search", params={"q": "index=nidps verdict!=BENIGN | top dst_port"})
        self.assertEqual(r_spl_top.status_code, 200)
        self.assertEqual(r_spl_top.json()["mode"], "stats")

        r_spl_safe = self.client.get("/api/spl/search", params={"q": "unknown_col=1; DROP TABLE decisions;"})
        self.assertEqual(r_spl_safe.status_code, 200)
        self.assertEqual(r_spl_safe.json()["total_matched"], 0)

        self.assertEqual(self.client.get("/api/kpis?window=3600").status_code, 200)
        self.assertEqual(self.client.get("/api/analytics?window=3600").status_code, 200)

    def test_live_eve_tailer_reads_new_lines(self):
        eve_file = Path(self.tmpdir.name) / "live_eve.json"
        eve_file.write_text("", encoding="utf-8")
        self.orch.suricata.config.eve_path = eve_file
        self.orch.seek_eve_to_end()

        self.assertEqual(self.orch.read_new_eve_lines(), [])
        with eve_file.open("a", encoding="utf-8") as fh:
            fh.write('{"event_type":"flow","flow_id":1}\n')
        new_lines = self.orch.read_new_eve_lines()
        self.assertEqual(len(new_lines), 1)
        self.assertEqual(self.orch.read_new_eve_lines(), [])

    def test_websocket_live_stream(self):
        with self.client.websocket_connect("/ws/alerts") as ws:
            hello = ws.receive_json()
            self.assertEqual(hello["event"], "connected")
            line = json.dumps({
                "event_type": "flow",
                "flow_id": 7709,
                "timestamp": "2026-12-08T08:11:00Z",
                "src_ip": "192.168.1.17",
                "dest_ip": "1.1.1.1",
                "src_port": 55433,
                "dest_port": 443,
                "proto": "TCP",
                "flow": {"age": 1.0, "pkts_toserver": 10, "pkts_toclient": 12, "bytes_toserver": 1200, "bytes_toclient": 12000},
                "tcp": {"syn": True, "ack": True, "psh": True, "fin": True},
            })
            self.client.post("/api/ingest/eve", json={"lines": [line]})
            update = ws.receive_json()
            self.assertEqual(update["event"], "batch_processed")
            self.assertEqual(update["data"]["decisions_count"], 1)

    def test_log_retention_prunes_decisions_and_raw_system_events(self):
        store = SIEMStore(Path(self.tmpdir.name) / "retention.db", log_retention_days=1)
        try:
            store.save_decision({
                "decision_id": "expired-decision",
                "flow_id": 1,
                "severity": "INFO",
                "final_verdict": "BENIGN",
                "canonical_attack_class": "benign",
            })
            store.save_xai_bundle({"decision_id": "expired-decision", "flow_id": 1, "roles": {}})
            store.save_network_event_logs([json.dumps({"event_type": "flow", "flow_id": 1})])
            store.save_system_log("INFO", "test", "started", "test service event")
            expired_at = time.time() - (2 * 24 * 60 * 60)
            with store._lock:
                store._conn.execute("UPDATE decisions SET created_at = ?", (expired_at,))
                store._conn.execute("UPDATE xai_bundles SET created_at = ?", (expired_at,))
                store._conn.execute("UPDATE event_logs SET created_at = ?", (expired_at,))
                store._conn.commit()
            store.prune_expired_logs(force=True)
            _, total = store.list_logs()
            self.assertEqual(total, 0)
            self.assertIsNone(store.get_decision_detail("expired-decision"))
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
