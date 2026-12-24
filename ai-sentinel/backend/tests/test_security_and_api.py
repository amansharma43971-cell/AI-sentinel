"""Automated backend security, auth, RBAC, WS ticket, retention & API test suite."""

from __future__ import annotations

import os
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app.core.middleware import auth_rate_limiter
from app.database.session import SessionLocal
from app.main import app
from app.models.models import AuthAuditLog, Report, User


class TestAISentinelV2(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._cm = TestClient(app)
        cls.client = cls._cm.__enter__()
        pw = os.environ.get("ADMIN_PASSWORD", "SentinelAdmin!2026")
        login_res = cls.client.post("/api/auth/login", json={"username": "admin", "password": pw})
        assert login_res.status_code == 200, login_res.text
        data = login_res.json()
        cls.admin_token = data["access_token"]
        cls.admin_refresh = data["refresh_token"]
        cls.admin_headers = {"Authorization": f"Bearer {cls.admin_token}"}

        # Register a temporary analyst for RBAC & settings isolation tests
        auth_rate_limiter._hits.clear()
        reg = cls.client.post(
            "/api/auth/register",
            json={
                "username": "_test_analyst",
                "email": "_test_analyst@aisentinel.local",
                "password": "StrongPassword!99",
            },
        )
        assert reg.status_code == 201, reg.text
        cls.analyst_id = reg.json()["user"]["id"]
        cls.analyst_headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}

    @classmethod
    def tearDownClass(cls) -> None:
        # Remove temporary test records & any generated test report files
        db = SessionLocal()
        try:
            for r in db.query(Report).filter(Report.generated_by == "admin").all():
                p = Path(r.file_path)
                if p.exists():
                    p.unlink()
                db.delete(r)
            db.query(User).filter(User.username == "_test_analyst").delete()
            db.query(AuthAuditLog).filter(AuthAuditLog.username == "_test_analyst").delete()
            db.commit()
        finally:
            db.close()
        cls._cm.__exit__(None, None, None)

    def test_01_security_headers_present(self) -> None:
        res = self.client.get("/api/health")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(res.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(res.headers.get("Referrer-Policy"), "strict-origin-when-cross-origin")

    def test_02_auth_cache_control_no_store(self) -> None:
        res = self.client.get("/api/auth/me", headers=self.admin_headers)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.headers.get("Cache-Control"), "no-store")

    def test_03_settings_rbac_and_email_uniqueness(self) -> None:
        # Analyst blocked from changing global system settings
        bad_global = self.client.put(
            "/api/settings",
            headers=self.analyst_headers,
            json={"retention_days": 5},
        )
        self.assertEqual(bad_global.status_code, 403)

        # Analyst blocked from hijacking admin email (409 instead of 500!)
        admin_me = self.client.get("/api/auth/me", headers=self.admin_headers).json()
        dup_email = self.client.put(
            "/api/settings",
            headers=self.analyst_headers,
            json={"email": admin_me["email"]},
        )
        self.assertEqual(dup_email.status_code, 409)

        # Analyst CAN update their own full name
        ok_name = self.client.put(
            "/api/settings",
            headers=self.analyst_headers,
            json={"full_name": "Updated Analyst"},
        )
        self.assertEqual(ok_name.status_code, 200)

    def test_04_refresh_returns_real_session_id(self) -> None:
        auth_rate_limiter._hits.clear()
        login = self.client.post(
            "/api/auth/login",
            json={"username": "_test_analyst", "password": "StrongPassword!99"},
        )
        self.assertEqual(login.status_code, 200)
        sid = login.json()["session_id"]
        rt = login.json()["refresh_token"]
        self.assertGreater(sid, 0)

        ref = self.client.post("/api/auth/refresh", json={"refresh_token": rt})
        self.assertEqual(ref.status_code, 200)
        self.assertEqual(ref.json()["session_id"], sid)

        # Old refresh token rejected
        replay = self.client.post("/api/auth/refresh", json={"refresh_token": rt})
        self.assertEqual(replay.status_code, 401)

    def test_05_ws_ticket_single_use(self) -> None:
        t_res = self.client.post("/api/auth/ws-ticket", headers=self.admin_headers)
        self.assertEqual(t_res.status_code, 200)
        ticket = t_res.json()["ticket"]

        with self.client.websocket_connect(f"/api/ws/events?ticket={ticket}") as ws:
            msg = ws.receive_json()
            self.assertEqual(msg["type"], "connected")

        # Reusing the same ticket MUST fail with policy violation (1008)
        with self.assertRaises(Exception):
            with self.client.websocket_connect(f"/api/ws/events?ticket={ticket}") as ws:
                ws.receive_json()

    def test_06_report_lifecycle_and_delete(self) -> None:
        exp = self.client.get("/api/reports/export?format=pdf&period=daily", headers=self.admin_headers)
        self.assertEqual(exp.status_code, 200)
        self.assertTrue(exp.content.startswith(b"%PDF-"))

        items = self.client.get("/api/reports", headers=self.admin_headers).json()["items"]
        self.assertGreaterEqual(len(items), 1)
        rid = items[0]["id"]

        # Analyst cannot delete reports
        self.assertEqual(self.client.delete(f"/api/reports/{rid}", headers=self.analyst_headers).status_code, 403)
        # Admin can delete
        self.assertEqual(self.client.delete(f"/api/reports/{rid}", headers=self.admin_headers).status_code, 200)

    def test_07_retention_prune_and_training_status(self) -> None:
        pr = self.client.post("/api/admin/db/prune", headers=self.admin_headers)
        self.assertEqual(pr.status_code, 200)
        self.assertIn("retention_days", pr.json())

        ts = self.client.get("/api/model/training-status", headers=self.admin_headers)
        self.assertEqual(ts.status_code, 200)
        self.assertEqual(ts.json()["status"], "idle")


if __name__ == "__main__":
    unittest.main()
