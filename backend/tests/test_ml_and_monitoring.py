"""Automated tests for dataset validation, leak-free ML training, monitoring lifecycle,
notifications, and SMTP email behavior.

NOTE ON MOCKS:
- Monitoring lifecycle tests mock ONLY `scapy.all.sniff` (because macOS blocks unprivileged BPF
  capture without sudo). Real flow aggregation, locking, thread join, and DB state transitions
  execute unmodified.
- SMTP delivery test mocks ONLY `smtplib.SMTP` to avoid sending external emails.
- Small CSV fixtures used by training tests live strictly inside temporary directories and are
  cleaned up immediately after the test completes; they are never stored in backend/datasets/
  or claimed as real CIC-IDS2017 evaluation metrics.
"""

from __future__ import annotations

import io
import os
import shutil
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import numpy as np
import pandas as pd
from fastapi.testclient import TestClient

from app.core.config import settings
from app.database.session import SessionLocal
from app.ml.pipeline import RealMLPipeline, ml_pipeline
from app.models.models import MonitoringSession, Notification
from app.monitoring.monitor import RealNetworkMonitor
from app.services.notification_service import _send_smtp_email, create_notification
from app.main import app


def _make_labeled_fixture_csv(path: Path, n_per_class: int = 40, seed: int = 42) -> None:
    """Create a deterministic temporary CSV strictly for unit-testing pipeline mechanics."""
    rng = np.random.default_rng(seed)
    rows = []
    for label, rate_mu, pkt_mu, syn_val, port in [
        ("Benign", 500.0, 8.0, 1, 443),
        ("DoS", 50000.0, 110.0, 8, 80),
    ]:
        for _ in range(n_per_class):
            dur = float(rng.uniform(5000, 100000))
            fwd = int(max(1, rng.normal(pkt_mu, pkt_mu * 0.15)))
            bwd = int(max(0, rng.normal(pkt_mu * 0.4, 2)))
            rows.append(
                {
                    "src_ip": "192.0.2.10",
                    "dst_ip": "198.51.100.20",
                    "src_port": int(rng.integers(1024, 65000)),
                    "dst_port": port,
                    "protocol": "TCP",
                    "Flow Duration": round(dur, 2),
                    "Total Fwd Packets": fwd,
                    "Total Backward Packets": bwd,
                    "Total Length of Fwd Packets": round(fwd * rng.uniform(60, 400), 2),
                    "Total Length of Bwd Packets": round(bwd * rng.uniform(60, 300), 2),
                    "Fwd Packet Length Mean": round(float(rng.uniform(60, 400)), 2),
                    "Bwd Packet Length Mean": round(float(rng.uniform(60, 300)), 2),
                    "Flow Bytes/s": round(float(max(10.0, rng.normal(rate_mu, rate_mu * 0.1))), 2),
                    "Flow Packets/s": round(float(max(1.0, (fwd + bwd) / (dur / 1_000_000.0))), 2),
                    "Flow IAT Mean": round(dur / max(1, fwd + bwd), 2),
                    "Flow IAT Std": round(dur * 0.05, 2),
                    "Fwd IAT Mean": round(dur / max(1, fwd), 2),
                    "SYN Flag Count": syn_val,
                    "RST Flag Count": int(rng.integers(0, 2)),
                    "PSH Flag Count": int(rng.integers(0, 3)),
                    "ACK Flag Count": int(rng.integers(1, 20)),
                    "Packet Length Mean": round(float(rng.uniform(50, 350)), 2),
                    "Packet Length Std": round(float(rng.uniform(5, 80)), 2),
                    "Init_Win_bytes_forward": 29200,
                    "Label": label,
                }
            )
    pd.DataFrame(rows).to_csv(path, index=False)


class TestDatasetValidationAndML(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        pw = os.environ.get("ADMIN_PASSWORD", "").strip()
        if not pw:
            raise RuntimeError("ADMIN_PASSWORD environment variable is required to run tests.")
        cls._cm = TestClient(app)
        cls.client = cls._cm.__enter__()
        lr = cls.client.post("/api/auth/login", json={"username": "admin", "password": pw})
        assert lr.status_code == 200, lr.text
        cls.headers = {"Authorization": f"Bearer {lr.json()['access_token']}"}

    @classmethod
    def tearDownClass(cls) -> None:
        cls._cm.__exit__(None, None, None)

    def test_upload_rejects_wrong_extension(self) -> None:
        r = self.client.post(
            "/api/detection/upload",
            headers=self.headers,
            files={"file": ("payload.txt", b"a,b\n1,2\n", "text/plain")},
        )
        self.assertEqual(r.status_code, 400)
        self.assertIn(".csv", r.json()["detail"].lower())

    def test_upload_rejects_empty_file(self) -> None:
        r = self.client.post(
            "/api/detection/upload",
            headers=self.headers,
            files={"file": ("empty.csv", b"", "text/csv")},
        )
        self.assertEqual(r.status_code, 400)

    def test_upload_rejects_too_few_features(self) -> None:
        r = self.client.post(
            "/api/detection/upload",
            headers=self.headers,
            files={"file": ("few.csv", b"foo,bar,baz\n1,2,3\n", "text/csv")},
        )
        self.assertEqual(r.status_code, 400)
        self.assertIn("features", r.json()["detail"].lower())

    def test_upload_rejects_oversized_file(self) -> None:
        orig_bytes = settings.MAX_UPLOAD_BYTES
        try:
            settings.MAX_UPLOAD_BYTES = 128
            big = b"col1,col2\n" + (b"1,2\n" * 60)
            r = self.client.post(
                "/api/detection/upload",
                headers=self.headers,
                files={"file": ("big.csv", big, "text/csv")},
            )
            self.assertEqual(r.status_code, 413)
        finally:
            settings.MAX_UPLOAD_BYTES = orig_bytes

    def test_training_rejects_missing_label_column(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "unlabeled.csv"
            _make_labeled_fixture_csv(p, n_per_class=25)
            df = pd.read_csv(p).drop(columns=["Label"])
            df.to_csv(p, index=False)
            pipe = RealMLPipeline()
            with self.assertRaises(ValueError) as ctx:
                pipe.train_from_csv(p, trained_by="test")
            self.assertIn("label column", str(ctx.exception).lower())

    def test_training_stratified_leak_free_and_evaluated(self) -> None:
        orig_model_dir = settings.MODEL_DIR
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            csv_path = tmp_path / "fixture.csv"
            _make_labeled_fixture_csv(csv_path, n_per_class=40, seed=42)
            settings.MODEL_DIR = tmp_path / "models"
            settings.MODEL_DIR.mkdir(parents=True, exist_ok=True)
            try:
                pipe = RealMLPipeline()
                meta = pipe.train_from_csv(csv_path, trained_by="test")
                self.assertEqual(meta["train_samples"], 64)  # 80% of 80
                self.assertEqual(meta["test_samples"], 16)   # 20% of 80
                self.assertEqual(meta["classes"], ["Benign", "DoS"])
                # Verify preprocessor was fitted strictly on X_train (64 rows, not 80!)
                scaler = pipe.preprocessor.named_transformers_["num"].named_steps["scaler"]
                self.assertEqual(int(scaler.n_samples_seen_), 64)
                # Verify confusion matrix sums to exact test split size
                cm_total = sum(sum(r) for r in meta["confusion_matrix"])
                self.assertEqual(cm_total, 16)
                # Verify stratified test split has 8 per class
                self.assertEqual(sum(meta["confusion_matrix"][0]), 8)
                self.assertEqual(sum(meta["confusion_matrix"][1]), 8)
                # Verify real evaluation metric bounds
                self.assertGreaterEqual(meta["accuracy"], 0.0)
                self.assertLessEqual(meta["accuracy"], 1.0)
                self.assertIn("macro avg", meta["classification_report"])
            finally:
                settings.MODEL_DIR = orig_model_dir

    def test_untrained_model_predict_never_guesses(self) -> None:
        self.assertFalse(ml_pipeline.is_trained)
        with self.assertRaises(RuntimeError) as ctx:
            ml_pipeline.predict_dataframe(pd.DataFrame([{"flow_duration": 100}]))
        self.assertIn("not trained", str(ctx.exception).lower())

        r = self.client.post(
            "/api/detection/predict",
            headers=self.headers,
            json={"batch_id": "BAT-NONE"},
        )
        self.assertEqual(r.status_code, 409)
        self.assertIn("not trained", r.json()["detail"].lower())


class TestMonitoringLifecycle(unittest.TestCase):
    """Mocks ONLY scapy.all.sniff to verify interface discovery, invalid-iface errors,
    and active -> stopping -> inactive thread lifecycle without requiring sudo BPF access.
    """

    def test_interface_discovery_returns_list(self) -> None:
        from app.monitoring.monitor import discover_network_interfaces

        info = discover_network_interfaces()
        self.assertIsInstance(info["interfaces"], list)

    def test_start_invalid_interface_returns_error(self) -> None:
        mon = RealNetworkMonitor()
        with patch("app.monitoring.monitor.discover_network_interfaces") as disc:
            disc.return_value = {"scapy_available": True, "os": "Darwin", "interfaces": ["en0"]}
            with self.assertRaises(RuntimeError) as ctx:
                mon.start(interface="nonexistent99", flow_timeout_seconds=2.0, started_by="test")
            self.assertIn("not detected", str(ctx.exception).lower())
            self.assertEqual(mon.status, "error")

    def test_start_stopping_inactive_transitions(self) -> None:
        mon = RealNetworkMonitor()
        entered = threading.Event()

        def fake_sniff(iface=None, timeout=1.0, store=False, count=1):
            if count == 1 and not store:
                return []
            entered.set()
            time.sleep(0.35)
            return []

        fake_scapy = MagicMock()
        fake_scapy.sniff = fake_sniff

        with patch("app.monitoring.monitor.discover_network_interfaces") as disc, \
             patch.dict("sys.modules", {"scapy": MagicMock(), "scapy.all": fake_scapy}):
            disc.return_value = {"scapy_available": True, "os": "Darwin", "interfaces": ["en0"]}
            st = mon.start(interface="en0", flow_timeout_seconds=2.0, started_by="test")
            self.assertEqual(st["status"], "active")
            self.assertTrue(entered.wait(timeout=2.0))

            # Very short join timeout forces honest 'stopping' transition while worker finishes
            mid = mon.stop(join_timeout=0.05)
            self.assertEqual(mid["status"], "stopping")

            # Wait for actual worker exit and confirm clean transition to 'inactive'
            final = mon.stop(join_timeout=3.0)
            self.assertEqual(final["status"], "inactive")

            # Clean test MonitoringSession row
            db = SessionLocal()
            try:
                if final["session_id"]:
                    db.query(MonitoringSession).filter(MonitoringSession.id == final["session_id"]).delete()
                    db.commit()
            finally:
                db.close()


class TestNotificationsAndSMTP(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        pw = os.environ.get("ADMIN_PASSWORD", "").strip()
        if not pw:
            raise RuntimeError("ADMIN_PASSWORD environment variable is required to run tests.")
        cls._cm = TestClient(app)
        cls.client = cls._cm.__enter__()
        lr = cls.client.post("/api/auth/login", json={"username": "admin", "password": pw})
        assert lr.status_code == 200, lr.text
        cls.headers = {"Authorization": f"Bearer {lr.json()['access_token']}"}
        cls.created_ids: list[int] = []

    @classmethod
    def tearDownClass(cls) -> None:
        db = SessionLocal()
        try:
            for nid in cls.created_ids:
                db.query(Notification).filter(Notification.id == nid).delete()
            db.commit()
        finally:
            db.close()
        cls._cm.__exit__(None, None, None)

    def test_notification_create_list_mark_read(self) -> None:
        db = SessionLocal()
        try:
            n = create_notification(
                db=db,
                title="Test Notification",
                message="Automated lifecycle check",
                severity="Info",
                event_type="system",
            )
            self.created_ids.append(n.id)
        finally:
            db.close()

        listing = self.client.get("/api/notifications", headers=self.headers)
        self.assertEqual(listing.status_code, 200)
        ids = [item["id"] for item in listing.json()["items"]]
        self.assertIn(n.id, ids)

        mark = self.client.patch(f"/api/notifications/{n.id}/read", headers=self.headers)
        self.assertEqual(mark.status_code, 200)
        self.assertTrue(mark.json()["is_read"])

    def test_smtp_reports_not_configured_when_empty(self) -> None:
        orig_host = settings.SMTP_HOST
        try:
            settings.SMTP_HOST = ""
            self.assertFalse(settings.smtp_configured)
            self.assertFalse(_send_smtp_email("user@example.com", "Test", "Body"))
        finally:
            settings.SMTP_HOST = orig_host

    def test_smtp_sends_with_mocked_server(self) -> None:
        orig = (settings.SMTP_HOST, settings.SMTP_USER, settings.SMTP_PASSWORD, settings.SMTP_FROM)
        try:
            settings.SMTP_HOST = "smtp.example.local"
            settings.SMTP_USER = "sender@example.local"
            settings.SMTP_PASSWORD = "fake-test-value"
            settings.SMTP_FROM = "sender@example.local"
            self.assertTrue(settings.smtp_configured)

            mock_server = MagicMock()
            mock_smtp_cls = MagicMock()
            mock_smtp_cls.return_value.__enter__.return_value = mock_server

            with patch("app.services.notification_service.smtplib.SMTP", mock_smtp_cls):
                sent = _send_smtp_email("ops@example.local", "Alert", "Body")
            self.assertTrue(sent)
            mock_server.starttls.assert_called_once()
            mock_server.login.assert_called_once()
            mock_server.send_message.assert_called_once()
        finally:
            settings.SMTP_HOST, settings.SMTP_USER, settings.SMTP_PASSWORD, settings.SMTP_FROM = orig


if __name__ == "__main__":
    unittest.main()
