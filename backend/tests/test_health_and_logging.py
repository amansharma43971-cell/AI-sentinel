"""Automated tests for structured logging, DB health endpoints, and Alembic state."""

from __future__ import annotations

import json
import logging
import unittest

from fastapi.testclient import TestClient

from app.core.logging import StructuredJsonFormatter
from app.main import app


class TestBackendFoundation(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._cm = TestClient(app)
        cls.client = cls._cm.__enter__()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._cm.__exit__(None, None, None)

    def test_health_reports_database_and_version(self) -> None:
        res = self.client.get("/api/health")
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(body["status"], "ok")
        self.assertEqual(body["database_status"], "connected")
        self.assertIn("version", body)
        self.assertIn("environment", body)

    def test_database_health_ping_and_alembic(self) -> None:
        res = self.client.get("/api/health/database")
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertTrue(body["connected"])
        self.assertEqual(body["status"], "connected")
        self.assertEqual(body["dialect"], "sqlite")
        self.assertIsInstance(body["latency_ms"], (int, float))
        self.assertGreaterEqual(body["table_count"], 14)
        self.assertEqual(body["alembic_revision"], "0002_add_stopping_status")

    def test_structured_json_formatter_outputs_valid_json(self) -> None:
        fmt = StructuredJsonFormatter()
        rec = logging.LogRecord(
            name="ai_sentinel.test",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg="hello structured world",
            args=(),
            exc_info=None,
        )
        parsed = json.loads(fmt.format(rec))
        self.assertEqual(parsed["level"], "INFO")
        self.assertEqual(parsed["message"], "hello structured world")
        self.assertIn("timestamp", parsed)
        self.assertIn("service", parsed)
