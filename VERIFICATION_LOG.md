# AI Sentinel — Verification Log

Environment: macOS 27.0.1 (Apple Silicon `arm64`, Darwin 27.0.0), `zsh`, Python 3.9.6.
Date: 2026-12-25.

---

## 1. Repository Hygiene (Phase 1)
- Untracked runtime SQLite files and removed stray root manifests (`git rm --cached ai-sentinel/backend/ai_sentinel.db-shm ai-sentinel/backend/ai_sentinel.db-wal && git rm package.json package-lock.json`).
- Flattened `ai-sentinel/*` to repository root (`backend/`, `frontend/`, `requirements.txt`, `start.sh`, `README.md`, `.env.example`).
- Verified `.gitignore` matches all 12 secret/runtime paths via `git check-ignore -v` (`.env`, `backend/.env`, `*.db`, `*.db-shm`, `*.db-wal`, `backend/saved_models/`, `backend/reports/*.pdf`, `backend/reports/*.csv`, `backend/datasets/`, `backend/.venv/`, `frontend/node_modules/`, `frontend/dist/`).
- Confirmed `.env.example` contains placeholder values only.

## 2. Database Migration & Venv Rebuild (Phase 3)
- Recreated `backend/.venv` from `requirements.txt` (`alembic 1.16.5`, `fastapi 0.128.8`, `uvicorn 0.39.0`, `pydantic 2.13.5`, `sqlalchemy 2.0.59`, `argon2-cffi 25.1.0`, `scikit-learn 1.6.1`, `pandas 2.3.3`, `numpy 2.0.2`, `joblib 1.5.3`, `scapy 2.8.0`, `reportlab 4.4.10`, `httpx 0.28.1`).
- Command: `backend/.venv/bin/alembic upgrade head`
  - Result: `0001_initial_foundation -> 0002_add_stopping_status (head)` (adds `'stopping'` to `ck_monitoring_status`).

## 3. Automated Backend Test Suite (Phases 2 & 4, re-run after `monitor.py` patch)
- Command: `cd backend && .venv/bin/python -m unittest discover -s tests -v`
- Result: **PASS** — `Ran 25 tests in 2.591s — OK`
- Warnings: `DeprecationWarning: 'HTTP_413_REQUEST_ENTITY_TOO_LARGE' is deprecated. Use 'HTTP_413_CONTENT_TOO_LARGE' instead.` (non-failing).
- Harmless sandbox note: Importing optional Scapy layers (`dcerpc`, etc.) logs `PermissionError: '/etc/resolv.conf'` inside the sandbox only; all assertions pass.

Passing tests (25/25):
1. `test_health_and_logging.TestBackendFoundation.test_database_health_ping_and_alembic` — ok
2. `test_health_and_logging.TestBackendFoundation.test_health_reports_database_and_version` — ok
3. `test_health_and_logging.TestBackendFoundation.test_structured_json_formatter_outputs_valid_json` — ok
4. `test_ml_and_monitoring.TestDatasetValidationAndML.test_training_rejects_missing_label_column` — ok
5. `test_ml_and_monitoring.TestDatasetValidationAndML.test_training_stratified_leak_free_and_evaluated` — ok (`seed=42`, `train=64`, `test=16`, `scaler.n_samples_seen_ == 64`)
6. `test_ml_and_monitoring.TestDatasetValidationAndML.test_untrained_model_predict_never_guesses` — ok (`409 Conflict`)
7. `test_ml_and_monitoring.TestDatasetValidationAndML.test_upload_rejects_empty_file` — ok (`400`)
8. `test_ml_and_monitoring.TestDatasetValidationAndML.test_upload_rejects_oversized_file` — ok (`413`)
9. `test_ml_and_monitoring.TestDatasetValidationAndML.test_upload_rejects_too_few_features` — ok (`400`)
10. `test_ml_and_monitoring.TestDatasetValidationAndML.test_upload_rejects_wrong_extension` — ok (`400`)
11. `test_ml_and_monitoring.TestMonitoringLifecycle.test_interface_discovery_returns_list` — ok
12. `test_ml_and_monitoring.TestMonitoringLifecycle.test_start_invalid_interface_returns_error` — ok
13. `test_ml_and_monitoring.TestMonitoringLifecycle.test_start_stopping_inactive_transitions` — ok (mocks `scapy.all.sniff` only; documented in docstring)
14. `test_ml_and_monitoring.TestNotificationsAndSMTP.test_notification_create_list_mark_read` — ok
15. `test_ml_and_monitoring.TestNotificationsAndSMTP.test_smtp_reports_not_configured_when_empty` — ok
16. `test_ml_and_monitoring.TestNotificationsAndSMTP.test_smtp_sends_with_mocked_server` — ok
17. `test_security_and_api.TestAISentinelV2.test_01_security_headers_present` — ok
18. `test_security_and_api.TestAISentinelV2.test_02_auth_cache_control_no_store` — ok
19. `test_security_and_api.TestAISentinelV2.test_03_public_registration_disabled_by_default` — ok (`403 Forbidden`)
20. `test_security_and_api.TestAISentinelV2.test_04_analyst_cannot_create_users` — ok (`403 Forbidden`)
21. `test_security_and_api.TestAISentinelV2.test_05_settings_rbac_and_email_uniqueness` — ok (`403`, `409`, `200`)
22. `test_security_and_api.TestAISentinelV2.test_06_refresh_returns_real_session_id` — ok (`200`, replay `401`)
23. `test_security_and_api.TestAISentinelV2.test_07_ws_ticket_single_use` — ok (`200`)
24. `test_security_and_api.TestAISentinelV2.test_08_report_lifecycle_and_delete` — ok (`200`, analyst delete `403`, admin delete `200`)
25. `test_security_and_api.TestAISentinelV2.test_09_retention_prune_and_training_status` — ok (`200`)

## 4. Live Server & Endpoint Verification (Phase 3)
- Started stack via `./start.sh`:
  - Backend: `http://127.0.0.1:8000`
  - Frontend: `http://127.0.0.1:5173`
- `curl -s http://127.0.0.1:8000/docs` → HTTP `200`
- `curl -s http://127.0.0.1:8000/api/health` → `{"status":"ok","service":"AI Sentinel","version":"2.0.0","environment":"development","database_status":"connected","monitoring_status":"permission_denied","model_status":"untrained","ws_clients":0}` (note: `permission_denied` reflects the unprivileged macOS start attempt below; server started initially as `inactive`).
- `curl -s http://127.0.0.1:8000/api/health/database` → `{"status":"connected","connected":true,"dialect":"sqlite","latency_ms":0.38,"table_count":15,"alembic_revision":"0002_add_stopping_status"}`
- `curl -s -o /dev/null -w "frontend_http=%{http_code}\n" http://127.0.0.1:5173/` → `frontend_http=200`
- End-to-end HTTP smoke check (using temporary analyst `_curl_chk` and synthetic 80-row fixture CSV, cleaned up afterwards):
  - Admin login + refresh (`session_id=8`) → OK
  - Temp analyst change-password → re-login → logout revocation (`401` on `/api/auth/me`) → OK
  - CSV upload (`BAT-A6FCC5DE81`, 80 rows) → async train (`202 Accepted`, `TRN-BDFEB1D6`, `2026.12.25.064251`) → predict (`80` rows: `{'Benign': 40, 'DoS': 40}`) → threat PATCH (`44 -> Investigating`) → OK
  - CSV report download (`7446` bytes) & PDF report download (`5243` bytes, starts with `%PDF-` and ends with `%%EOF`) → OK
  - Admin logout & cleanup of smoke-test artifacts → OK

## 5. macOS Live Capture Verification (Phase 6)
- **Unprivileged (`aayushtripathi`)**: `POST /api/monitoring/start` on `en0` without `sudo`:
  - Initially returned `500` because Scapy 2.8.0 wraps `PermissionError` inside `scapy.error.Scapy_Exception`.
  - Fixed in `backend/app/monitoring/monitor.py` (`_capture_loop` and `start`).
  - Re-tested live: HTTP `403`, `GET /api/monitoring/status` reports `status: "permission_denied"` with macOS `/dev/bpf*` & `sudo` instructions.
- **Privileged (`sudo`, `PID 20663` as `root`)**:
  - `/dev/bpf0`–`/dev/bpf2` confirmed `crw------- root:wheel`.
  - `GET /api/monitoring/interfaces` → `200`, `scapy_available: true`, `os: "Darwin"`, `20` interfaces detected.
  - Unauthenticated `GET /api/monitoring/status` → `401`.
  - `POST /api/monitoring/start` (`en0`, `flow_timeout_seconds: 5`) → `200`, `status: "active"`, `session_code: "MON-1B4B37A7"`, `status_message: "Active packet metadata capture on 'en0' (Model not trained: collecting unlabelled flows only)."`.
  - After 4 seconds: `GET /api/monitoring/status` → `status: "active"`, `packets_captured: 33`, `flows_generated: 0`, `threats_detected: 0`.
  - `POST /api/monitoring/stop` → `200`, `status: "inactive"`, `packets_captured: 48`, `flows_generated: 11`, `threats_detected: 0`.
  - Database persistence verified: `monitoring_sessions` = `(1, 'MON-1B4B37A7', 'en0', 'inactive', 48, 11, 0, None)`, `network_events` = `48` (header metadata only, no payload column), `network_flows` = `11`, `threats` = `0`.
- `backend/datasets/` check: Empty — **real CIC-IDS2017 CSV not available**; no real-world model metrics claimed.
- `backend/saved_models/` check: Empty — live server reports `model_status: "untrained"`.
- `backend/reports/` check: Empty.

## 6. Frontend Build & Browser Verification (Phase 5)
- Command: `cd frontend && npm install && npm run build`
  - Result: **PASS** — `2468 modules transformed`, built in `2.65s`, zero build errors.
  - Warnings: Bundle chunk size `963.45 kB` (gzip `275.57 kB`) > 500 kB; `npm` reports 2 vulnerabilities (1 moderate, 1 high).
- Browser UI verification (`http://127.0.0.1:5173`): **NOT VERIFIED** — Chrome remote debugging was unavailable (`ENOENT: /Users/aayushtripathi/Library/Application Support/Google/Chrome/DevToolsActivePort`). Screenshots, console error checks across all 9 routes, interactive sign-out/redirect UI click checks, error toast UI, and 390px mobile viewport checks could not be performed automatically.

## 7. Current Database Table Counts (`backend/ai_sentinel.db`)
- `users`: 2 (`admin@aisentinel.local` [admin], `aman@gmail.com` [analyst])
- `monitoring_sessions`: 1 (`MON-1B4B37A7`, real `sudo` capture on `en0`, `inactive`)
- `network_events`: 48 (real IP/TCP/UDP/ICMP header metadata only) | `network_flows`: 11 (unlabelled; model untrained)
- `notifications`: 1 (`Live Monitoring Started` for `MON-1B4B37A7` by `admin`; 3 leftover `"by test."` rows removed)
- `ml_models`: 0 | `model_metrics`: 0 | `threats`: 0 | `investigation_notes`: 0 | `reports`: 0 | `system_settings`: 0
- `alembic_version`: 1 (`0002_add_stopping_status`) | `schema_migrations`: 2 | `auth_audit_logs`: 32 | `user_sessions`: 19

## 8. Secret Scan
- Grep across `backend/app`, `backend/tests`, and `frontend/src` confirmed zero hardcoded passwords, tokens, or secret keys.
