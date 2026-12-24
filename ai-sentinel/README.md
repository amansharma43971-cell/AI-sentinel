# AI Sentinel v2.0

### Real-World AI-Based Cyber Threat Detection & Network Security Monitoring Platform

AI Sentinel v2.0 is a production-oriented **zero-demo** cybersecurity monitoring platform built with **FastAPI**, **SQLAlchemy 2.0**, **Argon2id + DB-backed JWT sessions**, **Scapy**, **Scikit-learn**, **WebSockets**, and **React 18 + Vite + Tailwind CSS + Framer Motion + Recharts**.

> **Strict No-Demo Policy:** Zero simulated traffic, zero synthetic datasets, zero fabricated alerts, zero hardcoded metrics, and zero fallback fake predictions.

---

## Architecture Overview

```text
ai-sentinel/
├── backend/
│   ├── app/
│   │   ├── api/            # 12 modular FastAPI routers (auth, dashboard, detection, model, monitoring, threats, notifications, reports, settings, admin_db, ws)
│   │   ├── core/           # config, Argon2id/JWT security, security/rate-limit middleware, WS manager, single-use WS tickets
│   │   ├── database/       # SQLAlchemy engine (SQLite WAL / PostgreSQL-ready) + versioned migrations
│   │   ├── ml/             # CICFlowMeter aliasing + leak-free RF/CalibratedCV + IsolationForest pipeline
│   │   ├── models/         # 14-table ORM schema (users, user_sessions, auth_audit_logs, network_events, network_flows, threats, investigation_notes, ml_models, model_metrics, monitoring_sessions, notifications, reports, system_settings, schema_migrations)
│   │   ├── monitoring/     # Authorized IPv4/IPv6 Scapy metadata collector with sliding flow table
│   │   ├── schemas/        # Pydantic v2 validation schemas
│   │   └── services/       # dashboard, persistence, notifications (+ SMTP), reports (CSV/PDF), retention pruning
│   ├── datasets/           # Place real CIC-IDS2017 CSVs here
│   ├── saved_models/       # Versioned Joblib model directories (v<timestamp>/)
│   ├── reports/            # Archived CSV & PDF security reports
│   └── tests/              # Automated backend security & API test suite
└── frontend/
    └── src/
        ├── animations/     # Framer Motion transitions & counters
        ├── components/     # AppShell, NetworkTopology, ThreatDrawer, GlobalSearchModal, UI primitives
        ├── contexts/       # Dark/light ThemeContext
        ├── hooks/          # useAuth, useToast (Sonner), useWebSocket (single-use ticket auth)
        ├── pages/          # Login, Overview, Live Monitoring, Threat Detection, Threat Intelligence, Network Analytics, AI Models, Reports, Settings
        └── services/       # Centralized API client with automatic refresh-token rotation
```

---

## Key Security & Production Features

- **Authentication & Sessions**: Argon2id password hashing (auto-upgrades legacy bcrypt on login), strong password policy, single-use SHA-256 refresh token rotation, persistent DB-backed revocation (`user_sessions`), `5`-attempt/`15`-min account lockout (`423 Locked`), IP-based auth rate limiting (`429`), RBAC (`admin` / `analyst`), and immutable `auth_audit_logs`.
- **Hardening**: Defensive HTTP security headers (`nosniff`, `DENY`, `strict-origin-when-cross-origin`, `no-store` on `/api/auth`), **short-lived single-use WebSocket tickets** (`POST /api/auth/ws-ticket` — no raw JWTs in URL query logs), strict email uniqueness & RBAC on `PUT /api/settings`, SHA-256 dataset checksums, and `.csv`-only upload validation (never executes uploaded files).
- **Authorized Live Monitoring**: Scapy captures **IPv4/IPv6 header metadata only** (no packet payloads stored) using a sliding cross-window bidirectional flow table. Honestly reports `active`, `inactive`, `error`, or `permission_denied`.
- **Real ML Pipeline (CIC-IDS2017)**: Background non-blocking training job (`POST /api/model/train` → `202 Accepted` + WebSocket progress), exact deduplication before stratified 80/20 split, train-only `ColumnTransformer`, calibrated `RandomForestClassifier` (`sigmoid_cv3` when class support permits), benign-only `IsolationForest` kept strictly separate from classification labels, plus model rollback (`POST /api/model/{id}/activate`) and deletion.
- **Reports & Retention**: Daily, weekly, monthly, and all-history CSV/PDF reports archived in `reports` with delete control, plus `POST /api/admin/db/prune` enforcing `retention_days` (also runs on startup).

---

## Quick Start

### 1. Environment Configuration
Copy `.env.example` to `backend/.env` and configure `SECRET_KEY`, optional `ADMIN_PASSWORD`, and optional `SMTP_*` variables.

### 2. Run Locally
```bash
cd ai-sentinel
./start.sh
```
- **Frontend**: `http://127.0.0.1:5173`
- **Backend API & Swagger Docs**: `http://127.0.0.1:8000/docs`

*(If Node.js is not installed globally, `start.sh` automatically uses the workspace-local Node v22 binary in `.tools/node/bin`.)*

### 3. Run Automated Tests
```bash
cd ai-sentinel/backend
.venv/bin/python -m unittest discover -s tests -v
```

### 4. Onboarding Real Data
1. **Train a real ML model**: Place a real **CIC-IDS2017** CSV (with a `Label` column) into `ai-sentinel/backend/datasets/` or upload it directly on the **AI Models** page.
2. **Authorized live capture (optional)**: Stop the background backend and launch uvicorn with authorized capture permissions:
   - macOS (BPF access): `sudo .venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000`
   - Linux: `sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f .venv/bin/python)`
