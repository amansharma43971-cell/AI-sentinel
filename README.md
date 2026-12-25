# AI Sentinel v2.0

### Real-World AI-Based Cyber Threat Detection & Network Security Monitoring Platform

AI Sentinel v2.0 is a B.Tech CSE (AI & ML) major project built with **FastAPI**, **SQLAlchemy 2.0**, **Alembic**, **SQLite** (PostgreSQL-ready), **Argon2id + DB-backed JWT sessions**, **Scapy**, **Scikit-learn** (calibrated `RandomForestClassifier` + benign-only `IsolationForest`), **WebSockets**, and **React 18 + Vite + Tailwind CSS + Framer Motion + Recharts**.

> **Strict No-Demo Policy:** Zero simulated traffic, zero synthetic runtime datasets, zero fabricated alerts, zero hardcoded metrics, and zero fallback fake predictions. When real data or a trained model is unavailable, the API and UI report empty/untrained states explicitly.

---

## Repository Layout

```text
.
├── backend/
│   ├── app/
│   │   ├── api/            # 12 FastAPI routers (health, auth, dashboard, detection, threats, model, monitoring, notifications, reports, settings, admin_db, ws)
│   │   ├── core/           # config, logging, Argon2id/JWT security, security headers & rate-limit middleware, WS manager, single-use WS tickets
│   │   ├── database/       # SQLAlchemy engine (SQLite WAL / PostgreSQL-ready) + session + migrations
│   │   ├── ml/             # CICFlowMeter aliasing + leak-free RF/CalibratedCV + IsolationForest pipeline
│   │   ├── models/         # 14 ORM tables (+ alembic_version = 15 SQLite tables)
│   │   ├── monitoring/     # Authorized IPv4/IPv6 Scapy metadata collector with sliding flow table
│   │   ├── schemas/        # Pydantic v2 validation schemas
│   │   └── services/       # dashboard, persistence, notifications (+ SMTP), reports (CSV/PDF), retention pruning
│   ├── migrations/         # Alembic migrations (0001_initial_foundation -> 0002_add_stopping_status)
│   ├── datasets/           # Place real CIC-IDS2017 CSVs here (gitignored)
│   ├── saved_models/       # Versioned Joblib model directories (gitignored)
│   ├── reports/            # Archived CSV & PDF security reports (gitignored)
│   ├── tests/              # Automated backend test suite (unittest)
│   ├── alembic.ini
│   └── README.md
├── frontend/
│   └── src/
│       ├── animations/     # Framer Motion transitions & counters
│       ├── components/     # AppShell, NetworkTopology, ThreatDrawer, GlobalSearchModal, UI primitives
│       ├── contexts/       # Dark/light ThemeContext
│       ├── hooks/          # useAuth, useToast (Sonner), useWebSocket (single-use ticket auth)
│       ├── pages/          # Login, Overview, Live Monitoring, Threat Detection, Threat Intelligence, Network Analytics, AI Models, Reports, Settings
│       └── services/       # Centralized API client with automatic refresh-token rotation
├── .env.example            # Placeholder environment template (no real secrets)
├── .gitignore
├── requirements.txt
├── start.sh                # Starts FastAPI (:8000) and Vite dev server (:5173)
├── README.md
└── VERIFICATION_LOG.md     # Exact verification commands and recorded outcomes
```

---

## Key Security & Engineering Features

- **Authentication & RBAC**: Argon2id password hashing (auto-upgrades legacy bcrypt on login), strong password policy, single-use SHA-256 refresh token rotation returning real `session_id`, DB-backed revocation (`user_sessions`), `5`-attempt/`15`-min account lockout (`423 Locked`), IP auth rate limiting (`429`), immutable `auth_audit_logs`, and **public registration disabled by default** (`ALLOW_PUBLIC_REGISTRATION=false`: the first account on an empty database becomes `admin`; subsequent unauthenticated or non-admin calls to `POST /api/auth/register` return `403`, while authenticated admins can create `analyst` accounts via `POST /api/auth/register` or `admin`/`analyst` accounts via `POST /api/auth/users` / Settings UI).
- **Hardening**: Security headers middleware (`nosniff`, `DENY`, `strict-origin-when-cross-origin`, `no-store` on `/api/auth`), short-lived single-use WebSocket tickets (`POST /api/auth/ws-ticket`), email uniqueness (`409`) & RBAC (`403`) on `PUT /api/settings`, `.csv`-only upload validation with size limits and SHA-256 checksums (never executes uploaded files).
- **Authorized Live Monitoring**: Scapy captures **IPv4/IPv6 header metadata only** (no packet payloads stored) using a sliding cross-window bidirectional flow table. Stop transitions honestly through `active -> stopping -> inactive` (waiting for the capture thread to exit). Reports `permission_denied` (HTTP `403`) on unprivileged macOS BPF access, including when Scapy 2.8.0 wraps `PermissionError` in `Scapy_Exception`.
- **Real ML Pipeline (CICFlowMeter / CIC-IDS2017 compatible)**: Deduplication before stratified 80/20 split, train-only `ColumnTransformer`, calibrated `RandomForestClassifier`, benign-only `IsolationForest` kept separate from attack classes, background training job (`202 Accepted` + progress polling/WS), model rollback & deletion, and explicit `409 Conflict` refusal when untrained.
- **Reports & Retention**: Daily, weekly, monthly, and all-history CSV/PDF exports archived in `reports` with delete control (admin-only), plus retention pruning (`POST /api/admin/db/prune` and on startup).

---

## Setup & Execution (macOS / zsh)

Tested on **macOS 27.0.1 (Apple Silicon `arm64`)**, **Python 3.9.6**, **Node.js**.

### 1. Configure Environment
Copy `.env.example` to `backend/.env` and replace placeholder values (`SECRET_KEY`, optional bootstrap `ADMIN_PASSWORD`, optional `SMTP_*`). Never commit `backend/.env`.

```zsh
cp .env.example backend/.env
```

Key auth flag:
- `ALLOW_PUBLIC_REGISTRATION=false` (default): The first account created on an empty database becomes `admin`. Once a user exists, unauthenticated and non-admin requests to `POST /api/auth/register` return `403 Forbidden`; authenticated admins can still create `analyst` accounts via `POST /api/auth/register` or manage accounts from **Settings → Create User** (`POST /api/auth/users`).

### 2. Create Python Virtual Environment & Install Backend Dependencies
```zsh
python3 -m venv backend/.venv
backend/.venv/bin/pip install --upgrade pip
backend/.venv/bin/pip install -r requirements.txt
```

### 3. Apply Database Migrations
```zsh
cd backend
.venv/bin/alembic upgrade head
cd ..
```

### 4. Install Frontend Dependencies & Build Check
```zsh
cd frontend
npm install
npm run build
cd ..
```

### 5. Run the Backend Automated Test Suite
The security test suite requires `ADMIN_PASSWORD` to be present in the environment or `backend/.env` (there is no hardcoded fallback password in the test file).

```zsh
cd backend
.venv/bin/python -m unittest discover -s tests -v
cd ..
```

If you are running against a fresh database without `ADMIN_PASSWORD` in `backend/.env`, pass it via your shell environment:

```zsh
cd backend
ADMIN_PASSWORD='YourStrongPasswordHere' .venv/bin/python -m unittest discover -s tests -v
cd ..
```

### 6. Start the Full Stack
```zsh
./start.sh
```

- **Frontend UI**: `http://127.0.0.1:5173`
- **Backend API & Swagger Docs**: `http://127.0.0.1:8000/docs`
- **Health Endpoints**:
  - `GET http://127.0.0.1:8000/api/health`
  - `GET http://127.0.0.1:8000/api/health/database`

*(If Node.js is not installed globally, `start.sh` automatically falls back to `.tools/node/bin` if present.)*

---

## Real Data & Authorized Live Capture

### Training on a Real CIC-IDS2017 Dataset
1. Place one or more real **CIC-IDS2017** CSV files (containing a `Label` column and CICFlowMeter numeric features) into `backend/datasets/`, **or** upload the CSV through the **AI Models** / **Threat Detection** UI.
2. Start training (`POST /api/model/train` or UI button). Metrics (accuracy, precision, recall, F1, confusion matrix, classification report) are computed strictly on the held-out stratified test split.
3. Accuracy alone is insufficient for imbalanced intrusion detection — inspect per-class precision, recall, macro/weighted F1, and the confusion matrix.

### Authorized Live Network Monitoring on macOS (`sudo`)
On macOS, reading raw packets via `/dev/bpf*` requires elevated privileges. Running `./start.sh` as a normal user will honestly return HTTP `403` and set monitoring status to `permission_denied`.

To run authorized capture on your own interface:
1. Stop the unprivileged backend server (keep the frontend running if desired).
2. Start the backend with `sudo`:

```zsh
cd backend
sudo .venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

3. Select your authorized interface (e.g., `en0`) in **Live Monitoring** and click **Start Monitoring**. Only packet header metadata is captured; payloads are never stored.

---

## Known Limitations

1. **No real CIC-IDS2017 dataset in workspace**: `backend/datasets/` is empty, so no real-world intrusion detection accuracy metrics exist or are claimed. Pipeline correctness was verified using a small deterministic test fixture CSV (`seed=42`, 80 rows, 2 classes) for unit/smoke tests only, and those test artifacts were removed afterwards.
2. **Live capture features are approximate compared to CICFlowMeter**:
   - **Exact (within the flushed capture window)**: `dst_port` (TCP/UDP; `0` otherwise), `protocol` (`TCP`/`UDP`/`ICMP`/`OTHER`), `syn_flag_count`, `rst_flag_count`, `psh_flag_count`, `ack_flag_count`.
   - **Approximate vs. CICFlowMeter**:
     - `total_length_fwd_packets`, `total_length_bwd_packets`, `fwd_packet_length_mean`, `bwd_packet_length_mean`, `packet_length_mean`, and `packet_length_std` use full captured frame length `len(pkt)` (L2 + L3 + L4 headers), not TCP/UDP payload bytes.
     - `flow_duration` uses `max(times) - min(times)` in microseconds and flushes on idle timeout (`flow_timeout_seconds`) or stop, not CICFlowMeter's 120s TCP timeout + FIN/RST state machine.
     - `flow_bytes_per_s` and `flow_packets_per_s` floor `duration_s` at `1e-4` (100 µs) for single-packet/sub-100µs flows.
     - `flow_iat_mean`, `flow_iat_std`, and `fwd_iat_mean` use Scapy user-space timestamps (`pkt.time`), and `flow_iat_std` / `packet_length_std` use **population** variance (`N`) rather than **sample** variance (`N - 1`).
     - `init_win_bytes_forward` uses raw `tcp.window` without TCP window scaling and defaults to `0` for UDP/ICMP/other.
     - `total_fwd_packets` / `total_bwd_packets` depend on window boundaries; mid-stream captures treat the first observed packet as "forward". No IP fragmentation or TCP stream reassembly is performed.
     - Burst `sniff(..., timeout=min(timeout_s, 3.0), count=250)` calls can miss packets between capture windows under heavy traffic.
     - **Therefore, ML predictions generated on live captured flows are approximate.**
3. **Unprivileged macOS capture**: Without `sudo` or `/dev/bpf*` read permissions, live capture cannot run and reports `permission_denied` (`403`).
4. **Browser/visual E2E checks not verified**: Automated Chrome verification failed because Chrome remote debugging was unavailable (`DevToolsActivePort` ENOENT). Visual inspection, browser console checks, interactive sign-out/redirect UI clicks, error toasts, screenshots, and 390px mobile layout verification still need to be run manually or with Chrome remote debugging enabled.
5. **Frontend build warnings**: `npm run build` succeeds with zero errors, but Vite warns about a large JS chunk (`963.45 kB`, gzip `275.57 kB` > 500 kB) and `npm install` reports 2 dependency advisories (1 moderate, 1 high).
6. **Backend deprecation warning & test DB isolation**: FastAPI emits a `DeprecationWarning` for `HTTP_413_REQUEST_ENTITY_TOO_LARGE` (prefer `HTTP_413_CONTENT_TOO_LARGE`). Automated tests share the configured SQLite database path instead of an isolated temporary DB; for example, the mocked monitoring start test leaves a single `Live Monitoring Started` notification row in `notifications`.
7. **Single-process runtime state**: The in-memory WebSocket connection manager and auth rate limiter operate within a single Uvicorn worker process.
