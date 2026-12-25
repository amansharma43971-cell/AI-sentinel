# AI Sentinel — Day 1 Feature Checklist

Branch: `day1-functional` (no commit, push, or remote changes made).
Date: 2026-12-25.
Environment: macOS 27.0.1 (Apple Silicon `arm64`), `zsh`, Python 3.9.6, Node.js, Vite 6.4.6.

> Status labels used strictly: `WORKING`, `PARTIAL (reason)`, `NOT WORKING (reason)`, `NOT VERIFIED (reason)`.

---

## Setup
| Check | Status | Evidence |
|---|---|---|
| Local branch `day1-functional` | WORKING | `git checkout -b day1-functional` succeeded |
| `backend/.env` has `SECRET_KEY` and `ADMIN_PASSWORD` | WORKING | Verified keys set (values not printed) |
| Live backend `/docs` and frontend `:5173` reachable | WORKING | `GET http://127.0.0.1:8000/docs` → `200`, `GET http://127.0.0.1:5173/` → `200`, `/api/health` → `ok` (`ws_clients: 2`) |
| Baseline backend unit tests | WORKING | `Ran 25 tests in 2.801s — OK` |

---

## Block A — Baseline Page Audit (9 Routes)
> Browser automation could not connect because Chrome remote debugging is disabled (`ENOENT: .../Google/Chrome/DevToolsActivePort`). Code, routes, API endpoints, and production build were audited; live browser console/network/visual checks remain `NOT VERIFIED`.

| Page / Route | Status | Evidence / Notes |
|---|---|---|
| `/login` (`LoginPage.jsx`) | PARTIAL (browser console/visual not verified) | Audited routes/forms/auth config; `npm run build` passes |
| `/` (`DashboardPage.jsx`) | PARTIAL (browser console/visual not verified) | Fixed row click to pass `?highlight=${ev.id}`; API stats/traffic verified |
| `/monitoring` (`MonitoringPage.jsx`) | PARTIAL (browser console/visual not verified) | Scapy interfaces/status/empty state audited; live `sudo` capture previously verified |
| `/detection` (`DetectionPage.jsx`) | PARTIAL (browser console/visual not verified) | Fixed 5 bugs (see below); upload validation & untrained `409` verified via API |
| `/threats` (`ThreatsPage.jsx`) | PARTIAL (browser console/visual not verified) | Added Category filter in backend + UI; combined filters verified via API |
| `/network-analytics` (`NetworkAnalyticsPage.jsx`) | PARTIAL (browser console/visual not verified) | Real `GET /api/monitoring/events?limit=200` empty state audited; zero hardcoded arrays |
| `/model-analytics` (`ModelAnalyticsPage.jsx`) | PARTIAL (browser console/visual not verified) | Fixed stale path text `ai-sentinel/backend/datasets/` → `backend/datasets/` |
| `/reports` (`ReportsPage.jsx`) | PARTIAL (browser console/visual not verified) | CSV/PDF generation & RBAC delete covered by `test_08_report_lifecycle_and_delete` |
| `/settings` (`SettingsPage.jsx`) | PARTIAL (browser console/visual not verified) | Profile, password, sessions, RBAC, audit, DB diagnostics verified via API |

---

## Block B — Login, Sessions, Settings
| Check | Status | Evidence |
|---|---|---|
| Wrong password returns clear error | WORKING | `B1_wrong_pw: 401 Invalid password (attempt 1/5)` |
| Correct login succeeds & issues DB session | WORKING | `B1_good_login: 200 session_id: 28` |
| Protected routes redirect `/threats` → `/login` when logged out | NOT VERIFIED (Chrome remote debugging disabled; `ProtectedRoute` present in `App.jsx`) | `DevToolsActivePort` ENOENT |
| Logout revokes token | WORKING | `B3_logout: 200`, `post_logout_me: 401` |
| Stay logged in after browser refresh | NOT VERIFIED (Chrome remote debugging disabled) | `DevToolsActivePort` ENOENT |
| Profile update persists & duplicate email rejected | WORKING | `B5_profile_persist: 200 Updated Day1 _day1_a2@aisentinel.local`; `B5_dup_email: 409` |
| Change password rejects wrong current & weak new password | WORKING | `B5_wrong_cur_pw: 400`; `B5_weak_new_pw: 422` (min 8 chars) |
| Valid password change revokes other sessions | WORKING | `B5_valid_pw_change: 200`, `other_session_after_chg: 401` |
| Sessions list & revoke one session | WORKING | `B5_sessions_count: 2`, `B5_revoke_other: 200`, `old_tok_check: 401` |
| Theme toggle dark/light persists | NOT VERIFIED (Chrome remote debugging disabled; `ThemeContext` implemented in `AppShell.jsx`) | `DevToolsActivePort` ENOENT |
| Admin-only endpoints reject analyst (`403`) | WORKING | `B5_analyst_users_403: 403`, `B5_analyst_audit_403: 403`, `B5_analyst_db_403: 403` |
| Role-based UI controls (`isAdmin` gating) | NOT VERIFIED (Chrome remote debugging disabled; not verified in browser) | Added/verified `isAdmin` gating in `MonitoringPage.jsx`, `ModelAnalyticsPage.jsx`, `DetectionPage.jsx`, `SettingsPage.jsx`, `ReportsPage.jsx`; build passed |
| Backend auth/security tests pass | WORKING | `test_security_and_api.py` (9/9) inside `Ran 25 tests in 2.834s — OK` |

---

## Block C — Threat Detection (CSV Upload & Prediction)
Validation fixtures created in `test_fixtures/` (clearly labelled fake sample rows for upload validation only, never used for ML metrics).

| Check | Status | Evidence |
|---|---|---|
| Drag-and-drop & file picker UI | NOT VERIFIED (Chrome remote debugging disabled; handlers present in `DetectionPage.jsx`) | `DevToolsActivePort` ENOENT |
| Wrong extension (`.txt`) rejected | WORKING | `C2_wrong_ext: 400 Unsupported file extension '.txt'. Only .csv files are permitted.` |
| Empty `.csv` rejected | WORKING | `C2_empty: 400 Uploaded CSV is empty.` |
| Too few feature columns rejected with explanation | WORKING | `C2_too_few: 400 CSV contains only 1 recognized CICFlowMeter numeric columns. Provide at least 5 compatible features...` |
| Valid `.csv` returns preview, column count, missing count | WORKING | `C3_valid_upload: 200 rows: 3 cols: 20 missing: 1 preview_rows: 3` (UI now renders row, matched column, and missing-value badges) |
| Untrained prediction returns `409` and never guesses | WORKING | `C4_untrained_predict: 409 Model not trained...` & `test_untrained_model_predict_never_guesses` |
| Prediction on trained real CIC-IDS2017 model | NOT VERIFIED (no trained real CIC-IDS2017 model exists; `backend/datasets/` is empty) | Fixed `featured.confidence` → `featured.prediction_confidence` bug, added `timestamp`, `recommended_action`, and disclaimer in UI/API |
| Processing spinner & stop on error | PARTIAL (verified in code via `finally { setPredicting(false) }`; browser animation not verified) | `DevToolsActivePort` ENOENT |
| Detection history loads from API | WORKING | `C6_detection_history: 0` (`GET /api/detection/history`); UI table + empty state added to `DetectionPage.jsx` |

---

## Block D — Threat Intelligence
| Check | Status | Evidence |
|---|---|---|
| `GET /api/threats` returns real DB list / empty state | WORKING | `D1_D2_threats_filter: 200 {'total': 0, 'page': 1, 'page_size': 20, 'items': []}` |
| Filters: severity, status, category, date combine | WORKING | Added `category` param in `backend/app/api/threats.py` + Category dropdown in `ThreatsPage.jsx`; combined query returned `200` |
| Search by IP works (API) | WORKING | `search=198.51` accepted and applied with `ilike` in `threats.py` |
| Threat detail drawer opens with complete info | NOT VERIFIED (no real threats exist in DB and browser unavailable) | `ThreatDrawer.jsx` audited |
| Status change (`Investigating`, `Resolved`) persists | NOT VERIFIED (no real threats exist in DB; code path verified in `threats.py` and previously tested with smoke batch) | Needs trained model + real detections |
| Investigation notes persist after refresh | NOT VERIFIED (no real threats exist in DB; `POST /api/threats/{id}/notes` audited) | Needs trained model + real detections |
| Pagination controls | PARTIAL (code verified `page`/`page_size` in API and UI; multi-page dataset not present) | Needs >15 real threats |
| Threat CSV export | WORKING | Covered by `test_08_report_lifecycle_and_delete` and prior CSV/PDF live verification |

---

## Block E — Overview Dashboard & Network Analytics
| Check | Status | Evidence |
|---|---|---|
| `GET /api/dashboard/stats` matches DB | WORKING | `E1_dashboard_stats`: `0` flows, `0` normal, `0` suspicious, `0` active sessions, `inactive`, `untrained` (matches blank DB) |
| `GET /api/dashboard/traffic` time range changes query | WORKING | `E2_traffic_points: 0 0` across `24h` and `1h` |
| Recent alerts/events empty states | WORKING | `EmptyState` rendered when arrays are empty |
| No fake/placeholder chart curves | WORKING | `grep` across `frontend/src/` returned `NO_HARDCODED_CHART_DATA` |
| Network Analytics `GET /api/monitoring/events?limit=200` | WORKING | `E5_monitoring_events: 0`; empty state audited |
| Hardcoded number array scan | WORKING | Zero hardcoded chart data arrays found in `frontend/src/` |

---

## Block F — Notifications & Global Search
| Check | Status | Evidence |
|---|---|---|
| Notifications list & unread count from DB | WORKING | `GET /api/notifications?unread_only=false` returned real DB count; leftover `"by test."` notifications cleaned (`0` remaining) |
| Mark one as read & mark all read persist | WORKING | `test_notification_create_list_mark_read` (`ok`) |
| Notification preferences save & reload | WORKING | Verified via `PUT /api/settings` / `GET /api/settings` in `SettingsPage.jsx` |
| GlobalSearchModal keyboard shortcut (`⌘K`/`Ctrl+K`) & click navigation | PARTIAL (code audited in `AppShell.jsx` and `GlobalSearchModal.jsx`; browser click/key check not verified) | `DevToolsActivePort` ENOENT |
| Zero fake notifications | WORKING | Verified DB cleaned to `0` notifications after tests |

---

## End-of-Day Checks
| Check | Status | Evidence |
|---|---|---|
| Backend test suite | WORKING | `Ran 25 tests in 2.834s — OK` |
| Frontend production build | WORKING | `✓ built in 2.71s` (`dist/assets/index-B_UzMYDJ.js 969.37 kB`, chunk size warning only) |
| Screenshots (`day1_screenshots/`) across 9 pages | NOT VERIFIED (Chrome remote debugging disabled) | `ENOENT: .../Google/Chrome/DevToolsActivePort` |
| Mobile layout at 390px (`/`, `/threats`, `/detection`) | NOT VERIFIED (Chrome remote debugging disabled) | `ENOENT: .../Google/Chrome/DevToolsActivePort` |

---

## Bugs Fixed Today
1. `frontend/src/pages/DetectionPage.jsx`: Fixed `featured.confidence` → `featured.prediction_confidence` (prevented `NaN%` on featured prediction card).
2. `frontend/src/pages/DetectionPage.jsx`: Added row count, matched column count, and missing-value count badges in upload preview card.
3. `frontend/src/pages/DetectionPage.jsx`: Added prediction `timestamp`, `recommended_action`, and explicit ML disclaimer inside featured prediction card.
4. `frontend/src/pages/DetectionPage.jsx`: Added persisted **Detection History** table backed by `GET /api/detection/history`.
5. `frontend/src/pages/DetectionPage.jsx`: Stopped `handleTrainFromUpload` from prematurely setting `modelStatus = 'trained'` before async `202 Accepted` training finishes.
6. `backend/app/api/detection.py`: Added `recommended_action` to each prediction item using existing `THREAT_GUIDANCE` (no ML logic changed).
7. `backend/app/api/threats.py` + `frontend/src/pages/ThreatsPage.jsx`: Added `category` filter parameter and UI Category dropdown.
8. `frontend/src/pages/DashboardPage.jsx`: Row click in Latest Potential Threat Events now navigates to `/threats?highlight=${ev.id}`.
9. `frontend/src/pages/ModelAnalyticsPage.jsx`: Fixed stale path text `ai-sentinel/backend/datasets/` → `backend/datasets/`.
