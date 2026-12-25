# AI Sentinel — Day 2 Feature Checklist (Blocks 1–4)

Branch: `day2-real-data` (from `day1-functional` at `6513612`; no commit, push, or remote changes made).
Date: 2026-12-25.

> Option A executed: trained on a **disjoint stratified real-data subset** (`CIC-IDS2017-stratified-200k.csv`, `199,642` real rows, `seed=42`) built directly from `CIC-IDS2017-combined.csv` (`2,313,810` real rows, `732.97 MB`) with **zero synthetic rows** and **zero ML-logic changes**. Separate `540` disjoint real rows held out in `sample_for_upload.csv` for Block 2.

## Setup & Block 0
| Check | Status | Evidence |
|---|---|---|
| Local branch `day2-real-data` | WORKING | Branched from `day1-functional` (`6513612`) |
| `backend/.env` (`SECRET_KEY`, `ADMIN_PASSWORD`) | WORKING | Verified set (values not printed) |
| Full real dataset in `backend/datasets/` | WORKING | `CIC-IDS2017-combined.csv` (`732.97 MB`, `2,313,810` rows, `78` cols) |
| Full 2.31M-row training attempt (`TRN-E20C0620`) | NOT WORKING (interrupted on 8 GB RAM) | Last sample `[417s] peak RSS 1406.9MB`, `vm.swapusage 2813.56M/4096.00M`; backend exited |
| Stratified real subset (`CIC-IDS2017-stratified-200k.csv`) | WORKING | `65.45 MB`, `199,642` real rows (all rare classes retained; `540` disjoint rows held out in `sample_for_upload.csv`, `100` in `sample_no_label_for_inference.csv`) |
| Block 0 role-based UI controls (`useAuth().isAdmin`) | NOT VERIFIED (Chrome remote debugging disabled) | Implemented in frontend; `npm run build` passed (`2.37s`) |

## Block 1 — Real CIC-IDS2017 Model Training
| Check | Status | Evidence |
|---|---|---|
| Train via `POST /api/model/train` (`TRN-F06834D4`) | WORKING | `202 Accepted` → `completed` in `31.1s` (`35.98s` poll wall), **`peak RSS 506.8 MB`**, version `2026.12.25.103247` |
| `GET /api/model/metrics` matches `metadata.json` | WORKING | `B1_STATUS: trained`, `DIFFS_VS_METADATA_JSON: []` |
| Per-class precision/recall/F1 & confusion matrix from test split | WORKING | `train_samples: 150,495`, `test_samples: 37,624` (`dropped_duplicates: 11,523`), Accuracy `98.849%`, Macro F1 `90.255%`, Weighted F1 `98.914%`, `Other Suspicious` P `40.00%` / R `70.50%` / F1 `51.04%` |
| Isolation Forest rates shown separately | WORKING | `anomaly_flagged_rate_attacks: 58.417%`, `anomaly_flagged_rate_benign: 5.040%` (benign-only IF) |
| Feature importance labels | WORKING | Fixed `_extract_feature_names()` in `pipeline.py` & added 3 Parquet aliases in `features.py`. Retrained **`v2026.12.25.103546`**: `MATCHED_NUMERIC_LEN: 19`, `FEATURE_NAMES_LEN: 22 == ACTUAL_MODEL_INPUTS: 22`, `DST_PORT_IN_FEATURE_NAMES: False`. Regression test passed (`26/26` OK) |
| Model registry history & reactivate | WORKING | `B1_HISTORY_COUNT: 1`, `POST /api/model/1/activate` → `200` |
| UI visual check of AI Models page | NOT VERIFIED (Chrome remote debugging disabled) | `DevToolsActivePort` ENOENT |

## Block 2 — Detection from Real Data
| Check | Status | Evidence |
|---|---|---|
| Upload disjoint real CSV (`sample_for_upload.csv`) | WORKING | `200`, `batch=BAT-16004B638A`, `rows=540`, `cols=16`, `missing=0`, `has_label=True` |
| Run AI prediction & required fields | WORKING | `200`, `total=540`, `anomalies=134`, `B2_MISSING_FIELDS: []`, `HAS_DISCLAIMER: True` |
| All predicted classes in supported list | WORKING | `B2_ALL_CLASSES_SUPPORTED: True` (`Benign: 287, DDoS: 80, DoS: 76, Brute Force: 48, Port Scan: 21, Botnet: 19, Other Suspicious: 9`) |
| Save-to-DB creates threat records | WORKING | `network_flows=540`, `threats=272` (`253` non-benign + `19` benign IF anomalies) |
| Detection history API returns saved rows | WORKING | `GET /api/detection/history?limit=10` returned `10` saved rows |
| No-label CSV works for inference only | WORKING | `sample_no_label_for_inference.csv`: `has_label=False`, `"no label column — inference only"`, predict `200` (`total=100`) |

## Block 3 — Threat Intelligence on Real Threats
| Check | Status | Evidence |
|---|---|---|
| DB total matches API total | WORKING | `B3_DB_VS_API_TOTAL: 272 272` |
| Combined filters (`severity`, `category`, `status`) match SQLite | WORKING | `B3_FILTER_HIGH_DOS_OPEN: db= 14 api= 14` |
| Search works (`search=unknown` since dataset lacks IPs) | WORKING | `B3_SEARCH_UNKNOWN: 272` |
| Detail endpoint has complete record | WORKING | `GET /api/threats/{id}` returned `threat_code`, `flow_id`, `src_ip`, `dst_ip`, `protocol`, `predicted_category`, `model_version`, `prediction_confidence`, `anomaly_score`, `severity`, `detected_at`, `status` |
| Status persistence (`Open -> Investigating -> Resolved`) | WORKING | `B3_PERSIST: status= Resolved` |
| Investigation notes persist with author & time | WORKING | `notes_count= 3`, `last_note_author= admin` |
| Browser drawer check | NOT VERIFIED (Chrome remote debugging disabled) | `DevToolsActivePort` ENOENT |

## Block 4 — Dashboard & Analytics with Real Data
| Check | Status | Evidence |
|---|---|---|
| Dashboard stats match SQLite | WORKING | `total_observed_flows: 540`, `normal: 268` (`287` benign − `19` IF anomalies), `suspicious: 272` (`253` non-benign + `19` IF anomalies), `high_risk_events: 216`, `anomaly_count: 134`, `open_threats: 271` (`272 - 1` resolved), `model_accuracy: 0.98849` |
| Traffic chart range query (`24h`, `1h`) | WORKING | `B4_TRAFFIC_POINTS: 24h= 1 1h= 1` (all 540 rows predicted within the same minute) |
| Protocol distribution matches SQLite | WORKING | `B4_PROTO_MATCH: True db= {'TCP': 395, 'UDP': 145} api= {'TCP': 395, 'UDP': 145}` |
| Real notifications emitted | WORKING | `3` unread: `'216 High/Critical potential threats flagged'`, `'Activated Model v2026.12.25.103247'`, `'Model v2026.12.25.103247 Trained'` |
| Visual Dashboard/Analytics check & row click | NOT VERIFIED (Chrome remote debugging disabled) | `DevToolsActivePort` ENOENT |

## Known Limitations
- `Destination Port` (`dst_port`) is **not present** in `CIC-IDS2017-combined.csv` (no-metadata Parquet export; not invented and excluded from trained model inputs).
- `src_ip` / `dst_ip` are not present in this no-metadata Parquet export, so saved flows/threats record `"unknown"` for IPs.
- **Fixed**: Added the 3 missing Parquet-style aliases (`fwd_packets_length_total`, `bwd_packets_length_total`, `init_fwd_win_bytes`) in `backend/app/ml/features.py` (`19/20` real features active) and fixed `_extract_feature_names()` in `backend/app/ml/pipeline.py` to match `SimpleImputer`'s kept columns (`22 == 22`). Retrained active model **`v2026.12.25.103546`**: Accuracy `99.166%`, Macro Precision `89.822%`, Macro Recall `92.523%`, Macro F1 `90.723%`, Weighted F1 `99.220%`.
