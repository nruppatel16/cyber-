# Vanguard — Architecture

## System Overview

Vanguard is a batch analytics pipeline. Data flows in one direction:
generate → ingest → detect → report. There is no feedback loop in Phase 1.

```
External / Synthetic Source
         │
         ▼
┌─────────────────────┐
│   Log Generator     │  vanguard/generator/log_generator.py
│                     │
│  Synthetic CloudTrail│  Outputs: data/raw/logs.json
│  JSON (Phase 1)     │
└──────────┬──────────┘
           │  raw JSON (unsanitised)
           ▼
┌─────────────────────┐
│  Ingestion Pipeline │  vanguard/ingestion/pipeline.py
│                     │
│  • Validate IPs     │  Reads: data/raw/logs.json
│  • Normalise UTC    │  Writes: DuckDB auth_logs table
│  • Lowercase UIDs   │
│  • Derive fields    │
│  • Dedup by session │
└──────────┬──────────┘
           │  normalised records
           ▼
┌─────────────────────┐
│     DuckDB Store    │  vanguard/storage/db.py
│                     │
│  Table: auth_logs   │  File: data/processed/vanguard.duckdb
│  (columnar, embed.) │
└──────┬──────────────┘
       │  DataFrames via query helpers
       ├─────────────────────┐
       ▼                     ▼
┌────────────────┐  ┌────────────────────────┐
│  Z-Score       │  │  Isolation Forest       │
│  Detector      │  │  Detector               │
│                │  │                         │
│  Per-user      │  │  Session-level feature  │
│  login freq.   │  │  matrix (5 features)    │
│  baseline      │  │  sklearn IsolationForest│
└───────┬────────┘  └───────────┬─────────────┘
        │                       │
        └───────────┬───────────┘
                    │  List[Detection]
                    ▼
          ┌──────────────────┐
          │    CLI Report    │  cli.py
          │                  │
          │  Severity icons  │
          │  Human-readable  │
          │  alert messages  │
          └──────────────────┘
```

## Component Responsibilities

### cli.py
Routes CLI commands to the right pipeline stage. Does not contain business logic.
Uses argparse (stdlib) — no extra dependency.

### config.py
Single source of truth for all constants: file paths, thresholds, seeds.
If a threshold is hardcoded anywhere else in the codebase, that's a bug.

### generator/log_generator.py
Creates synthetic logs with known ground truth (we know which events are attacks).
Seeded with `random.seed(42)` for reproducibility.

### ingestion/pipeline.py
Normalisation layer. Every record goes through validate → normalise → derive.
Records that fail validation are counted and dropped, not silently ignored.
Idempotent: `session_id` is the dedup key.

### storage/db.py
DuckDB wrapper. Provides query helpers that return pandas DataFrames.
DuckDB chosen over SQLite for columnar query performance on aggregations.

### detection/base_detector.py
Abstract base class enforcing `train()`, `detect()`, `explain()` interface.
Strategy pattern: CLI calls `detector.train(train_df)` → `detector.detect(test_df)`
without knowing which detector it's running.

### detection/zscore_detector.py
Statistical baseline per user. Unsupervised. O(n) training, O(n) detection.
Assumption: login frequency is approximately normally distributed (acknowledged limitation).

### detection/isolation_forest.py
Tree-based unsupervised anomaly detection. No labels required.
100 trees, contamination=5%, random_state=42 (reproducible).
Features: hour_of_day, day_of_week, login_count_last_1h, unique_resources, failed_ratio.

## Data Schema

### auth_logs (DuckDB table)

| Column | Type | Source |
|--------|------|--------|
| session_id | VARCHAR (PK) | Raw log — dedup key |
| user_id | VARCHAR | Lowercased, stripped |
| source_ip | VARCHAR | Validated by ipaddress module |
| country | VARCHAR | Derived: static IP prefix map |
| timestamp_utc | TIMESTAMP | Normalised to UTC |
| event_type | VARCHAR | Raw log |
| resource | VARCHAR | Raw log |
| success | BOOLEAN | Raw log |
| user_agent | VARCHAR | Raw log |
| hour_of_day | INTEGER | Derived: 0–23 |
| day_of_week | INTEGER | Derived: 0=Mon…6=Sun |
| is_business_hours | BOOLEAN | Derived: 8am–6pm Mon–Fri UTC |

## Train / Test Split

Temporal split — never shuffle:
- Training: first 21 days of data
- Detection: last 9 days of data

Why temporal and not random? Shuffling would let the model see future data during
training (data leakage). In a time-series context, the model must only learn from
data that would have been available at prediction time.

## Dependency Graph

```
cli.py
├── vanguard/generator/log_generator.py
│   └── config.py
├── vanguard/ingestion/pipeline.py
│   ├── vanguard/ingestion/schema.py
│   ├── vanguard/storage/db.py
│   └── config.py
└── vanguard/detection/
    ├── base_detector.py
    │   └── vanguard/ingestion/schema.py
    ├── zscore_detector.py
    │   └── base_detector.py, config.py
    └── isolation_forest.py
        └── base_detector.py, config.py
```

## Phase 2 Changes (Preview)

- `generator/` replaced by `ingestion/cloudtrail_reader.py` (boto3 S3 reader)
- `detection/sigma_engine.py` added for rule-based detection alongside ML
- `dashboard/` added: Streamlit app reading directly from DuckDB
- `ci/` added: GitHub Actions workflow for rule regression testing

The DuckDB schema stays the same in Phase 2 — only the ingestion source changes.
