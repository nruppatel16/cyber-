# Vanguard

A security log analytics pipeline that ingests AWS CloudTrail-style auth logs, detects
anomalous user behaviour using Z-score and Isolation Forest, and surfaces alerts through
a command-line interface. Built as a portfolio project targeting cloud security roles.

**The problem it solves:** SOC analysts drown in log volume. A 200-person company
generates tens of thousands of auth events per day. Manual review is impossible.
Vanguard applies statistical anomaly detection to surface the 0.1% of events worth
looking at — brute force attacks, off-hours service account access, impossible travel —
so analysts can focus on investigation rather than triage.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                          cli.py                                 │
│              (argparse entry point — orchestrates all steps)    │
└───────┬────────────────┬───────────────────────┬───────────────┘
        │                │                       │
        ▼                ▼                       ▼
┌──────────────┐  ┌─────────────────┐  ┌─────────────────────────┐
│  generator/  │  │   ingestion/    │  │       detection/         │
│              │  │                 │  │                           │
│ log_generator│  │  pipeline.py    │  │  base_detector.py        │
│ .py          │  │  (normalise,    │  │  zscore_detector.py      │
│              │  │   validate,     │  │  isolation_forest.py     │
│ Synthetic    │  │   derive fields)│  │                           │
│ CloudTrail   │  └───────┬─────────┘  └──────────┬──────────────┘
│ JSON logs    │          │                        │
└──────┬───────┘          │                        │
       │                  ▼                        │
       │          ┌───────────────┐                │
       │          │   storage/    │◄───────────────┘
       └─────────►│               │
                  │  db.py        │
                  │  (DuckDB,     │
                  │   columnar,   │
                  │   embedded)   │
                  └───────────────┘
                  data/processed/vanguard.duckdb
```

Data flow: `generate` → raw JSON → `ingest` → DuckDB → `detect` → alerts

---

## Install & Run

Requires Python 3.11+. Tested on macOS and Linux.

```bash
# 1. Clone
git clone https://github.com/nruppatel16/cyber-
cd cyber-

# 2. Create virtual environment
python3 -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Generate 30 days of synthetic logs (includes 3 attack scenarios)
python cli.py generate --days 30 --inject-attacks

# 5. Ingest logs into DuckDB
python cli.py ingest --input data/raw/logs.json

# 6. Run all detectors
python cli.py detect --method all

# 7. Print summary report
python cli.py report
```

### Run tests

```bash
python -m unittest discover tests/ -v
```

---

## Example Output

```
$ python cli.py generate --days 30 --inject-attacks

📋 Generating 30 days of logs for 20 users...
  ✅ Generated 9,847 normal user events

🚨 Injecting attack scenarios...
  [generator] Injecting brute force: jsmith @ 2024-06-15T14:00:00+00:00
  [generator] Injecting off-hours access: admin_svc @ 2024-06-16T03:17:43+00:00
  [generator] Injecting impossible travel: alee @ 2024-06-18T09:10:00+00:00

✅ Wrote 9,871 log entries to data/raw/logs.json

$ python cli.py ingest --input data/raw/logs.json

📥 Starting ingestion from data/raw/logs.json...
  📄 Loaded 9,871 raw log entries
  [db] Connected to data/processed/vanguard.duckdb
  ✅ Normalised 9,868 records (3 dropped)
     ⚠️  3 dropped: malformed_ip

📊 Ingested 9,868 records. Dropped 3 (3 malformed_ip). Skipped 0 duplicates.

$ python cli.py detect --method all

📊 Data split: 7,234 training rows | 2,634 test rows
   Training window:  up to  2024-06-21
   Detection window: from   2024-06-21

🔍 Running Z-Score Login Frequency Detector...
  [zscore] Trained baselines for 20 users (0 skipped — insufficient history)
  🚨 Z-Score Login Frequency Detector: 2 anomalies detected
     HIGH: 1

  🔴 HIGH | jsmith | 2024-06-15 14:00 UTC
     User 'jsmith' had 15 logins in the hour starting 2024-06-15 14:00 UTC.
     Their baseline is 1.2 ± 0.4 logins/hr. Z-score: 34.50.

🔍 Running Isolation Forest Access Pattern Detector...
  [iforest] Trained on 412 sessions (5 features, contamination=0.05)
  🚨 Isolation Forest Access Pattern Detector: 3 anomalies detected
     HIGH: 1
     MED:  2

  🔴 HIGH | admin_svc | 2024-06-16 03:17 UTC
     Isolation Forest flagged session by 'admin_svc': off-hours access (hour 3);
     weekend access. Anomaly score: -0.1823.

📊 Total detections: 5  (🔴 2 HIGH | 🟠 2 MED | 🟡 1 LOW)
🚨 Review the alerts above.
```

---

## Module Overview

| Module | What it does |
|--------|-------------|
| `cli.py` | Argparse entry point; routes commands to pipeline components |
| `config.py` | All tuneable constants in one place (thresholds, paths, defaults) |
| `vanguard/generator/log_generator.py` | Generates synthetic CloudTrail-style JSON logs with 3 injected attack scenarios |
| `vanguard/ingestion/schema.py` | Dataclasses for normalised records and ingestion stats |
| `vanguard/ingestion/pipeline.py` | Validates, normalises, and deduplicates raw logs before storing |
| `vanguard/storage/db.py` | DuckDB wrapper; creates schema, bulk-inserts, provides query helpers |
| `vanguard/detection/base_detector.py` | Abstract base class enforcing `train/detect/explain` interface |
| `vanguard/detection/zscore_detector.py` | Flags users whose login frequency deviates >2.5σ from their baseline |
| `vanguard/detection/isolation_forest.py` | Flags sessions with unusual behavioural feature combinations |

---

## Dependency Choices

| Library | Why |
|---------|-----|
| `duckdb` | Columnar, embedded, no server. Fast for analytical queries (GROUP BY, window functions). |
| `pandas` | DataFrame interface that scikit-learn expects. DuckDB's `.df()` returns one directly. |
| `numpy` | Vectorised stats operations. Used by pandas and sklearn internally. |
| `scikit-learn` | Industry-standard Isolation Forest implementation. Consistent `.fit/.predict` API. |
| `faker` | Generates realistic user names and IPs. Makes synthetic logs look plausible. |

No `click`, `rich`, `pydantic`, or `loguru`. Every dependency must be justifiable in an interview.

---

## What's Coming in Phase 2

- Real AWS CloudTrail ingestion via `boto3`
- 20 hand-written Sigma detection rules compiled to Python
- GitHub Actions CI that regression-tests rules on sample logs
- Streamlit dashboard: login timeline, anomaly heatmap, live detection feed

---

## Known Limitations

See [docs/known_limitations.md](docs/known_limitations.md) for a complete list.
The short version: batch-only (no real-time), synthetic data, single DuckDB file,
Z-score assumes normal distribution (login data is Poisson), no multi-tenancy.
