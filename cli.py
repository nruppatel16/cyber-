"""
Vanguard CLI — entry point for the full detection pipeline.

Usage:
  python cli.py generate --days 30 --inject-attacks
  python cli.py ingest --input data/raw/logs.json
  python cli.py detect --method zscore
  python cli.py detect --method isolation-forest
  python cli.py detect --method all
  python cli.py report

Why argparse instead of Click or Typer?
  argparse is stdlib — no extra install, simpler to explain in an interview,
  and sufficient for a pipeline with five commands. Click and Typer add
  value for large CLIs with many nested subcommands; we don't need that yet.
"""

import argparse
import json
import sys
from pathlib import Path

from config import (
    DEFAULT_LOG_FILE,
    DEFAULT_DB_FILE,
    IFOREST_TRAIN_DAYS,
)


def cmd_generate(args: argparse.Namespace) -> None:
    """Run the log generator."""
    from vanguard.generator.log_generator import generate_logs

    output = Path(args.output) if args.output else DEFAULT_LOG_FILE
    generate_logs(
        days=args.days,
        num_users=args.users,
        inject_attacks=args.inject_attacks,
        output_path=output,
    )
    print("\n✅ Generation complete.")


def cmd_ingest(args: argparse.Namespace) -> None:
    """Run the ingestion pipeline."""
    from vanguard.ingestion.pipeline import run_pipeline

    input_path = Path(args.input)
    stats = run_pipeline(input_path=input_path, db_path=DEFAULT_DB_FILE)
    print("\n✅ Ingestion complete.")


def cmd_detect(args: argparse.Namespace) -> None:
    """Run one or both detectors and print alerts."""
    import pandas as pd
    from vanguard.storage.db import VanguardDB
    from vanguard.detection.zscore_detector import ZScoreDetector
    from vanguard.detection.isolation_forest import IsolationForestDetector

    method = args.method.lower()

    with VanguardDB(DEFAULT_DB_FILE) as db:
        all_logs = db.get_all_auth_logs()

        if all_logs.empty:
            print("❌ No data in database. Run: python cli.py ingest --input data/raw/logs.json")
            sys.exit(1)

        all_logs["timestamp_utc"] = pd.to_datetime(all_logs["timestamp_utc"], utc=True)
        split_ts = all_logs["timestamp_utc"].min() + pd.Timedelta(days=IFOREST_TRAIN_DAYS)

        train_df = all_logs[all_logs["timestamp_utc"] < split_ts].copy()
        test_df = all_logs[all_logs["timestamp_utc"] >= split_ts].copy()

        print(f"\n📊 Data split: {len(train_df):,} training rows | {len(test_df):,} test rows")
        print(f"   Training window:  up to  {split_ts.date()}")
        print(f"   Detection window: from   {split_ts.date()}\n")

        detectors = []
        if method in ("zscore", "all"):
            detectors.append(ZScoreDetector())
        if method in ("isolation-forest", "all"):
            detectors.append(IsolationForestDetector())

        if not detectors:
            print(f"❌ Unknown method '{args.method}'. Use: zscore, isolation-forest, all")
            sys.exit(1)

        all_detections = []

        for detector in detectors:
            print(f"🔍 Running {detector.name}...")
            detector.train(train_df)
            detections = detector.detect(test_df)
            all_detections.extend(detections)

            print(detector.summary(detections))

            for d in detections:
                severity_icon = {"HIGH": "🔴", "MED": "🟠", "LOW": "🟡"}.get(d.severity, "⚪")
                print(f"\n  {severity_icon} {d.severity} | {d.user_id} | "
                      f"{d.timestamp_utc.strftime('%Y-%m-%d %H:%M UTC')}")
                print(f"     {d.description}")

        if args.output_json and all_detections:
            output_path = Path(args.output_json)
            with open(output_path, "w") as f:
                json.dump([d.to_dict() for d in all_detections], f, indent=2, default=str)
            print(f"\n📁 Detections written to {output_path}")

        total = len(all_detections)
        high = sum(1 for d in all_detections if d.severity == "HIGH")
        med = sum(1 for d in all_detections if d.severity == "MED")
        low = sum(1 for d in all_detections if d.severity == "LOW")
        print(f"\n📊 Total detections: {total}  (🔴 {high} HIGH | 🟠 {med} MED | 🟡 {low} LOW)")

        if total == 0:
            print("✅ No anomalies detected in the test window.")
        else:
            print("🚨 Review the alerts above.")


def cmd_report(args: argparse.Namespace) -> None:
    """Print a summary report of the current database state."""
    from vanguard.storage.db import VanguardDB

    print("\n📊 Vanguard — Database Summary Report")
    print("=" * 50)

    try:
        with VanguardDB(DEFAULT_DB_FILE) as db:
            stats = db.get_summary_stats()
    except Exception as e:
        print(f"❌ Could not open database: {e}")
        print("   Run: python cli.py ingest --input data/raw/logs.json")
        sys.exit(1)

    print(f"  Total events:    {stats['total_events']:,}")
    print(f"  Unique users:    {stats['unique_users']:,}")
    print(f"  Unique sessions: {stats['unique_sessions']:,}")
    print(f"  Failed events:   {stats['failed_events']:,}")
    print(f"  Earliest log:    {stats['earliest']}")
    print(f"  Latest log:      {stats['latest']}")
    print(f"  Database:        {DEFAULT_DB_FILE}")
    print("=" * 50)

    # Quick heuristic checks
    with VanguardDB(DEFAULT_DB_FILE) as db:
        failed = db.get_failed_logins(threshold=5, window_minutes=10)
        off_hours = db.get_off_hours_access(start_hour=22, end_hour=6)

    if not failed.empty:
        print(f"\n⚠️  Brute force candidates (≥5 fails in 10 min): {len(failed)} user(s)")
        for _, row in failed.iterrows():
            print(f"   {row['user_id']} — {int(row['max_failures'])} failures")

    if not off_hours.empty:
        print(f"\n⚠️  Off-hours access events (10pm–6am): {len(off_hours)}")
        top = off_hours.head(5)
        for _, row in top.iterrows():
            print(f"   {row['user_id']} @ {row['timestamp_utc']} from {row['source_ip']}")

    print("\n✅ Report complete. Run 'python cli.py detect --method all' for full detection.")


def build_parser() -> argparse.ArgumentParser:
    """Build and return the top-level argument parser."""
    parser = argparse.ArgumentParser(
        prog="vanguard",
        description="Vanguard — Security log analytics and anomaly detection pipeline",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python cli.py generate --days 30 --inject-attacks
  python cli.py ingest --input data/raw/logs.json
  python cli.py detect --method all
  python cli.py report
        """,
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # ── generate ───────────────────────────────────────────────────────────
    gen = subparsers.add_parser("generate", help="Generate synthetic log data")
    gen.add_argument("--days", type=int, default=30,
                     help="Days of logs to generate (default: 30)")
    gen.add_argument("--users", type=int, default=20,
                     help="Number of normal users (default: 20)")
    gen.add_argument("--inject-attacks", action="store_true", default=True,
                     help="Inject attack scenarios (default: True)")
    gen.add_argument("--no-inject-attacks", dest="inject_attacks", action="store_false")
    gen.add_argument("--output", type=str, default=None,
                     help=f"Output file path (default: {DEFAULT_LOG_FILE})")

    # ── ingest ─────────────────────────────────────────────────────────────
    ing = subparsers.add_parser("ingest", help="Ingest raw logs into DuckDB")
    ing.add_argument("--input", type=str, default=str(DEFAULT_LOG_FILE),
                     help=f"Input JSON log file (default: {DEFAULT_LOG_FILE})")

    # ── detect ─────────────────────────────────────────────────────────────
    det = subparsers.add_parser("detect", help="Run anomaly detection")
    det.add_argument("--method", choices=["zscore", "isolation-forest", "all"],
                     default="all", help="Detection method (default: all)")
    det.add_argument("--output-json", type=str, default=None,
                     help="Save detections to a JSON file")

    # ── report ─────────────────────────────────────────────────────────────
    subparsers.add_parser("report", help="Print database summary and quick heuristic report")

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    dispatch = {
        "generate": cmd_generate,
        "ingest": cmd_ingest,
        "detect": cmd_detect,
        "report": cmd_report,
    }

    try:
        dispatch[args.command](args)
    except KeyboardInterrupt:
        print("\n⚠️  Interrupted.")
        sys.exit(1)
    except Exception as e:
        print(f"\n❌ Error: {e}")
        raise


if __name__ == "__main__":
    main()
