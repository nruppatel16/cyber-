"""
Synthetic CloudTrail-style log generator for Vanguard.

Generates realistic-looking AWS authentication and access logs without
needing a live AWS account. This lets us develop and test the full
detection pipeline locally.

Why synthetic data instead of a public dataset:
  - We control exactly which attack patterns are injected
  - We know ground truth (which events ARE anomalies), so we can
    measure detection accuracy
  - No PII or real credentials end up in a portfolio project
"""

import json
import random
import uuid
import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Dict, Any

from faker import Faker

from config import (
    GEN_DEFAULT_DAYS,
    GEN_DEFAULT_USERS,
    GEN_RANDOM_SEED,
    BUSINESS_HOUR_START,
    BUSINESS_HOUR_END,
    BUSINESS_DAYS,
    CORP_IP_PREFIXES,
    REMOTE_IP_PREFIXES,
    DATA_RAW_DIR,
    DEFAULT_LOG_FILE,
)

# Seed both random and Faker for reproducibility.
# With the same seed, every run produces the same logs — useful for demos.
random.seed(GEN_RANDOM_SEED)
fake = Faker()
Faker.seed(GEN_RANDOM_SEED)

# ── AWS resource name pools ────────────────────────────────────────────────
S3_BUCKETS = [
    "arn:aws:s3:::prod-financial-reports",
    "arn:aws:s3:::dev-ml-datasets",
    "arn:aws:s3:::backup-archives-2024",
    "arn:aws:s3:::employee-records",
    "arn:aws:s3:::audit-logs-raw",
]

IAM_RESOURCES = [
    "arn:aws:iam::123456789012:role/AdminRole",
    "arn:aws:iam::123456789012:role/DataAnalystRole",
    "arn:aws:iam::123456789012:user/svc-pipeline",
    "arn:aws:iam::123456789012:policy/ReadOnlyAccess",
]

EC2_RESOURCES = [
    "arn:aws:ec2:ca-central-1:123456789012:instance/i-0abc1234",
    "arn:aws:ec2:ca-central-1:123456789012:instance/i-0def5678",
    "arn:aws:ec2:ca-central-1:123456789012:security-group/sg-prod",
]

EVENT_TYPES = {
    "auth": ["ConsoleLogin", "AssumeRole", "GetSessionToken"],
    "s3": ["GetObject", "PutObject", "DeleteObject", "ListBucket"],
    "iam": ["CreateUser", "AttachRolePolicy", "ListRoles", "GetUser"],
    "ec2": ["StartInstances", "StopInstances", "DescribeInstances"],
}

USER_AGENTS = [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
    "aws-cli/2.15.0 Python/3.11.8 Darwin/23.4.0 botocore/2.0.0",
    "Boto3/1.34.69 Python/3.11.8 Linux/5.15.0 Botocore/1.34.69",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "aws-sdk-java/1.12.600",
]


def _random_corp_ip() -> str:
    """Generate a plausible corporate or remote-worker IP address."""
    prefix = random.choice(CORP_IP_PREFIXES + REMOTE_IP_PREFIXES)
    return prefix + str(random.randint(1, 254))


def _random_business_timestamp(base_date: datetime) -> datetime:
    """
    Return a timestamp during business hours (8am–6pm) on a weekday.

    We add jitter so users don't all log in at exactly 9:00 AM — that
    would make the data look synthetic even to a casual observer.
    Only shift backward (never forward) so we never produce future timestamps.
    """
    # Find a weekday within the past 2 days of base_date
    for _ in range(10):
        candidate = base_date + timedelta(days=random.randint(-2, 0))
        if candidate.weekday() in BUSINESS_DAYS:
            break

    hour = random.randint(BUSINESS_HOUR_START, BUSINESS_HOUR_END - 1)
    minute = random.randint(0, 59)
    second = random.randint(0, 59)
    return candidate.replace(hour=hour, minute=minute, second=second,
                             tzinfo=timezone.utc)


def _make_log_entry(
    user_id: str,
    timestamp: datetime,
    source_ip: str,
    event_type: str,
    resource: str,
    success: bool,
    session_id: str,
) -> Dict[str, Any]:
    """Build a single log entry dict matching our schema."""
    return {
        "timestamp": timestamp.isoformat(),
        "user_id": user_id,
        "source_ip": source_ip,
        "event_type": event_type,
        "resource": resource,
        "success": success,
        "session_id": session_id,
        "user_agent": random.choice(USER_AGENTS),
    }


def generate_normal_user_logs(
    user_id: str,
    start_date: datetime,
    days: int,
    home_ip: str,
) -> List[Dict[str, Any]]:
    """
    Generate plausible activity for one normal employee.

    Normal users:
      - Log in 1–3 times per weekday
      - Mostly during business hours
      - Mostly from the same IP range (home or office)
      - Access a predictable subset of resources
    """
    logs = []
    for day_offset in range(days):
        current_date = start_date + timedelta(days=day_offset)

        # Skip weekends most of the time (realistic)
        if current_date.weekday() not in BUSINESS_DAYS:
            if random.random() < 0.95:  # 5% chance of weekend work
                continue

        logins_today = random.randint(1, 3)
        for _ in range(logins_today):
            ts = _random_business_timestamp(current_date)
            session = str(uuid.uuid4())

            # Auth log entry
            logs.append(_make_log_entry(
                user_id=user_id,
                timestamp=ts,
                source_ip=home_ip,
                event_type="ConsoleLogin",
                resource="AWS::Console",
                success=True,
                session_id=session,
            ))

            # 2–5 resource access events per session
            for _ in range(random.randint(2, 5)):
                access_ts = ts + timedelta(minutes=random.randint(1, 30))
                category = random.choice(["s3", "iam", "ec2"])
                resources = {"s3": S3_BUCKETS, "iam": IAM_RESOURCES, "ec2": EC2_RESOURCES}
                logs.append(_make_log_entry(
                    user_id=user_id,
                    timestamp=access_ts,
                    source_ip=home_ip,
                    event_type=random.choice(EVENT_TYPES[category]),
                    resource=random.choice(resources[category]),
                    success=True,
                    session_id=session,
                ))

    return logs


# ── Attack scenario injectors ──────────────────────────────────────────────

def inject_brute_force(base_date: datetime) -> List[Dict[str, Any]]:
    """
    SCENARIO A — Brute force attack on user 'jsmith'.

    15 failed logins over 4 minutes from the same external IP.
    Real brute force attacks often come from a single IP or small pool of IPs.
    The pattern: rapid failures followed by a success is the classic indicator.
    """
    logs = []
    attack_ip = "185.220.101.45"  # Known Tor exit node range for realism
    attack_time = base_date.replace(hour=14, minute=0, second=0, tzinfo=timezone.utc)
    attack_session = str(uuid.uuid4())

    print(f"  [generator] Injecting brute force: jsmith @ {attack_time.isoformat()}")

    for i in range(15):
        ts = attack_time + timedelta(seconds=i * 16)  # 15 attempts over ~4 min
        logs.append(_make_log_entry(
            user_id="jsmith",
            timestamp=ts,
            source_ip=attack_ip,
            event_type="ConsoleLogin",
            resource="AWS::Console",
            success=False,
            session_id=str(uuid.uuid4()),  # Each failed attempt is its own session
        ))

    # Attacker succeeds on the 16th attempt
    logs.append(_make_log_entry(
        user_id="jsmith",
        timestamp=attack_time + timedelta(minutes=4, seconds=30),
        source_ip=attack_ip,
        event_type="ConsoleLogin",
        resource="AWS::Console",
        success=True,
        session_id=attack_session,
    ))

    return logs


def inject_off_hours_access(base_date: datetime) -> List[Dict[str, Any]]:
    """
    SCENARIO B — Service account access at 3:17 AM on a Sunday.

    Service accounts shouldn't have interactive logins. When they do,
    especially on weekends and at odd hours, it often indicates a
    compromised credential or a misconfigured automation job.
    """
    # Find the next Sunday from base_date
    days_until_sunday = (6 - base_date.weekday()) % 7
    sunday = base_date + timedelta(days=days_until_sunday)
    attack_time = sunday.replace(hour=3, minute=17, second=43, tzinfo=timezone.utc)

    print(f"  [generator] Injecting off-hours access: admin_svc @ {attack_time.isoformat()}")

    session = str(uuid.uuid4())
    logs = [
        _make_log_entry(
            user_id="admin_svc",
            timestamp=attack_time,
            source_ip="198.51.100.77",  # External IP, not internal
            event_type="ConsoleLogin",
            resource="AWS::Console",
            success=True,
            session_id=session,
        )
    ]

    # Access sensitive resources immediately after — lateral movement pattern
    for i, resource in enumerate([IAM_RESOURCES[0], S3_BUCKETS[3], S3_BUCKETS[4]]):
        logs.append(_make_log_entry(
            user_id="admin_svc",
            timestamp=attack_time + timedelta(minutes=i + 1),
            source_ip="198.51.100.77",
            event_type="GetObject",
            resource=resource,
            success=True,
            session_id=session,
        ))

    return logs


def inject_impossible_travel(base_date: datetime) -> List[Dict[str, Any]]:
    """
    SCENARIO C — Impossible travel: Toronto login then Paris login 40 min later.

    A human cannot physically travel from Toronto to Paris in 40 minutes.
    This pattern indicates either credential sharing or account compromise.
    We tag IPs from different geographic regions to make this detectable.

    Note: In Phase 1 we approximate this with IP metadata. Phase 2 will use
    real GeoIP lookups to compute actual travel speed.
    """
    attack_time = base_date.replace(hour=9, minute=10, second=0, tzinfo=timezone.utc)
    toronto_ip = "142.150.0.1"   # Rogers Communications (Toronto, CA)
    paris_ip = "80.12.0.1"       # Orange S.A. (Paris, FR)

    print(f"  [generator] Injecting impossible travel: alee @ {attack_time.isoformat()}")

    session_toronto = str(uuid.uuid4())
    session_paris = str(uuid.uuid4())

    return [
        _make_log_entry(
            user_id="alee",
            timestamp=attack_time,
            source_ip=toronto_ip,
            event_type="ConsoleLogin",
            resource="AWS::Console",
            success=True,
            session_id=session_toronto,
        ),
        _make_log_entry(
            user_id="alee",
            timestamp=attack_time + timedelta(minutes=40),
            source_ip=paris_ip,
            event_type="ConsoleLogin",
            resource="AWS::Console",
            success=True,
            session_id=session_paris,
        ),
    ]


# ── Main generator ─────────────────────────────────────────────────────────

def generate_logs(
    days: int = GEN_DEFAULT_DAYS,
    num_users: int = GEN_DEFAULT_USERS,
    inject_attacks: bool = True,
    output_path: Path = DEFAULT_LOG_FILE,
) -> Path:
    """
    Generate a full synthetic log dataset and write it to disk.

    Returns the path to the output file.
    """
    print(f"\n📋 Generating {days} days of logs for {num_users} users...")

    # Use 2 days ago as end to give the backward-jitter in _random_business_timestamp
    # enough room — prevents any generated timestamp from landing in the future.
    end_date = (datetime.now(timezone.utc) - timedelta(days=2)).replace(
        hour=0, minute=0, second=0, microsecond=0
    )
    start_date = end_date - timedelta(days=days)

    all_logs: List[Dict[str, Any]] = []

    # Generate normal users
    for i in range(num_users):
        user_id = fake.user_name()
        home_ip = _random_corp_ip()
        user_logs = generate_normal_user_logs(user_id, start_date, days, home_ip)
        all_logs.extend(user_logs)

    print(f"  ✅ Generated {len(all_logs):,} normal user events")

    # Inject attack scenarios into the DETECTION window (last 9 days).
    # Attacks in the training window would train the model to consider them normal.
    # Days 22-27 of a 30-day range gives the detector a 21-day baseline first.
    detection_start = start_date + timedelta(days=22)

    if inject_attacks:
        print("\n🚨 Injecting attack scenarios...")
        all_logs.extend(inject_brute_force(detection_start))
        all_logs.extend(inject_off_hours_access(detection_start + timedelta(days=1)))
        all_logs.extend(inject_impossible_travel(detection_start + timedelta(days=3)))

    # Sort by timestamp so the file is in chronological order
    all_logs.sort(key=lambda e: e["timestamp"])

    # Write to disk
    DATA_RAW_DIR.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w") as f:
        json.dump(all_logs, f, indent=2, default=str)

    print(f"\n✅ Wrote {len(all_logs):,} log entries to {output_path}")
    return output_path


# ── CLI entry point ────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(description="Generate synthetic Vanguard logs")
    parser.add_argument("--days", type=int, default=GEN_DEFAULT_DAYS)
    parser.add_argument("--users", type=int, default=GEN_DEFAULT_USERS)
    parser.add_argument("--inject-attacks", action="store_true", default=True)
    parser.add_argument("--no-inject-attacks", dest="inject_attacks", action="store_false")
    parser.add_argument("--output", type=Path, default=DEFAULT_LOG_FILE)
    args = parser.parse_args()

    generate_logs(
        days=args.days,
        num_users=args.users,
        inject_attacks=args.inject_attacks,
        output_path=args.output,
    )


if __name__ == "__main__":
    main()
