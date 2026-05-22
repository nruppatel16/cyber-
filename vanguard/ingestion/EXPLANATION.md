# Ingestion Pipeline — EXPLANATION.md

## What this component does

Reads raw JSON logs from disk, validates and normalises each record, then
stores clean records in DuckDB. It handles timezone normalisation, IP
validation, user_id standardisation, and adds derived fields that make
detection queries faster. It's idempotent — running it twice on the same
file is safe and produces the same database state.

## Why I built it this way

**Why is UTC normalisation so important?**
Logs from different sources (application server, load balancer, CloudTrail)
arrive in different timezones or with no timezone at all. If you compute
"logins between 10pm and 6am" on non-normalised data, you'll get different
results depending on which server generated the log. UTC is the universal
reference — all comparisons happen in the same frame of reference.

**Why a static IP-to-country table instead of an API?**
MaxMind GeoIP, ipstack, and similar services require an API key, have rate
limits, cost money at scale, and introduce network latency into what should
be a local data pipeline. A static CSV/dict that covers the IP ranges we
actually generate is sufficient for Phase 1. Phase 2 can integrate GeoLite2
(free static database file, no API calls).

**Why drop malformed records instead of trying to fix them?**
The pipeline operates on the assumption that garbage input should be counted
and rejected, not silently corrected. Each drop reason goes into `IngestionStats`
so an analyst can investigate the source system. Silently "fixing" data means
you lose visibility into upstream problems.

## The algorithm / logic explained

1. Load the entire JSON file into memory (reasonable for Phase 1 log sizes).
2. For each record:
   a. Validate `source_ip` with Python's `ipaddress` module — if invalid, drop.
   b. Parse `timestamp` to a timezone-aware datetime and convert to UTC.
      If unparseable or in the future (clock skew), drop.
   c. Lowercase and strip `user_id` — "JSmith" and "jsmith" are the same person.
   d. Derive `country` from IP using static prefix table.
   e. Derive `hour_of_day` and `is_business_hours` from the UTC timestamp.
3. Collect all valid records into a list of dicts.
4. Bulk-insert into DuckDB using `INSERT OR IGNORE` — `session_id` is PRIMARY KEY,
   so any duplicate sessions are silently skipped (counted as `duplicates_skipped`).
5. Return `IngestionStats` with counts of everything that happened.

## Why these specific tools/libraries

- **`ipaddress` (stdlib)**: Validates both IPv4 and IPv6. Raises `ValueError`
  for anything malformed — we catch that and count the drop.
- **`datetime` (stdlib)**: `fromisoformat()` handles ISO 8601 with timezone offsets.
  We replace "Z" with "+00:00" for Python 3.10 compatibility.
- **`json` (stdlib)**: CloudTrail logs are JSON. No third-party parser needed.
- **`duckdb`**: See storage/EXPLANATION.md — columnar, embedded, fast for analytics.

## What I'd do differently with more time

- Replace the static IP-country map with MaxMind GeoLite2 (free static DB file)
- Add streaming ingestion for large files (process in chunks, not load all at once)
- Add schema validation: ensure required fields exist before any normalisation
- Add a proper logging framework (Python `logging` module) instead of print statements
- Track ingestion run history (when, how many records, drop rate) in a separate table
- Support JSONL format (one JSON object per line) which is more common in production

## Interview questions I should be able to answer cold

**Q: Why do you normalise timestamps to UTC at ingestion time?**
A: Because detection logic compares timestamps across records from different sources.
If server A logs in EST and server B logs in PST, "was this login at 3am?" has
different answers for each. UTC is the common reference frame. Fixing this at
ingestion means detectors never need to worry about timezones.

**Q: What does "idempotent" mean and how did you implement it?**
A: Idempotent means running the operation multiple times produces the same result
as running it once. We implement it using `session_id` as a PRIMARY KEY and
`INSERT OR IGNORE` — DuckDB skips any record whose session_id already exists.
Run the pipeline 10 times on the same file; the database state is identical
after the first run.

**Q: What would happen if your source IP validation was too strict?**
A: We'd drop valid records with unusual-but-legal IPs (IPv6 addresses, for example).
The drop rate would spike and an analyst would see it in IngestionStats. That's
the right signal — investigate the upstream system, don't silently accept bad data.

**Q: How would you handle a log file that's 50 GB?**
A: The current implementation loads the whole file into memory — that fails at
scale. The fix is streaming: read the file line by line (JSONL format), normalise,
buffer 10,000 records, bulk-insert the buffer, repeat. Memory usage stays constant
regardless of file size.

**Q: What's a derived field and why add them at ingestion time?**
A: A derived field is computed from raw data rather than directly recorded.
`hour_of_day` and `is_business_hours` are derived from `timestamp_utc`. We add
them at ingestion so detection queries can filter by `WHERE hour_of_day >= 22`
without recomputing `EXTRACT(HOUR FROM timestamp)` every time the query runs.
Pre-computation at ingestion time is a standard data warehouse pattern.
