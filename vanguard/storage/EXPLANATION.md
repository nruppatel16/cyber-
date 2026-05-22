# Storage (DuckDB) — EXPLANATION.md

## What this component does

Provides the database layer for Vanguard using DuckDB. It creates two tables
(`auth_logs`, `access_logs`), handles bulk inserts with deduplication, and
exposes query helpers that return Pandas DataFrames — the format the detection
pipeline expects.

## Why I built it this way

**Why DuckDB instead of SQLite or PostgreSQL?**

DuckDB is a *columnar* database. This means data is stored column by column
rather than row by row. For analytical queries like "compute the average login
count per user over 14 days," a columnar store only reads the `user_id`,
`timestamp_utc`, and `login_count` columns — it skips everything else. SQLite
reads entire rows even when you only need two fields from them.

PostgreSQL would work, but requires a running server, credentials, and a
connection string. A portfolio project should work with three commands:
`git clone`, `pip install -r requirements.txt`, `python cli.py generate`.

DuckDB runs embedded (in-process, like SQLite) but with columnar storage
and full SQL including window functions. It's what modern data engineering
teams actually use for analytical workloads.

**Why wrap it in a class instead of using raw SQL everywhere?**

The `VanguardDB` class gives the rest of the codebase a stable interface.
If we later switch from DuckDB to something else (Polars LazyFrame, BigQuery),
only `db.py` changes — not the pipeline, not the detectors, not the CLI.
This is the Repository pattern from software engineering.

## The algorithm / logic explained

1. On first run, `_create_schema()` creates tables with `IF NOT EXISTS` — safe
   to call every startup without wiping data.
2. On bulk insert, we register a Pandas DataFrame as a DuckDB relation and use
   `INSERT OR IGNORE` — any row whose `session_id` already exists is skipped.
3. Query helpers build SQL that returns DataFrames. Returning DataFrames instead
   of raw rows means the detection pipeline can use pandas/numpy directly.

**The deduplication mechanism:** `session_id` is the PRIMARY KEY on both tables.
`INSERT OR IGNORE` silently skips any insert that would violate the primary key
constraint. Running the pipeline twice on the same file results in exactly the
same row count as running it once.

## Why these specific tools/libraries

- **`duckdb`**: Columnar, embedded, no server. Analytical query performance
  on a laptop rivals PostgreSQL with proper indexes. Used by DoorDash, MotherDuck,
  and increasingly by data teams replacing Spark for moderate-scale workloads.
- **`pandas`**: DataFrames are what scikit-learn expects. DuckDB's `.df()` method
  returns a DataFrame directly — zero-copy when possible.

## What I'd do differently with more time

- Add proper indexing on `(user_id, timestamp_utc)` for the window queries
- Partition large tables by month (DuckDB supports this in newer versions)
- Add a migration system so schema changes don't require dropping tables
- Use DuckDB's Parquet export for long-term archival of processed logs
- Add connection pooling if we later expose this via an API

## Interview questions I should be able to answer cold

**Q: Why DuckDB instead of SQLite?**
A: SQLite is row-oriented: fast for point lookups by primary key, slow for
full-table scans with aggregations. Our detectors compute rolling averages and
window functions over millions of rows. DuckDB is columnar: it only reads the
columns you query, making those operations significantly faster.

**Q: What does "columnar storage" mean and why does it matter for analytics?**
A: Row-oriented storage writes all columns of a row together on disk
(user_id | timestamp | ip | event_type...). Columnar storage writes each column
together (all user_ids, then all timestamps). For a query that reads only
user_id and timestamp, columnar reads ~2x less data — faster queries, less I/O.

**Q: How does your deduplication work?**
A: session_id is the primary key. We use `INSERT OR IGNORE`, which silently
skips any row whose session_id already exists. Running the pipeline twice on the
same input file produces identical row counts as running it once.

**Q: What's a window function and where do you use one?**
A: A window function computes a value for each row using a "window" of related
rows, without collapsing them into groups. In `get_failed_logins`, I use a window
function to count failures per user within a rolling 10-minute window — this finds
brute force bursts without needing a complex subquery loop.

**Q: How would you scale this to handle 50 million events per day?**
A: DuckDB handles single-node analytics well up to ~100GB. Beyond that:
partition data by day into Parquet files on S3, use DuckDB's S3 integration or
migrate to Databricks/Snowflake for the query layer. The detector code wouldn't
change — only the storage backend.
