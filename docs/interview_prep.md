# Vanguard — Interview Prep

These are the questions I should be able to answer cold, in a technical interview,
without notes. Read each answer out loud at least twice before any interview.

---

## Q: Why DuckDB instead of SQLite or PostgreSQL?

DuckDB is a columnar, embedded database. Columnar means data is stored column by
column rather than row by row — when a query asks for "the average login count per
user over 14 days," DuckDB only reads the user_id and timestamp columns, not every
other field. SQLite reads entire rows even when you only need two fields, which is
significantly slower for analytical workloads.

PostgreSQL would work but requires a running server, credentials, and a connection
string. A portfolio project should run with three commands — clone, pip install,
run. DuckDB runs in-process (like SQLite) but with columnar storage and full SQL
including window functions. It's what modern data engineering teams use for
moderate-scale analytics without a distributed system.

---

## Q: Walk me through the Z-score algorithm from scratch.

Z-score measures how many standard deviations a value is from the mean of its
distribution. Formula: Z = (x − μ) / σ, where x is the observed value, μ is the
mean, and σ is the standard deviation.

In Vanguard, for each user we compute μ and σ of their login count per hour over
the past 14 days. If a user normally logs in twice per hour (μ=2, σ=0.8) and
suddenly logs in 15 times in one hour, Z = (15−2)/0.8 = 16.25. That's 16 standard
deviations out — we flag it as HIGH severity. The threshold of 2.5 means ~98.8%
of a normal distribution falls within that range, so about 1.2% of normal hours
would be flagged as false positives by chance alone.

The limitation I document honestly: login frequency is often Poisson-distributed
(discrete counts, can't be negative), not normally distributed. Z-score is a
simplification that works well enough for a first pass but would be replaced with
a Poisson model or negative binomial regression in production.

---

## Q: What is Isolation Forest and how does the anomaly scoring work?

Isolation Forest builds an ensemble of random decision trees. Each tree tries to
"isolate" individual data points by randomly selecting a feature and a random split
threshold. The key insight: anomalies are rare and different — they live in sparse
regions of the feature space, so they get isolated in very few splits. Normal points
cluster together and need many splits to separate.

The anomaly score is based on average path length across all 100 trees: shorter
average path = easier to isolate = more anomalous. sklearn's `score_samples()`
returns a negative float — more negative means more anomalous. I map this to
HIGH/MED/LOW using percentile thresholds within the detection batch.

It's unsupervised: no labelled attack data needed. The model learns what "normal"
looks like and flags deviations. The `contamination` parameter (0.05) tells the
model to expect ~5% of data to be anomalous, which sets the decision threshold.

---

## Q: Why did you generate synthetic logs instead of using a public dataset?

Three reasons. First, real log datasets either contain PII (can't go in a portfolio)
or are so heavily sanitised they lose the realistic patterns needed for testing
detectors. Second, with synthetic data I control exactly which events are attacks
and where — that's my ground truth for measuring whether my detectors actually
work. Third, I can inject specific attack scenarios (brute force timing, impossible
travel IPs) rather than hoping a public dataset happens to contain them.

The limitation I acknowledge: synthetic data doesn't capture all the messiness of
real enterprise logs — clock skew between servers, malformed user agents, load
balancer behaviour, timezone bugs. Phase 2 connects real AWS CloudTrail to address
this.

---

## Q: What's the false positive rate of your Z-score detector and how would you tune it?

Theoretically, with a threshold of 2.5σ and truly normally distributed data, about
1.2% of normal hours would be false positives. In practice it depends on how well
the normal distribution fits login frequency data (not perfectly — see above).

To tune it with real data: collect analyst feedback on a sample of alerts (true
positive / false positive labels), then sweep the threshold from 1.5 to 4.0 and
compute precision and recall at each point. Plot a precision-recall curve and pick
the threshold that matches the analyst's tolerance. If they can handle 5 false
positives per day, find the threshold that produces approximately that rate.
Alternatively, if we had attack labels, we could tune for maximum F1 score.

---

## Q: How would you scale this to handle a real enterprise (millions of logs/day)?

Phase 1 loads the entire log file into memory and uses a single DuckDB file —
that breaks around 50-100 GB. At enterprise scale I'd change three things:

First, streaming ingestion: read logs in chunks (JSONL, 10,000 records at a time)
rather than loading the whole file. Memory usage stays constant.

Second, distributed storage: partition DuckDB tables by day into Parquet files on
S3, or migrate the query layer to Snowflake/BigQuery for multi-terabyte scale.

Third, the detector code itself wouldn't change — pandas DataFrames are the
interface. Only the storage layer changes. That's why I built the Repository
pattern into `db.py`.

---

## Q: How does your ingestion pipeline handle duplicate records?

`session_id` is the PRIMARY KEY on the `auth_logs` table. Every insert uses
`INSERT OR IGNORE`, which silently skips any row whose `session_id` already exists
in the table. Running the pipeline twice on the same input file results in exactly
the same row count as running it once — that's what idempotent means.

The pipeline also counts and reports duplicates separately from drops, so you can
distinguish "this record was corrupt" from "this record was already in the database."

---

## Q: What's the biggest limitation of this Phase 1 system?

The biggest limitation is that it's batch-only. Detection runs after the fact —
if an attacker brute-forces a login and exfiltrates data in 30 minutes, Phase 1
won't alert until the next pipeline run. Real SOC tools alert within seconds.

The second biggest is concept drift: both detectors train on a fixed historical
window. If a user's normal behaviour changes (new role, new project, working night
shifts for a sprint), the baseline becomes stale and false positives spike. Phase 2
needs automated retraining or an exponentially weighted moving average baseline.

---

## Q: If a senior analyst said "your detector has too many false positives," what would you do?

First, quantify: how many alerts per day, what fraction are true positives? You
can't tune what you don't measure. Then look at which users and which hours are
generating most false positives — often it's a handful of power users with
non-standard patterns.

Short-term fixes: raise the Z-score threshold (2.5 → 3.0), add a minimum sample
size requirement, or suppress alerts for users the analyst has already cleared.

Medium-term: collect analyst labels and train a supervised model on top of the
unsupervised scores — use the analyst's judgement as ground truth. Long-term:
build per-user, per-context baselines (separate baselines for "on VPN" vs. "in
office") so the model isn't treating fundamentally different situations the same.

---

## Q: How does this relate to what a SOC analyst does day-to-day?

A SOC analyst's core job is triage: out of thousands of events, which 10 are worth
investigating? Vanguard automates the first pass — it uses statistical anomaly
detection to pre-filter to the suspicious 0.1%.

The analyst then does what a machine can't: context. They check whether the
"impossible travel" was actually a VPN configuration error. They correlate the
brute force alert with the help desk ticket from the same morning. They decide
whether to escalate to incident response or close the alert.

Vanguard doesn't replace the analyst — it removes the grunt work of manual log
review so they can spend time on investigation rather than triage. That's the
value proposition of a SIEM or UEBA tool in production.
