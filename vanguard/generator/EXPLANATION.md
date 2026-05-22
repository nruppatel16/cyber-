# Log Generator — EXPLANATION.md

## What this component does

Generates realistic-looking synthetic AWS CloudTrail-style authentication and
access logs as JSON. It creates 20 normal users with consistent behaviour patterns,
then injects three realistic attack scenarios (brute force, off-hours access,
impossible travel) so the detection pipeline has known ground truth to find.

## Why I built it this way

**Why synthetic instead of a public dataset?**
Real log datasets either contain PII (can't put in a portfolio) or are
heavily sanitised to the point of being useless for testing detectors. By
generating our own, we control exactly what anomalies exist and where —
which means we can measure whether our detectors actually catch them.

**Why seed the random generator?**
With `random.seed(42)`, every run produces identical logs. This is critical
for demos: you can re-run the pipeline and get the exact same detections.
Reproducibility is a professional habit, not a nicety.

**Why Faker?**
Faker generates realistic user names, IPs, and user agents that look like
real enterprise logs. Pure `random.randint` would produce obviously fake data.

## The algorithm / logic explained

1. For each of N normal users, pick a consistent "home IP" from a private range.
2. For each day in the requested window, if it's a weekday (with 5% weekend chance),
   generate 1–3 login sessions.
3. Each session gets a UUID as session_id (dedup key) and 2–5 resource access events.
4. For attack scenarios, we override the normal patterns:
   - **Brute force**: 15 failed logins 16 seconds apart, then one success
   - **Off-hours**: Sunday 3:17 AM login from an external IP, then resource access
   - **Impossible travel**: Two successful logins from Toronto and Paris, 40 min apart
5. All events are sorted by timestamp before writing.

## Why these specific tools/libraries

- **`random` (stdlib)**: Seeded randomness for reproducibility. No extra install.
- **`uuid` (stdlib)**: UUID4 for session IDs — matches how real AWS CloudTrail works.
- **`faker`**: Generates human-plausible strings (names, IPs). Essential for data
  that has to look real enough to demo without looking obviously synthetic.
- **`json` (stdlib)**: JSON is the native format of CloudTrail logs. No transformation
  needed later when we connect real AWS (Phase 2).

## What I'd do differently with more time

- Add more attack scenarios (credential stuffing, lateral movement chains)
- Model seasonal patterns (fewer logins during holidays)
- Add noise: occasional failed logins for normal users (forgotten passwords are real)
- Use a proper IP-to-geo database at generation time to make impossible travel
  detectable purely from the data, not from tagged IPs
- Add correlated events: brute force → success → privilege escalation → exfil chain

## Interview questions I should be able to answer cold

**Q: Why generate synthetic logs instead of using a public dataset like CICIDS?**
A: Public datasets are either too sanitised (stripped of the realistic patterns we need),
too dated (network traffic from 2018 doesn't reflect cloud auth logs), or contain
real PII that can't go in a portfolio. By generating our own, we know exactly
which events are anomalies — that's our ground truth for measuring detector accuracy.

**Q: How does seeding the random generator help you in production?**
A: In production it doesn't — randomness should be truly random. But for testing and
demos, a fixed seed means every run is deterministic. This makes bug reproduction
trivial: "run with seed 42, the anomaly appears at line 847."

**Q: What are the limitations of your synthetic data?**
A: It doesn't capture long-tail edge cases of real enterprise logs: timezone bugs,
malformed user agents, duplicate session IDs from load balancers, clock skew
between services. Real logs are messier than synthetic ones.

**Q: How would you validate that your synthetic data is realistic?**
A: Compare statistical distributions: login frequency histograms, session length
distributions, IP diversity ratios. If real CloudTrail data from a test AWS account
shows similar distributions, the synthetic data is "close enough" for Phase 1.

**Q: What is the impossible travel scenario testing?**
A: It tests whether our pipeline can detect geographically impossible login sequences
— two successful logins from locations that are physically too far apart given the
time between them. It's a classic indicator of credential compromise or sharing.
