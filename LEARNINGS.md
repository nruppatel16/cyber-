# Learnings Log

Track your real experiences here. This file is NOT for Claude Code to fill in —
these entries must come from your actual debugging sessions, confusion moments,
and "aha"s. This is your interview story material.

---

## Week 1

### What I built
<!-- Fill in after your first week of working with the codebase -->

### What confused me at first
<!-- What concepts or code were unclear when you first read them? -->

### How I figured it out
<!-- What resources, experiments, or questions led to understanding? -->

### What I'd tell myself before starting
<!-- Hindsight advice to your week-0 self -->

---

## Week 2

### What I built

### What confused me at first

### How I figured it out

### What I'd tell myself before starting

---

## Bugs I hit and fixed

| Bug | Root Cause | Fix | Time Lost |
|-----|-----------|-----|-----------|
| <!-- e.g. "DuckDB INSERT OR IGNORE not working" --> | <!-- e.g. "Column order mismatch" --> | <!-- e.g. "Matched DataFrame columns to table schema" --> | <!-- e.g. "45 min" --> |
| | | | |
| | | | |

---

## Design decisions I changed my mind on

<!-- Example template:
### Decision: Using pandas vs. raw DuckDB queries in the detector
**Original choice:** Query DuckDB and iterate rows in Python
**Changed to:** Use .df() and operate on DataFrames
**Why I changed:** pandas GroupBy is much faster than a Python for-loop
   for per-user aggregation. Also, scikit-learn expects arrays, not SQL rows.
**What I learned:** Match your data structure to your downstream consumer.
   If sklearn is consuming it, speak DataFrames.
-->

---

## Concepts I had to look up

| Concept | Why I needed it | Where I found a clear explanation |
|---------|----------------|----------------------------------|
| Z-score | Core algorithm for zscore_detector.py | <!-- fill in --> |
| Isolation Forest | Core algorithm for isolation_forest.py | <!-- fill in --> |
| DuckDB window functions | get_failed_logins() query | <!-- fill in --> |
| Abstract base classes in Python | base_detector.py | <!-- fill in --> |
| ISO 8601 / timezone handling | pipeline.py UTC normalisation | <!-- fill in --> |

---

## Things that surprised me about real security data

<!-- Fill this in after reading about real CloudTrail logs, SIEM tools,
or after connecting real AWS data in Phase 2 -->

---

## Questions I want to be able to answer by the end of Phase 1

Before I start applying to jobs, I should be able to answer all of these without
looking at the code:

- [ ] What is a Z-score and how did I use it?
- [ ] What is Isolation Forest and why doesn't it need labelled data?
- [ ] Why DuckDB and not SQLite?
- [ ] What does "idempotent ingestion" mean and how did I implement it?
- [ ] What are three honest limitations of my system?
- [ ] What is the Strategy pattern and where did I use it?
- [ ] Why do I normalise timestamps to UTC and what breaks if I don't?
- [ ] What is contamination in Isolation Forest and how would I tune it?
