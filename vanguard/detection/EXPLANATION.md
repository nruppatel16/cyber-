# Detection Modules — EXPLANATION.md

## What this component does

Two detectors that flag suspicious user behaviour in the ingested log data.
`ZScoreDetector` catches unusual login *frequency* (too many logins in one hour).
`IsolationForestDetector` catches unusual access *patterns* (wrong time of day,
too many resources, high failure rates). Both inherit from `BaseDetector` so the
CLI can run either or both with the same code.

---

# Z-Score Detector

## What this component does

Computes a statistical baseline for each user's login frequency (logins per hour),
then flags hours where a user's actual login count is far from their personal norm.
"Far" is defined as more than 2.5 standard deviations from their mean.

## Why I built it this way

**Why per-user baselines instead of a global baseline?**
A power user who logs in 10 times a day is normal for them. A junior analyst who
logs in once a day having 8 logins in one hour is suspicious. A global average
would miss one and over-alert on the other. Per-user baselines are the right unit.

**Why Z-score instead of a threshold like "flag if > 5 logins/hour"?**
A hardcoded threshold is brittle — it requires knowing in advance what "too many"
means. Z-score adapts to each user's behaviour: a user who normally logs in 8 times
per hour won't be flagged for 9. A user who normally logs in once won't survive 3.

**Why 2.5 as the threshold?**
In a normal distribution, ~98.8% of values fall within 2.5 standard deviations
of the mean. Setting the threshold at 2.5 means ~1.2% of normal hours would
generate a false positive by chance alone. This is a tunable parameter — lower it
for more sensitivity, raise it for fewer false positives.

## The algorithm / logic explained

1. **Training phase:** For each user, find all `ConsoleLogin` events in the
   training window. Group by hour. Count logins per hour. Compute mean and std.

2. **Detection phase:** For each user+hour in the detection window, count logins.
   Compute Z = (count - mean) / std. If |Z| > threshold, create a Detection.

3. **Severity mapping:**
   - |Z| > 3.5 → HIGH (rarer than 1-in-10,000 for a normal distribution)
   - |Z| > 2.5 → MED  (~1.2% false positive rate)
   - |Z| > 2.0 → LOW  (~4.5% false positive rate)

4. **Edge case:** If a user's std = 0 (identical login count every hour), we set
   std = 0.5 so division doesn't blow up. Any deviation from their rock-steady
   pattern then produces a moderate Z-score.

## Why these specific tools/libraries

- **`pandas`**: GroupBy + aggregation is clean and readable. Faster than pure Python
  loops for the volume of data we're processing.
- **`numpy`**: Used implicitly through pandas. Would use explicitly if we needed
  vectorised Z-score computation over many users at once.
- **No scikit-learn here**: Z-score is simple enough to implement directly.
  Adding sklearn for a two-line formula would be over-engineering.

## What I'd do differently with more time

- Use Poisson distribution (not normal) for login frequency — login counts are
  discrete and non-negative, which violates the normality assumption
- Add a minimum denominator to prevent the low-data user problem more robustly
- Use exponential weighting: recent behaviour matters more than 14-day-old behaviour
- Add suppression: don't alert on the same user twice in the same hour

## Interview questions I should be able to answer cold

**Q: Walk me through Z-score from scratch.**
A: Z-score measures how many standard deviations a value is from the mean. Formula:
Z = (x - μ) / σ. If a user normally logs in 2 times per hour (μ=2, σ=0.8) and
suddenly logs in 8 times, Z = (8-2)/0.8 = 7.5. That's 7.5 standard deviations
out — extremely anomalous. We flag it as HIGH severity.

**Q: Why is your threshold 2.5 and not 3?**
A: It's a tradeoff between false positive rate and sensitivity. At 2.5σ, ~1.2%
of normal events get flagged. At 3σ, that drops to ~0.3% but you miss more real
attacks. 2.5 is a common starting point in practice — you tune it based on how
many false positives your analysts can handle.

**Q: What's wrong with assuming login frequency is normally distributed?**
A: Login counts are non-negative integers — you can't have -2 logins. The normal
distribution extends to -∞, which is mathematically wrong for this data. The
Poisson distribution is the correct model for count data. For Phase 1, we use
normal distribution anyway because it's simple, interpretable, and good enough
to demonstrate the concept. A production system would use a Poisson model or
negative binomial for overdispersed counts.

**Q: How would you reduce false positives without changing the threshold?**
A: Several approaches: (1) require anomaly to persist for 2+ hours before alerting,
(2) correlate with other signals (failed logins, unusual IP), (3) build separate
baselines for different contexts (VPN vs. office IP), (4) add suppression so the
same user isn't alerted more than once per day.

**Q: What happens if a new employee joins and has only 1 day of history?**
A: We skip them — the `ZSCORE_MIN_HISTORY_DAYS` constant (default: 3) ensures we
don't compute baselines from too little data. A single day of logins isn't enough
to establish a reliable mean and std. New users are undetectable by Z-score until
they have enough history.

---

# Isolation Forest Detector

## What this component does

Detects anomalous *access sessions* by learning what normal sessions look like
across five behavioural features, then flagging sessions that don't fit the learned
pattern. Uses scikit-learn's Isolation Forest implementation.

## Why I built it this way

**Why Isolation Forest instead of another ML model?**
Three reasons: (1) unsupervised — we don't need labelled attack data; (2) scales
well (tree-based, O(n log n) training); (3) the intuition is explainable in an
interview ("anomalies are easier to isolate"). Alternatives like One-Class SVM
are harder to tune; Local Outlier Factor is slower on large datasets.

**Why these five features?**
Each feature targets a specific attack indicator:
- `hour_of_day`: attackers often work at night or on weekends
- `day_of_week`: service accounts shouldn't log in on weekends interactively
- `login_count_last_1h`: brute force produces high-frequency login bursts
- `unique_resources`: rapid resource access diversity = lateral movement
- `failed_ratio`: high failure rate = brute force or broken automation

**Why contamination=0.05?**
We're telling the model "assume 5% of your training data is anomalous." This
translates to roughly the top 5% most isolated points being flagged. Lower
values (0.01) = fewer alerts, higher precision, lower recall. Higher values
(0.1) = more alerts, higher recall, more noise. 5% is a reasonable starting
point when you have no labelled data to tune against.

## The algorithm / logic explained

1. Build a feature matrix: one row per session, five columns.
2. Fit 100 random decision trees, each using a random subset of features and
   random split thresholds (this is the "forest" in Isolation Forest).
3. For each data point, measure the average number of splits needed to isolate
   it across all 100 trees. Call this the "path length."
4. Short path length → point is easy to isolate → point is anomalous.
5. Sklearn's `score_samples()` converts path length to a score where
   more negative = more anomalous.
6. We split anomalies into HIGH/MED/LOW using percentile thresholds of the
   scores within the detection batch.

## Why these specific tools/libraries

- **`scikit-learn`**: Industry standard ML library. Isolation Forest is a first-
  class estimator in sklearn, well-tested, with consistent `.fit()/.predict()` API.
  No need to implement the algorithm from scratch for a portfolio project.
- **`numpy`**: Used for `np.where()` and `np.percentile()` — fast vectorised
  operations on prediction results.
- **`pandas`**: Feature matrix is a DataFrame — clean column naming, easy to
  inspect during debugging.

## What I'd do differently with more time

- Tune contamination with labelled data if any attack samples exist (semi-supervised)
- Add feature importance analysis (SHAP values) to explain which features drove each alert
- Implement concept drift detection: retrain automatically when score distributions shift
- Add temporal features: time since last login, time since first login today
- Cross-validate the train/test split with multiple windows to get a reliable
  false-positive rate estimate

## Interview questions I should be able to answer cold

**Q: What is Isolation Forest and how does it find anomalies?**
A: It builds random decision trees that try to isolate each data point using
random feature splits. Normal points cluster together — they need many splits
to isolate. Anomalies are in sparse regions of the feature space — they get
isolated in very few splits. The anomaly score is based on how quickly a point
gets isolated across all trees. Simple intuition: weird things are easier to
separate from everything else.

**Q: Why do you use unsupervised learning here?**
A: We don't have labelled data — we can't tell the model "these sessions are
attacks." In security, attack data is rare and often unlabelled. Unsupervised
methods learn what normal looks like and flag deviations, which works even when
you've never seen a particular attack pattern before.

**Q: What is the contamination parameter and how would you tune it?**
A: Contamination is the expected fraction of anomalies in your training data.
sklearn uses it to set the decision threshold on anomaly scores. To tune it:
collect some labelled examples (known attacks, confirmed by an analyst), sweep
contamination from 0.01 to 0.2, and pick the value that maximises F1 score on
the labelled set. Without labels, you set it based on domain knowledge ("we expect
~5% of sessions to be suspicious").

**Q: What features did you choose and why?**
A: Five features: hour_of_day (night access is suspicious), day_of_week (weekend
service account activity is unusual), login_count_last_1h (brute force produces
bursts), unique_resources (lateral movement accesses many resources quickly), and
failed_ratio (high failure rate signals brute force). Each maps to a specific
real-world attack pattern.

**Q: How would you evaluate whether this detector is any good?**
A: Three approaches: (1) inject known attack scenarios and check if they're caught
(our synthetic ground truth), (2) have a security analyst review a sample of alerts
and label them true/false positive, (3) compare the alert rate before/during/after
a simulated attack exercise. Without labelled data, precision/recall can't be
computed precisely — a known limitation of unsupervised anomaly detection.
