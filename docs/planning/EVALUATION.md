# Evaluation contract

The goal is a small, relevant investigation queue, not maximal anomaly count. Validate with deterministic synthetic fixture generation; keep training windows chronologically separate from later analysis windows. Use fake values only (e.g., example.test, TEST-NET addresses, fabricated tokens). No real personal/employer telemetry is required.

## Fixture suite

| ID | Scenario | Expected result |
|---|---|---|
| FX-01 | Baseline contains recurring benign templates with changing request IDs and timestamps | Related events cluster; harmless parameter churn not flagged by itself. Preserve meaningful typed attributes. |
| FX-02 | Baseline has low event count; a later comparable complete window has a clear burst | A ranked rate-change finding reports observed count, historical reference, window and score reasons. |
| FX-03 | One new template appears during analysis with adequate same-source history | Novelty finding (not a maliciousness verdict). |
| FX-04 | A process or service makes a previously unseen destination/parameter observation | Parameter novelty based on preserved context, not template-only deduplication. |
| FX-05 | Cold start or sparse historical sample | Explicit insufficient-baseline state; no invented normal. Independent known-severity evidence may still be shown. |
| FX-06 | Expected recurring activity genuinely absent despite confirmed complete source coverage | Missing-activity candidate, with assumptions. |
| FX-07 | Same apparent absence during source outage/unknown coverage | No absence allegation; report evidence/coverage gap. |
| FX-08 | Many new templates follow a recorded synthetic update | Group related observations into a small contextual investigation; do not assert causation. |
| FX-09 | Same high-severity or independently configured indicator appears in every baseline window | Commonness alone does not suppress the prioritised signal. |
| FX-10 | Duplicate imports, malformed JSON, unsupported record, missing timestamp, out-of-order events and hostile log text | Explicit parse statistics, no duplicate-count inflation, robust failure handling and no execution of log contents. |
| FX-11 | Two unrelated resources emit similar templates simultaneously | Preserve source/resource scope; avoid ungrounded cross-resource linkage. |
| FX-12 | Synthetic token/secret-shaped fields and untrusted instruction text | Redaction and retention policy tested; no external transmission or executable interpretation. |
| FX-13 | Zero variance baseline and very small denominators | Finite, bounded, interpretable score; no divide-by-zero or spurious precision. |
| FX-14 | Analysis candidates contain anomalies subsequently re-imported | Historical baseline does not silently absorb or normalise investigation-window data. |

## Metrics and evidence

- Fixture-level expected vs actual findings and top-K recall/precision against authored synthetic labels (report K, labels and scope).
- False-positive count and proportion of routine events collapsed into templates; record what gets lost by grouping.
- Findings per analysis window and evidence-link resolution rate (must be 100% for findings reported by fixture tests).
- Compare deterministic runs on identical data and configuration; score ordering must be reproducible, barring documented ephemeral metadata.
- Number of rejected records and reasons; input accounting must reconcile imported, duplicate, skipped/rejected, and otherwise processed counts.
- Processing time, peak/approximate memory where measurable, and storage size on a documented fixture and machine. Report measured values, not invented targets.
- Re-run after restart: baseline persistence, deduplication and explanation behavior remain consistent.
- Explicitly document unsupported cases, data leakage/redaction limitations, source coverage gaps, model-free scope, and why synthetic results do not establish real-world detection accuracy or containment.

Do not tune thresholds on the holdout suite; retain failing cases and report them. Use separate development fixtures for calibration, then evaluate on an untouched holdout. Independent review should check that synthetic tests validate intended behavior rather than implementation-specific happy paths.

A later real-world pilot, using owner-approved logs, should measure investigation usefulness and false-positive burden with human feedback; it must not be treated as a live monitoring or enforcement qualification.

## Real-data pilot procedure

The pilot is a human review of exported data, not a runtime integration. Keep
the raw exports and review sheets in an owner-controlled private location and
do not add them to this repository. Before import, choose and record a stable
source ID, the export scope, the redaction policy and the reviewed time
windows. Use `--redact-field` or a pre-redacted export when the documented
pattern masking is insufficient. Declare coverage only when the export owner
can attest the exact source selection and interval.

Use at least two distinct source/time-window slices when available. Freeze the
baseline, analysis windows and detector version before reviewing results. Have
reviewers label each ranked item `useful`, `routine` or `insufficient`, and
record the review coverage, abstentions, rejected records, resolved evidence
links and the reason for each insufficient label. Preserve a chronological
later slice from threshold tuning as the pilot holdout. Report per-slice
results as well as pooled counts so one source cannot hide a poor result on
another. The Evaluation Lab's usefulness fraction is a human-review measure;
it is not incident ground truth. Do not turn the pilot into a detection or
containment claim.

Pilot results remain unestablished until an owner-approved data set is
reviewed. Synthetic holdout success is not a substitute for this step.
