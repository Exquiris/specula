# Specula Evaluation Lab

The lab is a local Python standard-library CLI around the Specula binary and
schema 25 stores. Build first with `cargo build --locked --offline`. Commands
print JSON to stdout. Run from the repository root. No command downloads data,
calls a model, or changes a source database. Use `--binary PATH` for benchmark
commands if the binary is elsewhere.

## 1. Independent benchmarks

Obtain a labelled CSV locally under the dataset's terms. For example, the
[Loghub Mac structured CSV](https://github.com/logpai/loghub/blob/master/Mac/Mac_2k.log_structured.csv)
has message and template columns. [Loghub](https://github.com/logpai/loghub/blob/master/LICENSE)
and [Loghub-2.0](https://github.com/logpai/loghub-2.0/blob/main/LICENSE)
state research/academic use terms and require attribution and license notices
in copies. Review those terms for your intended use. Keep datasets outside this
repository and retain their notices. Record the exact revision and citation in
`--provenance`.

```sh
python3 -B -m evaluation.lab benchmark --csv /path/to/Mac_2k.log_structured.csv \
  --provenance 'Loghub, revision COMMIT, research use; see dataset license'
```

The default is the first 2,000 rows. Change `--limit`, `--message-column` or
`--label-column` as needed. Reports include the input hash, pairwise grouping
precision/recall/F1, exact-group record fraction, elapsed time, store size and
child peak RSS in OS-native units. Synthetic timestamps preserve row order.
This measures template grouping, and the first rows may not be representative.
For an optional online parser comparison, install `drain3==0.9.11` in a
separate environment and pass `--drain3`. It uses default settings and assigns
clusters as messages arrive. Record any preprocessing differences.

For independently labelled event data with real timestamps, use a chronological
split. CSV labels must be `0/1` or `normal/anomaly`. Coverage is optional and
must be independently verified before supplying it.

```sh
python3 -B -m evaluation.lab detect --csv /path/to/events.csv \
  --baseline-from 2025-01-01T00:00:00Z --baseline-to 2025-01-08T00:00:00Z \
  --from 2025-01-08T00:00:00Z --to 2025-01-09T00:00:00Z \
  --provenance 'dataset revision and label origin'
```

Default columns are `Timestamp,Content,Label`. The report measures retrieval of
labelled events in comparative evidence. Group evidence can contain routine
records, and missing-activity findings have no current events to score. This
metric does not establish incident-level precision. Without eligible coverage
or history the detector may abstain. Do not invent a coverage declaration to
make the benchmark pass.

## 2. Local host pilot

Check coverage before choosing windows. Existing stores are opened read-only.
The coverage check requires a clean declaration scoped to the source for each
whole UTC hour. It cannot verify that an exporter was actually complete.

```sh
python3 -B -m evaluation.lab coverage --db ./specula.sqlite3 --source SOURCE \
  --from 2026-12-30T00:00:00Z --to 2026-12-31T00:00:00Z
python3 -B -m evaluation.lab pilot-prepare --db ./specula.sqlite3 --analysis 5 \
  --top 20 --out /tmp/specula-review.json
```

Use separate historical and investigation exports in a fresh private store.
Declare coverage on import only when the export scope and interval are known
complete. Build a baseline on the historical window, then analyse the later
window with that baseline. A file's first and last timestamps do not establish
coverage. See the [CLI guide](../docs/specula.md) for import and baseline commands.

The review sheet includes comparative findings only. Use
`--include-observations` to review severity-only observations explicitly.
Inspect each ID with `specula --db PATH packet FINDING_ID`. Set each `label` to
`useful`, `routine` or `insufficient` and optionally add a note. Preserve
ordering and IDs, then run

```sh
python3 -B -m evaluation.lab pilot-score --labels /tmp/specula-review.json
```

The report shows top-10 and top-20 counts, review coverage and the useful
fraction among decidable labels. Unreviewed and insufficient items remain
visible. This is human usefulness, not incident ground truth. Review more than
one source and time window before drawing conclusions.

## 3. Controlled anomalies

Supply a generic Specula NDJSON export with explicit timestamps. The output
directory must be new. Variants copy the input and append synthetic process,
authentication, burst, destination and benign update records. Choose `--at`
inside the investigation window. Files may contain sensitive original logs and
are created privately. The original is left unchanged.

```sh
python3 -B -m evaluation.lab inject --input current.jsonl \
  --at 2026-12-31T10:10:00Z --out-dir /tmp/specula-variants
```

For a missing-activity variant, also supply `--omit-message`, `--omit-from`
and `--omit-to`. This removes exact message matches in the half-open interval
from the copy only. Verify that the original activity and complete coverage
support an absence comparison. The omission scenario needs manual scoring.

Import each variant into a separate fresh store with the same historical
baseline and source ID. Analyse the intended window. Do not reuse a store
between variants. Use the returned import and analysis IDs to check evidence

```sh
python3 -B -m evaluation.lab score-injection --db /path/to/variant.sqlite3 \
  --analysis 1 --import-id 2 --manifest /tmp/specula-variants/manifest.json \
  --scenario auth
```

The manifest fingerprints each variant and the scorer checks the selected
import. It reports which injected positions are referenced by comparative or
severity evidence. References may include routine group members. The update
variant is a benign control. These scenarios do not prove real incidents or
establish general recall.

## 4. Compare approaches

```sh
python3 -B -m evaluation.lab compare --db ./specula.sqlite3 --analysis 5 --top 10
```

Use a saved analysis with an approved earlier baseline and hour-aligned UTC
windows. The analysis may span up to seven days and the baseline up to 26 weeks.
The methods rank common source/template units by error/critical severity,
Specula's comparative priority, or absolute deviation from the median of
clean same-weekday/hour history, scaled by MAD with a floor of one. Seasonal
scoring requires three eligible historical weeks and clean current coverage;
otherwise it abstains. No sequence detector is included.

The output lists the top units and abstentions for each method. To score
usefulness, pass `--labels FILE` with a JSON array of independently reviewed
objects containing `source`, `template` and `label` (`useful`, `routine` or
`insufficient`). Label the union of the methods' candidates, keeping unlabelled
units unknown. Recall is relative to supplied useful labels only. A grouped
Specula finding can contribute its priority to multiple templates, so these
results are not incident-level rankings. Freeze thresholds and labels before
evaluating a held-out window.

## Verification

```sh
cargo build --locked --offline
python3 -B -m unittest evaluation.test_run -v
SPECULA_BINARY="$PWD/target/debug/specula" python3 -B -m unittest evaluation.test_lab -v
python3 -B -m evaluation.robustness
```

The integration tests use synthetic temporary stores. Keep generated reports,
review sheets and variants private. Remove them when finished. No external
dataset, private log or model dependency is bundled.

## Robustness checks

The separate robustness suite checks whether source isolation and input order
change results for authored, explicitly identified synthetic events. It uses
fresh temporary SQLite stores and invokes the CLI for every operation.

```sh
cargo build --locked --offline
python3 -B -m evaluation.robustness
```

Use `--binary PATH` to select another build. Run Python without optimization
because assertions are part of the check.

The fixture includes a routine source, a volume burst, a changed destination
and explicit errors. It compares the full result signatures after two seeded
shuffles of both records and source import order, then checks each source in
isolation. Signatures include detector names, priority components, observation
counts and comparisons, and all paginated evidence IDs. Per-analysis IDs and
import positions are intentionally excluded because they can change on reorder.

This tests invariance on one small synthetic fixture. It does not establish
accuracy on real logs, adversarial input coverage, or general order invariance.
The frozen chronological holdout remains unchanged.

## Historical report

The [Phase A evaluation snapshot](reports/phase-a-2026-12-31.md) records results
from a dated local run. Its timings, source hashes and review notes describe
that snapshot and are not a current evaluation of later revisions.
