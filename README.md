# Exquiris Observe

**Specula** is the offline investigation CLI for user-exported logs. It uses an approved historical window to show what changed, why it stands out, and which evidence to inspect next.

## Investigate a log

```sh
specula investigate ~/Desktop/launchd.log
specula investigate ~/Desktop/wifi.log
```

The command detects JSON/NDJSON or timestamped text, imports the file,
summarizes common redacted templates and recent events, and analyses the
observed time range. The default store is `./specula.sqlite3` in the current directory. It is created
when needed. Use `--db PATH` to select or create a different store. Earlier
versions used the user application data directory by default. Pass its path
explicitly to keep using that store, or move it yourself while Specula is closed.
For example, on macOS the previous default was
`~/Library/Application Support/specula/specula.sqlite3`. Analysis defaults to
the selected source within the window. Use `--all-sources` to include all sources. Automatic windows cover
at most the latest 31 days of the import.

Text support covers ISO timestamps, BSD syslog and weekday/month timestamps.
Missing zones are interpreted as UTC. Yearless dates use the file modification
year in UTC, which may be wrong for older or cross-year logs. Check the
reported window before interpreting results. Unrecognized lines are rejected.
Pattern-based masking does not catch every sensitive value. Use repeated
`--redact-field` options with `investigate` or `collect`, or pre-redact the
export, when fields need stronger suppression. For example:

```sh
specula investigate --redact-field message --redact-field attributes logs.ndjson
specula investigate --adapter macos --redact-field eventMessage --redact-field processImagePath export.json
specula collect --path ~/my-app/logs --redact-field message
```

Use `--coverage FILE` with `investigate` only when you can attest the complete
source scope and interval in that manifest. `collect` does not accept coverage
because each discovered file may have different scope and interval; import
those files individually when you need coverage-backed absence comparisons.

Use `--output json` for machine-readable reports and `--color never` to
disable terminal colours. Pass `--baseline ID` to compare against an existing
approved baseline. Without a baseline, historical comparisons may abstain.
`--from` and `--to` override the automatic window together.

## Quick start

This example uses a private temporary directory and a fresh SQLite store. It generates five hours of hourly heartbeats and a complete empty sixth hour. Expect one missing-activity finding. Only declare complete coverage for a real export when you can verify its scope and interval.

Run from the repository root in zsh or bash with Rust, cached Cargo dependencies and Python 3.

```sh
(
set -eu
cargo build --locked --offline
demo=$(mktemp -d)
echo "Demo files and database in $demo"
specula_demo() { target/debug/specula --db "$demo/store.sqlite3" "$@"; }

for hour in 00 01 02 03 04; do
  printf '{"timestamp":"2025-02-01T%s:05:00Z","service":"scheduler","message":"heartbeat"}\n' "$hour"
done > "$demo/history.ndjson"
printf '[]\n' > "$demo/current.json"
echo '{"from":"2025-02-01T00:00:00Z","to":"2025-02-01T05:00:00Z","scope":"scheduler","complete":true}' > "$demo/history.coverage"
echo '{"from":"2025-02-01T05:00:00Z","to":"2025-02-01T06:00:00Z","scope":"scheduler","complete":true}' > "$demo/current.coverage"

specula_demo import --source json --source-id example --coverage "$demo/history.coverage" "$demo/history.ndjson"
specula_demo baseline build --from 2025-02-01T00:00:00Z --to 2025-02-01T05:00:00Z
specula_demo import --source json --source-id example --coverage "$demo/current.coverage" "$demo/current.json"
specula_demo analyse --baseline 1 --from 2025-02-01T05:00:00Z --to 2025-02-01T06:00:00Z
specula_demo findings --analysis 1 --format json > "$demo/findings.json"
cat "$demo/findings.json"
finding=$(python3 -c 'import json, sys; print(json.load(sys.stdin)["findings"][0]["id"])' < "$demo/findings.json")
specula_demo explain "$finding"
specula_demo feedback "$finding" --status reviewed
)
```

The demo leaves its files in the printed directory for inspection. Remove that directory when finished. The first baseline and analysis in a fresh store each have ID 1. For an existing database use the IDs returned by your commands. To inspect a window without history, pass `--baseline none` to `specula analyse`.

- [Commands, input schemas, privacy, and limits](docs/specula.md)
- [Investigating with an agent](docs/agent-investigation.md)
- [Original Phase A plan](.forge/phase-a-plan.json)
- [Synthetic evaluation report](docs/specula-evaluation.md)
- [Synthetic robustness checks](docs/specula-robustness.md)
- [Specula Evaluation Lab](docs/specula-evaluation-lab.md)
- [Evaluation contract](docs/planning/EVALUATION.md)
- [Follow-on backlog](docs/planning/FOLLOW-ON.md)

## Investigate your own export

Import a macOS unified-log JSON export (a JSON array or NDJSON) into a private
store. A plain-text `.log` file needs conversion to a supported export first.
Use the timestamps in your export for the half-open analysis window.

```sh
specula --db ./specula.sqlite3 import --source macos --source-id wifi export.json
specula --db ./specula.sqlite3 analyse --baseline none \
  --from 2025-02-01T00:00:00Z --to 2025-02-02T00:00:00Z
specula --db ./specula.sqlite3 findings --analysis 1 --format json
```

Replace the example dates and analysis ID with your own. Without a historical
baseline, comparison detectors may abstain. To compare periods, build a
baseline for an earlier window and pass its returned ID to `analyse`.
Check import accounting before analysing. A successful command can still
contain rejected records.

## Terminal output

Specula displays readable summaries in a terminal and JSON when stdout is
piped. Override this with `--output text` or `--output json`. The
`findings --format text|json` option overrides the global style for findings.

```sh
specula --db ./specula.sqlite3 import --source macos --source-id launchd export.json
specula --db ./specula.sqlite3 analyse --baseline none \
  --from 2025-02-01T00:00:00Z --to 2025-02-02T00:00:00Z
specula --db ./specula.sqlite3 findings --analysis 1
```

Use the actual dates and analysis ID returned for your export. Text logs
require conversion to a supported JSON export. An import with zero accepted
records supplies no events for analysis. A baseline-free analysis has limited
detector coverage and cannot establish historical changes.

### Investigation scope and attention

`specula investigate FILE` analyses the selected source by default. Use
`--all-sources` to include other sources in the same time window. Explicit
warning, error and critical levels are counted separately from historical
anomaly findings. The text adapter recognizes native angle-bracket log levels.

The activity summary groups volatile airport thread IDs and timing counters.
Fault and threshold values remain part of the template. A suggested historical
window is only a candidate for operator review. It requires an earlier
attested export with at least ten events and does not approve a baseline.

Template version 15 changes normalization. Use a fresh database and reimport
exports to get consistent comparisons with older stores. Existing baselines
remain tied to their original snapshots.

### Reading a finding

```sh
specula --db ./specula-v15.sqlite3 explain FINDING_ID
specula --db ./specula-v15.sqlite3 timeline FINDING_ID
specula --db ./specula-v15.sqlite3 related FINDING_ID
```

Explanations show the reason for the flag, timestamped evidence, matching
activity and nearby records. Nearby records share an import and nearby input
positions. They do not establish causation. Service names extracted from a
message prefix are unverified hints. Timeline counts cover matching templates
in the source and analysis window, potentially across multiple resources.

Investigation summaries group repeated finding rows by source, resource,
detectors and template. Individual finding IDs still refer to their saved
analysis rows. Use the same database when opening a finding. JSON output remains
available through `--output json`.

### Activity, observations and findings

Investigation summaries distinguish explicit warning/error observations from
comparative findings. A finding is a lead for review, not a confirmed incident.
Comparative findings require detector-eligible historical evidence. Warnings
and errors alone remain observations. Existing saved IDs and JSON detector rows
remain available with an assessment classification.

```sh
specula --db ./specula-v15.sqlite3 observations --analysis 2
specula --db ./specula-v15.sqlite3 findings --analysis 2
specula --db ./specula-v15.sqlite3 diagram --analysis 2 --format svg > overview.svg
specula --db ./specula-v15.sqlite3 diagram FINDING_ID --format svg > timeline.svg
specula --db ./specula-v15.sqlite3 diagram FINDING_ID > timeline.mmd
```

Open SVG files in a browser. Mermaid source can be rendered in a Mermaid viewer.
The analysis chart shows recorded severity levels. A finding chart shows
matching template counts over time, potentially across resources. These charts
use saved data and do not establish causation. No external rendering service is
called.

### Interactive investigation graphs

```sh
specula --db ./specula-v15.sqlite3 graph --analysis 2 > investigation.html
open investigation.html

specula --db ./specula-v15.sqlite3 graph FINDING_ID > finding.html
open finding.html
```

The self-contained HTML graph works offline. Select nodes to inspect their
details and expand supporting records. Search, zoom, pan and use Fit graph to
navigate. Analysis graphs show up to ten groups per assessment section and two
sample records per group. Finding graphs show up to six evidence records.
Nearby events represent adjacent positions in an export. They may be unrelated.
Shared trace and process identifiers are labelled when available.

Use `--output json` to obtain the graph data instead of HTML. Generated files
contain redacted log samples and should be handled as private investigation data.

### Process evidence

Inspect structured process records associated with a saved finding or search a
source for a PID in a time window.

```sh
specula --db ./specula-v15.sqlite3 process FINDING_ID
specula --db ./specula-v15.sqlite3 process --source launchd --pid 1234 \
  --from 2026-12-31T09:00:00Z --to 2026-12-31T10:00:00Z
```

PID matches are candidates. Records are grouped only when both a host and a
process-instance identifier were supplied. A PID can be reused. A PID in the
structured event may describe the reporter. The command does not infer an
actor or target from free text. If the finding has no structured PID, it
reports that evidence is unavailable. The view is limited to 200 records.

Specula remains an offline investigator. Live process lifecycle collection
would require a separate collector and appropriate platform permissions.

Finding graphs include a process-evidence branch. It shows candidate records
when structured PIDs are available and an explicit unknown state otherwise.
PID matches do not identify the actor or target. Use `process FINDING_ID` for
the full bounded process view.

### Collect local files and browse logs

On macOS, run `specula collect --list` (or `--dry-run`) to preview discovery.
Run `specula collect` to import and analyse available files. Discovery searches
`/var/log`, `/Library/Logs` and `~/Library/Logs`, plus the named Wi-Fi and
launchd exports on the Desktop. Existing system and desktop source IDs are
preserved. Other files receive stable path-derived source IDs.

Use `--path ~/my-app/logs` to add a directory or file. Repeat it for multiple
locations. `--include-rotated` includes uncompressed `.log.N` and `.log.old`
files. Discovery skips symlinks and compressed files, searches up to four
directory levels, and limits the search to 4,096 entries and 256 files.
Files over 64 MiB are skipped. A message indicates when discovery hits a limit.
The collector does not escalate privileges or export macOS unified logs.
Other platforms support explicit `--path` locations.
The same import limits, redaction and replay rules apply. Collection may include
sensitive local information, so keep the database and exported HTML private.
Pass repeated `--redact-field` options to suppress supported input fields for
every imported candidate.

Browse a stored source using its reported source name, for example
`specula --db ./specula.sqlite3 graph --source desktop-wifi > wifi.html`.
The graph contains up to 100 records per page, ordered by supplied severity
and then newest first. Use `--offset 100` for the next page. Red marks errors
and critical levels, amber marks warnings, and muted blue marks regular levels.
Findings and observations also receive attention markers. Colours indicate
review priority, not proof of malicious activity. No baseline is automatically
approved.

### Open the investigation overview

Run `specula --db ./specula.sqlite3 graph` in a terminal to open a private
offline HTML overview in your default browser. The root displays log sources with their findings and observations collapsed. Select a node to expand it.
The overview includes up to 30 saved records per source per page, ordered by priority.
Use `graph --offset 30` for the next page. Records from different analyses may
overlap. The graph file is written to the system temporary directory and remains
there until removed. Keep it private because it contains log excerpts.
When stdout is redirected, `graph` exports HTML instead of opening a browser.
Use `--output json` for graph data. Explicit finding, analysis and source graphs
continue to export as before.

Collection displays a progress indicator on interactive terminals. Progress goes
to stderr and is suppressed for JSON output, redirected stderr and `--list`.

### Browse additional findings and clear a store

In the overview, select a log source and use **Show next 30** in its sidebar.
The offline export embeds up to 300 records per source, with a combined budget
of 3,000 across sources. For additional records export another page with
`specula graph --offset 300` (the sidebar reports the applicable offset).
Offsets apply independently to each source.

`specula clear` previews the contents of the selected store. `specula clear --yes`
permanently removes imports, analyses, findings, feedback and baselines, then
attempts to compact the SQLite file. The empty store remains usable. Original
log files and exported HTML are unchanged. Use `--db PATH` to select another store.
Compaction can require temporary free disk space and is not secure erasure.

### Explore activity across sources

`specula graph --source SOURCE --context` groups the latest ten source records
with nearby supporting records. Use `--offset 10` for the next ten. The graph
labels shared traces, host-scoped process identities and text matches separately.
`specula activity --source SOURCE` returns the same context as JSON.

The search covers 30 seconds on either side of each anchor and up to five related
records. Component and stage hints come from message text. Timing and text
matches cannot establish who initiated an operation or why. Missing stages are
not evidence that an operation occurred. The ordinary source graph remains
available without `--context`.

Activity graphs separate shared identifiers from possible application context.
Text matches are collapsed in their own branch and do not represent steps in
the selected operation. To also show a collapsed branch of unrelated nearby
records, add `--include-nearby` to `graph --context` or `activity`.

### Application overview

Run `specula graph` to open the system overview. **Raw logs** retains the
source, finding and record views. **Applications** groups recent messages by
application bundle paths and component name hints, with a filename hint for
collector-generated user log sources. Select an application to follow its
observed activity links to supporting records. These are hints and do not
verify process ownership.

The overview and exported graphs offer **Graph** and **Timeline** modes. Timeline
orders distinct event records in the current export oldest first. Search matches
record text and graph node details, and its arrows move through matches. Timeline
can combine text, severity, source and local-time range filters; the count shows how many
exported records match. The selected end minute is included. Clear filters also
clears the text search. Selecting any record opens its details in the side panel.
These views use the records already included in the export: source graphs page
100 records at a time, and the overview embeds a bounded sample per source.
Export another page with `--offset` when you need records outside that sample.

Application grouping is inferred from message text. It does not establish
process ownership or causation. Discovery samples up to 200 recent records per
source, up to 100 sources, and shows up to 30 applications and 12 component
and stage groups per application. Raw logs remain available for full inspection.
The system-launchd source groups repeated “job not found” and “no client port
found”, and “invalid client reply” messages by case-insensitive phrase. Other
repeated observations group by source and normalized message template. Each
matching event appears as its own child under the collapsed family. Severity
labels do not define a group. The grouping does not change stored events or
classify them as findings.

### Overview visibility

The Raw logs branch lists every source that has stored records, including sources
with no saved findings. Comparative findings and severity-only observations are
distinguished in the graph. Sources with stored records can also be inspected with
`specula graph --source SOURCE`.
No findings may mean limited baseline coverage or detector support, and does not
establish that activity was routine. Application groups can appear from sampled
message hints even when their records have no linked assessment.

Source nodes include links to representative recent records and activity
questions where a recognized stage supplies them. Application groups distinguish
linked findings from other sampled activity. Application attribution remains
message-derived and currently relies on macOS bundle-path hints. Raw source
summaries work with any imported adapter. Linux collection and application
attribution require separate work.
