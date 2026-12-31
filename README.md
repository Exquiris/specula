# Exquiris Observe

**Specula** is the offline investigation CLI for user-exported logs. It uses an approved historical window to show what changed, why it stands out, and which evidence to inspect next.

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
- [Original Phase A plan](.forge/phase-a-plan.json)
- [Synthetic evaluation report](docs/specula-evaluation.md)
- [Evaluation contract](docs/planning/EVALUATION.md)
- [Follow-on backlog](docs/planning/FOLLOW-ON.md)
