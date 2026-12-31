# Specula

![Specula Banner](docs/images/banner.png)

<!-- readme-gen:start:hook -->
**Investigate exported logs. See what changed. Follow the evidence.**

Specula is an offline command-line tool for inspecting local log exports. It imports and redacts records into a local SQLite store, compares activity with an explicitly approved historical baseline, and helps you explore the results in a self-contained graph and timeline.
<!-- readme-gen:end:hook -->

<!-- readme-gen:start:features -->
## What you can do

| | |
| --- | --- |
| **Import local logs** | Read supported JSON, NDJSON, macOS-style JSON exports, and timestamped text logs. Review accepted, duplicate, and rejected record counts. |
| **Compare activity** | Build a historical baseline from a window you choose. Specula reports changes only when the source coverage and history support a comparison. |
| **Inspect findings** | Read the evidence, detector reasoning, and uncertainty behind each finding. Findings are leads for review, not confirmed incidents. |
| **Browse visually** | Explore sources, inferred application hints, findings, and records in an interactive offline graph. Switch to a filterable timeline to review records in time order. Connections provide context; they do not prove causation. |
| **Track local processes** | Opt in to OpenTelemetry process sampling, then correlate host/PID matches with nearby log activity. |
| **Keep data local** | Store imports and analysis in SQLite. The HTML graph is self-contained and does not call an external rendering service. |
<!-- readme-gen:end:features -->

<!-- readme-gen:start:quick-start -->
## Quick start

Install with Rust and Cargo:

```sh
cargo install --path .
```

Investigate an exported log:

```sh
specula investigate ~/Desktop/wifi.log
```

Specula detects supported input formats, imports the file, and analyses its observed time range. It creates `./specula.sqlite3` in the current directory unless you choose another store with `--db`.

Open the interactive overview:

```sh
specula graph
```

In a terminal, this opens the offline HTML overview in your browser. Use **Graph** to expand relationships and inspect records, or **Timeline** to filter records by text, severity, source, and local time range. To save an export instead, redirect the command:

```sh
specula graph > investigation.html
```

Keep the database and exported HTML private: they contain redacted log excerpts, which may still include sensitive information.
<!-- readme-gen:end:quick-start -->

<!-- readme-gen:start:screenshots -->
## Explore an investigation

The graph connects sources, application hints, findings, and supporting records. Select a node to inspect its details.

![Specula investigation graph showing the overview linked to raw logs and application nodes](docs/images/graph.png)

The overview contains a bounded sample of records. Use a source graph and its page offset to inspect additional records.

The timeline lists records oldest first. Filter by severity, source, text, or local time range, then select a record to open its details.

![Specula timeline showing eight ordered log records, severity markers, and time filters](docs/images/timeline.png)
<!-- readme-gen:end:screenshots -->

<!-- readme-gen:start:architecture -->
## How it works

```mermaid
flowchart LR
    A[Exported logs] --> B[Import, normalize, and redact]
    B --> C[(Local SQLite store)]
    C --> D[Analysis and reports]
    E[Selected historical baseline] --> D
    C --> F[Offline graph and timeline]
    D --> F
```

Specula compares activity only when the selected history and source coverage support it. Otherwise, comparison detectors may abstain. Application groupings are inferred from message and source-name hints; graph connections do not establish process ownership or causation. An absence of findings does not establish that all activity was routine.
<!-- readme-gen:end:architecture -->

<!-- readme-gen:start:privacy -->
## Privacy and data handling

Specula processes exported logs and OpenTelemetry process metrics locally. The Collector is installed and started only through explicit `specula otel` commands on macOS or Linux. Installation downloads the official Collector binary; collection writes to a private local file and does not transmit investigation data to an external service. Pattern-based redaction and optional field masking reduce exposure, but do not guarantee that every sensitive value is removed.

Treat the SQLite database, reports, and exported HTML as potentially sensitive because they can contain log excerpts.
<!-- readme-gen:end:privacy -->

<!-- readme-gen:start:agents -->
## AI-assisted investigations

Specula does not call an AI model. A human or an external agent can use its structured findings and supporting evidence as investigation input, while keeping uncertainty and log content in view. See the [agent investigation guide](docs/agent-investigation.md) for the read-only workflow.
<!-- readme-gen:end:agents -->

<!-- readme-gen:start:tree -->
## Repository

```text
src/                 Rust CLI, analysis, storage, and graph viewer
tests/               Rust integration and format tests
evaluation/          Synthetic evaluation tools
docs/                Command reference and investigation guidance
```
<!-- readme-gen:end:tree -->

<!-- readme-gen:start:health -->
## Project checks

- Run the Rust test suite with `cargo test`.
- Run the synthetic Python checks using the commands in [evaluation/README.md](evaluation/README.md).
- No CI workflow is configured in this repository.
<!-- readme-gen:end:health -->

## Learn more

- [Command reference, input formats, privacy, and analysis limits](docs/specula.md)
- [Investigating with an agent](docs/agent-investigation.md)
- [Changelog](CHANGELOG.md)

## Developer resources

- [Evaluation lab, synthetic checks, and historical report](evaluation/README.md)

<!-- readme-gen:start:footer -->
---

Specula is an offline log investigation tool. It does not establish causation or confirm incidents.
<!-- readme-gen:end:footer -->
