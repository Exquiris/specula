# Phase A Forge handoff

## Verified local state

The isolated Exquiris Observe Forge dashboard is at http://127.0.0.1:8796/ while the local server is running. The existing Secondhand Stars instance was left untouched.

- Native mock objective #1 is paused. Its root is task #1.
- Tasks #2–#10 correspond to OBS-A00–OBS-A08. All were read back as queued with zero attempts. Global dispatch is paused.
- The read-back check matched titles, roles, objectives, acceptance criteria and numeric dependencies to the mapped plan.
- The native objective contains only its root task. Forge's fixed-plan importer creates standalone tasks and its mock objective API generates its own simulated follow-ups. The fixed tasks are linked through dependencies to the root, but do not inherit the objective contract. Do not resume dispatch until this limitation is resolved and reviewed.
- The read-only objective preflight accepted the plan and returned execution_ready=false with exit status 1. Live authorization, containment, authenticated immutable evidence and host gate authority remain unqualified. The project profile is mock-only and has no unconditional verification gates. Independent review is still required.

## Graph

| Forge task | Plan key | Dependencies |
|---|---|---|
| 2 | OBS-A00 | 1 (objective root) |
| 3 | OBS-A01 | 2 |
| 4 | OBS-A02 | 3 |
| 5 | OBS-A03 | 3 |
| 6 | OBS-A04 | 4, 5 |
| 7 | OBS-A05 | 6 |
| 8 | OBS-A06 | 7 |
| 9 | OBS-A07 | 8 |
| 10 | OBS-A08 | 9 |

The original task deliverables and acceptance criteria are preserved in .forge/phase-a-plan.json and the planning documents. A root dependency was added to A00. The plan uses the native architect, native and qa roles. No duration estimates were supplied in the pack. The mock contract uses one worker, two attempts and a 24-hour timeout, but does not govern the standalone tasks. Global budget controls remain unchanged.

## Evaluation and later work

A08 requires all FX-01–FX-14, separate development and untouched chronological holdout data, top-K precision/recall, false positives and grouping loss, 100% evidence-link resolution, input accounting, deterministic ordering, restart checks and measured time/memory/storage. Record failures and limits. Independent human review gates follow-on work. The separate backlog is in docs/planning/FOLLOW-ON.md and has no queued tasks.

## Environment and provenance

Observed on macOS 26.7.3 (25G342), Darwin 25.6.0, arm64. Rust and Cargo 1.101.0; Git 2.50.1 (Apple Git-155). Local software-factory source HEAD 3592d51 with uncommitted changes present. The existing debug binary was used without rebuilding. Its SHA-256 is 99fc61e4194ecfdc4f427c0db2ef287c25ea7fb2db41ada9e3799f4da585a90b. Source behavior was inspected in scripts/import_plan.py, crates/factory/src/autonomy.rs, crates/factory/src/objective_plan.rs and docs/LIVE-OBJECTIVE-EXECUTION.md. The running API was independently read back after ingestion. Source and binary equivalence beyond these observations was not established.

## Restart and preflight

From the software-factory checkout, run the existing binary with --config pointing to this repository's .forge/factory.toml. The namespace is exquiris-observe-phase-a. Keep dispatch paused. The configuration contains absolute paths and must be reviewed if the repository moves. Use --check-objective-plan with .forge/objective-preflight.json for the read-only preflight. Do not use --live or resume the mock board as a substitute for qualified execution.
