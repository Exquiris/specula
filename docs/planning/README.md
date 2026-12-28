# Exquiris Observe — Forge planning pack

Working title: **Observe** (not a final product name).

This pack describes an offline, local-first behavioural investigation engine for logs, designed to help engineers discover what merits investigation without knowing what to search for first.

## How to use

1. Open the relevant Exquiris project and the current Forge checkout in Work.
2. Give Work this directory (or its ZIP) and the ingestion prompt in `INGEST.md`.
3. Have Work investigate the actual Forge objective/task schema, target repository and runtime qualification before mapping the proposed tasks to native records.
4. Ingest Phase A only. Leave Phase B/C as non-dispatchable backlog until human review.
5. Confirm the task graph and objective are visible in Forge. Preserve manual pause, human review, usage budgets and runtime security boundaries.

**This is a planning pack, not a native Forge import file.** `task-plan.json` is a neutral, machine-readable task graph; it must be mapped to the current verified ingestion mechanism. No live runtime, credentials or repository configuration is assumed.

## Contents

- `INGEST.md` — prompt for Work.
- `OBJECTIVE.md` — project contract and boundaries.
- `task-plan.json` — proposed task DAG with deliverables and acceptance criteria.
- `EVALUATION.md` — evidence-based evaluation and fixtures.
- `FOLLOW-ON.md` — gated model, network, and remote-source work.

## First milestone

A developer can import exported macOS Unified Logging records and generic structured JSON logs, build an explicit baseline using a separate historical window, analyse a subsequent window, and inspect a short ranked list of findings with exact supporting records and an explanation of the score. No local LLM, network capture, elevated privileges, remote service, or UI is required.
