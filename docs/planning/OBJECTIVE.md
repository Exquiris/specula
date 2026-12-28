# Objective: Discover what deserves investigation

## Problem and intended user

Standard log and telemetry tools are excellent at retrieval when engineers already know what they want to investigate. A macOS user or developer viewing a service's logs often does not know which changes are meaningful. The tool should answer: **What changed, why is it unusual in context, and what evidence is worth looking at next?**

Exquiris Observe complements existing collectors and observability platforms; it does not replace them. Focus on behavioural investigation, not high-volume log storage, autonomous remediation, or a full SIEM.

## Phase A (offline MVP)

Inputs:
- User-supplied macOS Unified Logging exports, preferably NDJSON or JSON. Test supported schemas using synthetic examples and document version/field uncertainty. Do not assume all macOS releases emit identical fields.
- Generic structured JSON/NDJSON log records; reject or report unsupported records rather than silently guessing.
- Explicit baseline and analysis time windows. Keep collection timestamps versus origin timestamps distinct where available.

Shared event contract (conceptual, not prescribing a particular Rust struct):
- Stable source-scoped event ID, source identifier, timestamp and observed timestamp if provided.
- Host/service/process/subsystem/category and other relevant resource fields, if present; never fabricate attribution.
- Severity, original text or redacted reference, attributes, optional trace/span/correlation IDs.
- Normalized template ID, preserved typed parameters or privacy-respecting pseudonyms where useful.
- Source provenance, import batch, input position, parse status, and coverage metadata. Record uncertainty about missing fields.
- Distinguish observed facts from computed summaries and user labels.

Keep the event model aligned conceptually with OpenTelemetry where useful (https://opentelemetry.io/docs/specs/otel/logs/data-model/), without requiring an OTLP collector or implementing the entire standard.

Pipeline:
1. Read and validate bounded input streams; no privileged operations or implicit network access.
2. Normalize, deduplicate, fingerprint templates, preserve relevant identity and parameter changes, and redact configured sensitive fields.
3. Build and persist an explicitly approved historical baseline from separate, chronologically earlier data.
4. Detect novelty, abnormal counts/rates, parameter novelty, and missing activity only when sufficient baseline and source coverage exist.
5. Correlate related signals conservatively and prioritize evidence-backed investigation items.
6. Provide deterministic summaries, evidence references, baseline/window metadata, reasons, limitations, and next manual checks.
7. Evaluate output against reproducible synthetic scenarios and independent held-out windows.

## Scoring principles

No score may be presented as the probability of compromise. Ranking is an investigation-priority heuristic with versioned components (e.g., severity, novelty, change magnitude, context, recurrence, evidence quality and baseline adequacy). Preserve individual contributions and reasons. Deduplicate overlapping findings; repeated errors can be grouped without losing underlying evidence. Use conservative defaults with an explicit unknown/insufficient-data state. Prefer robust count comparisons with minimum sample size and a stable fallback for zero variance. Avoid fitting to the held-out evaluation windows. Unknown or uncommon is not equivalent to malicious; frequent or familiar is not equivalent to safe.

Do not silently drop a known high-priority signal because it is common or because a low-confidence baseline says it is normal. If no validated rule source is available, keep Phase A severity heuristics provisional; do not claim threat-signature coverage.

Correlate by trace ID/resource/time when available. Time proximity alone is association, never proof of causality. Preserve unknown attribution and avoid conflating distinct processes across hosts or PID reuse.

## Local persistence and input protection

Use bounded local storage and transaction-backed writes; persist baseline versions, analysis metadata, import summaries, finding evidence references, and user feedback. Document what is retained, redacted, or discarded, where it is stored and how to clear it. Default to redacted representative evidence rather than indefinite retention of full raw logs. Never send log contents, user identifiers, or secret material to an external endpoint by default. Treat all event text, files, templates, and future LLM inputs as untrusted data. Do not execute contents, follow embedded instructions, resolve arbitrary URLs, or interpret data as commands. Avoid logging sensitive payloads via application diagnostics.

## User interface

CLI first; design proposed commands (names adjustable):
- `observe import --source macos <file>`
- `observe baseline build --from <start> --to <end>`
- `observe analyse --from <start> --to <end>`
- `observe findings --format json`
- `observe explain <finding-id>`

Each command must validate arguments, handle no data/invalid input safely, document its exit behavior, and remain useful fully offline. Explicit baseline selection and human-controlled refresh; no hidden background daemon.

A finding includes:
- Identifier and title.
- Investigation priority and clearly named score components.
- Observation window and approximate count versus baseline, if supported.
- Triggered detectors, evidence references with redacted representative records, and source coverage.
- Known facts, uncertainties and suggested manual investigation steps.
- Whether the finding was previously reviewed, dismissed or grouped (if feedback is implemented).

## Non-goals and phase gate

No live log subscription, privileged collection, network packet inspection, network extensions, external log API credentials, AI provider calls, web dashboard, SIEM replacement, or automatic blocking/remediation in Phase A. A real-data pilot is a separate authorized activity after synthetic tests.

**Phase A completion gate:** deterministic reproducible fixture results, no silent data-loss or invalid evidence, explicit cold-start and coverage semantics, bounded resource and storage behavior, documented commands and limitations, and an independently reviewed holdout report. User review required before enabling follow-on phases.
