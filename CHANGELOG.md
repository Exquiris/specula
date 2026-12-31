# Changelog

Notable project and product changes, newest first.

## 0.0.1 — 2026-12-31

- Add Graph and Timeline exploration modes with text, severity, source, and
  local-time filters. Match the graph export's palette to Exquiris branding.
- Add explicit field redaction to guided investigations and local collection,
  and accept operator-attested coverage for guided investigations. Add a CLI
  regression that checks the real stored evidence remains redacted.
- Clarify the current store default and template version, document the
  real-data pilot procedure, and record the successful macOS deny-network run.
- Resolve strict Clippy warnings across production and test targets.
- Add guided investigation of timestamped text logs, bounded local collection,
  source-scoped analysis, clearer terminal output, and store cleanup.
- Add offline source, application, activity, process, and investigation packet
  views. Group repeated observations by normalized message template while
  retaining individual event nodes.
- Add robustness checks, the local evaluation lab, and agent investigation
  guidance.
- Expand command, privacy, storage, and evaluation documentation.

## 2026-12-31

- Implement the Phase A offline investigation CLI, including local ingestion,
  baselines, findings, evidence, and synthetic evaluation (`de09d85`).

## 2026-12-28

- Initialize the Exquiris Observe planning repository and Phase A task plan
  (`cd5da9b`).
- Record the paused Forge ingestion and evaluation handoff (`a0f9280`).
