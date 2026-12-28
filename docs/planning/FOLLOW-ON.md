# Gated backlog (not dispatched in Phase A)

Review and re-plan from real Phase A evidence. Do not schedule tasks just because they appear here.

## B1: Optional local LLM interpretation

The detector remains deterministic and useful with no model. Add a narrow model interface for local inference (specific provider/runtimes selected later). Supply only redacted, bounded, referenced evidence and structured detector output; treat all message content and model output as untrusted. Use an output schema containing observed facts, hypotheses, uncertainty and proposed manual checks. Validate evidence references against the original finding and reject unsupported claims or malformed output. No shell, browser, network, autonomous remediation, external model provider fallback, or access to raw unbounded logs. Timeouts, context/input limits, model disabled mode and reproducibility tests are required.
Gate: compare human-rated usefulness and unsupported-claim rate against the deterministic explanation. An LLM may help explain/rank for human investigation, but does not decide that an incident occurred.

## B2: Ingest network metadata (offline first)

Evaluate existing sources such as Zeek JSON logs for connections, DNS and TLS handshake metadata (https://docs.zeek.org/en/current/reference/zeekscript/log-files.html). No packet capture, payload inspection or privileged system extension. Design resource and endpoint/destination identifiers, timestamps and provenance; protect or pseudonymise private addresses and identities as appropriate. Add first-seen destination, abnormal connection volume/rate, missing expected activity only with coverage, and entity-scoped correlations.
Do not infer application/process attribution from network-only data. Preserve uncertainty and test known versus unknown attribution, DNS caching, shared destinations, encrypted traffic and incomplete captures. Report hypotheses, no automated enforcement.
Gate: synthetic sources and replay prove useful findings, reliable provenance and bounded metrics. A native macOS collector is a separate design and permission review.

## B3: Loki and OpenTelemetry adapters

Read-only, explicitly authorized external-source adapters; no arbitrary queries or credential storage in logs. Use restricted source credentials, query pagination, backoff/limits, checkpoints, freshness/coverage indicators, network timeout and partial-result semantics. Start with saved Loki/OTel fixture exports before using live sources. Do not rebuild Loki or Grafana. Provide links or query references back to original evidence where supported. Confirm exact API and source compatibility with current official docs before implementation.
Gate: authorize source access, confirm resource/budget limits and retention, demonstrate equivalent findings on offline fixtures, then run a narrow read-only pilot.

## C: Desktop observability + graph

After evidence model and collectors are dependable:
- macOS Unified Logging live adapter with explicit permissions, coverage, and resource diagnostics; review whether supported APIs and privacy behavior permit desired scope.
- Native macOS process-to-network attribution feasibility study; no privileged collector until platform, entitlements, security architecture and user authorization are understood.
- Minimal investigation dashboard with evidence drilldown, grouped incidents, comparisons, baseline history, feedback, source health, and graph of supported relationships.
- Exquiris integrations: scanner findings and runtime-security decisions as additional event streams; Forge consumes explicitly reviewed findings rather than being an enforcement dependency.

No automatic block/kill/quarantine, no hidden privileged access, and no claim of protection or detection accuracy based solely on a prototype.
