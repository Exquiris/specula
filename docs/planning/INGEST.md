# Prompt to ingest into Forge

Review the attached Exquiris Observe planning pack and prepare Forge to execute Phase A against a dedicated Exquiris project repository.

Start by inspecting the current Forge implementation, supported objective/task ingestion schema, execution backend qualification, human review workflow, repository state, and available project-local conventions. Do not assume the neutral task-plan.json is directly importable or an exact reflection of Forge's current task schema. Map it into Forge's supported workflow, retaining dependency order, deliverables, acceptance criteria, and review gates. Adapt task granularity if needed, documenting changes and their rationale.

Create one Phase A objective and queue only the approved offline MVP tasks. Leave optional LLM interpretation, network metadata analysis, live collection and external sources in the separate backlog. Do not turn them into runnable work before a successful Phase A review. Show the actual objective/task IDs and verify their state in the dashboard or native store, including dependencies and the phase acceptance gate.

Use Rust by default for the core/CLI, SQLite for bounded local persistence (or document a justified simpler choice), and reproducible synthetic fixtures. First establish the event contract, then import, learn templates, establish historical baselines, detect explainable deviations, rank candidate investigations, expose CLI/JSON evidence, and evaluate. A detection is a suggestion to investigate, not a claim of an attack or confirmed root cause.

Do not access real personal/work logs, collect packets, install system extensions, request elevated privileges, call external LLM services, modify enforcement policies or automatically remediate anything as part of this initial objective. Do not bypass Forge's qualification or isolation, usage controls, manual pause, or human review. Leave execution in its pre-existing state; if approved live execution is blocked, report it instead of attempting a workaround. All Phase A implementation/tests can use synthetic data in an appropriately qualified environment.

Before dispatch, report the planned tasks, dependency graph, estimates/constraints where available, target repo, and any blockers or adaptations. Only proceed with execution under already-authorized Forge dispatch controls. Avoid duplicate ingestion on retries.
