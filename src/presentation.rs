use serde_json::Value;
use std::fmt::Write as _;

fn number(value: &Value) -> u64 {
    value.as_u64().unwrap_or(0)
}

fn label<'a>(value: &'a Value, fallback: &'a str) -> &'a str {
    value.as_str().unwrap_or(fallback)
}

fn safe(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

pub fn with_database(output: &str, database: Option<&std::path::Path>) -> String {
    let Some(database) = database else {
        return output.to_owned();
    };
    let quoted = format!("'{}'", database.to_string_lossy().replace('\'', "'\\''"));
    output
        .lines()
        .map(|line| {
            if line.trim_start().starts_with("Explain: specula ")
                || line.trim_start().starts_with("View: specula ")
                || line.trim_start().starts_with("Timeline: specula ")
                || line.trim_start().starts_with("Related: specula ")
                || line.trim_start().starts_with("Observations: specula ")
            {
                format!(
                    "{}\n",
                    line.replacen("specula ", &format!("specula --db {quoted} "), 1)
                )
            } else {
                format!("{line}\n")
            }
        })
        .collect()
}

fn time(value: &Value) -> String {
    value
        .as_i64()
        .map(chrono::DateTime::from_timestamp_nanos)
        .map(|t| t.to_rfc3339())
        .unwrap_or_else(|| "unknown time".into())
}

fn event_line(out: &mut String, record: &Value, indent: &str) {
    let _ = writeln!(
        out,
        "{indent}{}  [{}] {}",
        time(&record["origin_unix_ns"]),
        safe(label(&record["severity"], "unknown")),
        safe(label(&record["redacted_sample"], ""))
    );
}

fn timeline(out: &mut String, context: &Value) {
    let pattern = &context["matching_pattern"];
    let _ = writeln!(out, "Matching activity in the analysis window");
    let _ = writeln!(out, "  Occurrences: {}", number(&pattern["count"]));
    if !pattern["first_unix_ns"].is_null() {
        let _ = writeln!(out, "  First: {}", time(&pattern["first_unix_ns"]));
        let _ = writeln!(out, "  Last:  {}", time(&pattern["last_unix_ns"]));
    }
    if let Some(hours) = pattern["hours"].as_array() {
        for hour in hours {
            let _ = writeln!(
                out,
                "  {}  {} event(s)",
                time(&hour["hour_start_unix_ns"]),
                number(&hour["count"])
            );
        }
    }
    let _ = writeln!(out, "  {}", label(&context["matching_note"], ""));
}

fn related(out: &mut String, context: &Value) {
    let _ = writeln!(out, "Nearby records from the same export");
    if let Some(groups) = context["nearby"].as_array() {
        if groups.is_empty() {
            let _ = writeln!(out, "  No current-window evidence anchors available.");
        }
        for group in groups {
            let _ = writeln!(out, "  Evidence record");
            event_line(out, &group["anchor"], "    ");
            if let Some(hint) = group["attribution_hint"].as_object() {
                let _ = writeln!(
                    out,
                    "    Message mentions {} (PID {}); attribution unverified.",
                    safe(hint["service_mentioned"].as_str().unwrap_or("")),
                    safe(hint["pid_mentioned"].as_str().unwrap_or(""))
                );
            }
            if let Some(records) = group["neighbours"].as_array() {
                for record in records {
                    let _ = writeln!(out, "  Nearby record");
                    event_line(out, record, "    ");
                }
            }
        }
    }
    let _ = writeln!(out, "  {}", label(&context["context_note"], ""));
}

fn plain_sample(value: &Value) -> String {
    let sample = label(value, "").trim();
    let sample = sample
        .strip_prefix("<Error>:")
        .or_else(|| sample.strip_prefix("<Warning>:"))
        .or_else(|| sample.strip_prefix("<Fault>:"))
        .or_else(|| sample.strip_prefix("<Critical>:"))
        .unwrap_or(sample)
        .trim();
    let mut text: String = safe(sample).chars().take(120).collect();
    if sample.chars().count() > 120 {
        text.push('…');
    }
    text
}

fn groups(out: &mut String, items: &Value, heading: &str) {
    let Some(items) = items.as_array() else {
        return;
    };
    if items.is_empty() {
        return;
    }
    let _ = writeln!(out, "{heading}");
    for group in items {
        let sample = plain_sample(&group["sample"]);
        let title = if sample.is_empty() {
            safe(label(&group["title"], "Observation"))
        } else {
            sample
        };
        let _ = writeln!(out, "  {title}");
        let _ = writeln!(
            out,
            "    {} · {} observed event(s) · {} finding row(s)",
            safe(label(&group["source_id"], "unknown")),
            number(&group["observed_count"]),
            number(&group["finding_rows"])
        );
        if let Some(id) = group["id"].as_str() {
            let _ = writeln!(out, "    Explain: specula explain {}", safe(id));
        }
    }
}

fn finding(out: &mut String, item: &Value, show_command: bool) {
    let _ = writeln!(
        out,
        "  {}  (priority {})",
        if item["detectors"]
            .as_array()
            .is_some_and(|d| d.len() == 1 && d[0] == "provisional_high_severity")
        {
            "Explicit error or critical level observed".to_owned()
        } else {
            safe(label(&item["title"], "Finding"))
        },
        number(&item["investigation_priority"])
    );
    let _ = writeln!(
        out,
        "    Source: {}",
        safe(label(&item["source_id"], "unknown"))
    );
    if let Some(detectors) = item["detectors"].as_array() {
        let names: Vec<_> = detectors
            .iter()
            .filter_map(Value::as_str)
            .map(|code| match code {
                "provisional_high_severity" => "explicit error or critical level",
                "template_novelty" => "new message pattern",
                "parameter_novelty" => "new parameter value",
                "count_change" => "changed event count",
                "missing_activity" => "expected activity absent",
                _ => "other detector",
            })
            .collect();
        let _ = writeln!(out, "    Reason: {}", names.join(", "));
    }
    if let Some(samples) = item["representative_evidence"].as_array() {
        for sample in samples.iter().take(3) {
            if let Some(message) = sample["redacted_sample"].as_str() {
                let _ = writeln!(out, "    Sample: {}", safe(message));
            }
        }
    }
    let _ = writeln!(
        out,
        "    Evidence records: {}",
        number(&item["evidence_count"])
    );
    if show_command {
        let _ = writeln!(
            out,
            "    Explain: specula explain {}",
            safe(label(&item["id"], "unknown"))
        );
    }
}

fn byte_size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{size:.1} {}", UNITS[unit])
    }
}

fn grouped_number(value: u64) -> String {
    let digits = value.to_string();
    let mut result = String::new();
    for (index, ch) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index) % 3 == 0 {
            result.push(',');
        }
        result.push(ch);
    }
    result
}

fn style_line(line: &str) -> String {
    let style = if line.starts_with("  OK ") {
        Some("32")
    } else if line.starts_with("  WARN ") {
        Some("33")
    } else if line.starts_with("  FAIL ") {
        Some("31")
    } else if line.starts_with("  SKIP ") {
        Some("90")
    } else if line.starts_with("Specula ·")
        || line.starts_with("Store clear")
        || line.starts_with("Log collection")
        || line.starts_with("Investigation")
        || line.starts_with("Import #")
        || line.starts_with("Analysis #")
        || line.starts_with("Findings")
        || line.starts_with("Recent imported events")
        || line.starts_with("Common activity")
        || line.starts_with("Events to review")
    {
        Some("1;36")
    } else {
        None
    };
    if let Some(code) = style {
        return format!("\x1b[{code}m{line}\x1b[0m\n");
    }
    // Highlight supplied levels in log lines. Keep the text labels for accessibility.
    let mut styled = line.to_owned();
    for (level, code) in [
        ("[critical]", "1;31"),
        ("[error]", "31"),
        ("[warning]", "33"),
    ] {
        styled = styled.replace(level, &format!("\x1b[{code}m{level}\x1b[0m"));
    }
    format!("{styled}\n")
}

pub fn render(kind: &str, report: &Value, color: bool) -> String {
    let mut out = String::new();
    match kind {
        "otel" => {
            let _ = writeln!(
                out,
                "OpenTelemetry · {}",
                label(&report["status"], "unknown")
            );
            if let Some(version) = report["version"].as_str() {
                let _ = writeln!(out, "  Version: {version}");
            }
            if let Some(pid) = report["pid"].as_u64() {
                let _ = writeln!(out, "  Collector PID: {pid}");
            }
            if let Some(path) = report["collector"].as_str() {
                let _ = writeln!(out, "  Binary: {}", safe(path));
            }
            if let Some(path) = report["metrics_file"].as_str() {
                let _ = writeln!(out, "  Process metrics: {}", safe(path));
            }
            if let Some(paths) = report["preserved"].as_array() {
                let values = paths.iter().filter_map(Value::as_str).collect::<Vec<_>>();
                let _ = writeln!(out, "  Preserved: {}", values.join(", "));
            }
        }
        "clear" => {
            let _ = writeln!(out, "Store clear · {}", label(&report["status"], "unknown"));
            if let Some(bytes) = report["before_bytes"].as_u64() {
                let _ = writeln!(out, "  Database size: {}", byte_size(bytes));
            }
            if let Some(bytes) = report["estimated_reclaim_bytes"].as_u64() {
                let _ = writeln!(out, "  Estimated reclaim: {}", byte_size(bytes));
            }
            if let Some(bytes) = report["after_bytes"].as_u64() {
                let _ = writeln!(out, "  Size after clear: {}", byte_size(bytes));
            }
            if let Some(bytes) = report["reclaimed_bytes"].as_u64() {
                let _ = writeln!(out, "  Reclaimed: {}", byte_size(bytes));
            }
            if let Some(counts) = report["counts"].as_object() {
                for (name, count) in counts {
                    let _ = writeln!(out, "  {name:<12} {}", grouped_number(number(count)));
                }
            }
            if let Some(note) = report["note"].as_str() {
                let _ = writeln!(out, "  {note}");
            }
        }
        "collect" => {
            let _ = writeln!(out, "Log collection");
            for source in report["sources"].as_array().into_iter().flatten() {
                let status = label(&source["status"], "unknown");
                let marker = match status {
                    "imported" | "available" => "OK",
                    "failed" | "inaccessible" => "FAIL",
                    "no_usable_records" => "WARN",
                    _ => "SKIP",
                };
                let name = source["source"]
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| {
                        std::path::Path::new(label(&source["path"], "unknown"))
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("unknown")
                            .to_owned()
                    });
                let accepted = source["import"]["accounting"]["accepted"]
                    .as_u64()
                    .map(|n| format!(" · {} new events", grouped_number(n)))
                    .unwrap_or_default();
                let _ = writeln!(out, "  {marker}  {}  · {status}{accepted}", safe(&name));
                if let Some(error) = source["error"].as_str() {
                    let _ = writeln!(out, "      {}", safe(error));
                }
                if let Some(id) = source["analysis"]["analysis_id"].as_i64() {
                    let _ = writeln!(out, "      Analysis #{id}");
                }
            }
            if report["discovery_limited"] == true {
                let _ = writeln!(
                    out,
                    "  Discovery reached a limit. Use --path to narrow the search."
                );
            }
            let _ = writeln!(
                out,
                "  Known log directories are searched within limits. Unified logs and compressed files are not collected."
            );
        }
        "investigate" => {
            let _ = writeln!(out, "Investigation");
            let _ = writeln!(out, "  Format: {}", label(&report["adapter"], "unknown"));
            let _ = writeln!(
                out,
                "{}",
                render("import", &report["import"], false).trim_end()
            );
            if let Some(note) = report["timestamp_note"].as_str() {
                let _ = writeln!(out, "  Timestamp note: {note}");
            }
            let attention = &report["attention"];
            let levels = &attention["levels"];
            let _ = writeln!(
                out,
                "  Unique patterns: {}",
                number(&attention["unique_patterns"])
            );
            let _ = writeln!(
                out,
                "  Warnings: {}  Errors: {}  Critical: {}",
                number(&levels["warning"]),
                number(&levels["error"]),
                number(&levels["critical"])
            );
            if let Some(patterns) = report["patterns"].as_array()
                && !patterns.is_empty()
            {
                let _ = writeln!(out, "Common activity (redacted templates)");
                for pattern in patterns {
                    let _ = writeln!(
                        out,
                        "  {:>6}  {}",
                        number(&pattern["count"]),
                        safe(label(&pattern["label"], label(&pattern["sample"], "")))
                    );
                }
            }
            if !report["analysis"].is_null() {
                let _ = writeln!(
                    out,
                    "{}",
                    render("analyse", &report["analysis"], false).trim_end()
                );
                let _ = writeln!(
                    out,
                    "{}",
                    if report["scope"].is_null() {
                        "  Scope: all sources in the selected window."
                    } else {
                        "  Scope: selected source only."
                    }
                );
                if report["analysis"]["baseline_id"].is_null() {
                    let _ = writeln!(
                        out,
                        "  Without a comparable baseline, historical anomalies cannot be assessed."
                    );
                }
                if let Some(candidate) = report["baseline_candidate"].as_object() {
                    let _ = writeln!(
                        out,
                        "  Earlier attested export to review: {} to {} ({} events).",
                        candidate["from"].as_str().unwrap_or(""),
                        candidate["to"].as_str().unwrap_or(""),
                        candidate["events"]
                    );
                    let _ = writeln!(out, "  Check comparability before building a baseline.");
                }
                let rollup = &report["rollup"];
                let counts = &rollup["counts"];
                let _ = writeln!(out, "Assessment");
                let _ = writeln!(
                    out,
                    "  {} observation group(s), {} comparative finding group(s).",
                    number(&counts["observation_groups"]),
                    number(&counts["finding_groups"])
                );
                let _ = writeln!(
                    out,
                    "  Findings are investigation leads, not confirmed incidents."
                );
                groups(&mut out, &rollup["findings"], "Findings");
                groups(&mut out, &rollup["observations"], "Noteworthy observations");
                let _ = writeln!(
                    out,
                    "  Up to 10 groups per section.\n  Observations: specula observations --analysis {}",
                    number(&report["analysis"]["analysis_id"])
                );
                let _ = writeln!(
                    out,
                    "  View: specula findings --analysis {}",
                    number(&report["analysis"]["analysis_id"])
                );
            } else {
                let _ = writeln!(
                    out,
                    "Analysis skipped because no events were available for this import."
                );
            }
        }
        "import" => {
            let a = &report["accounting"];
            let _ = writeln!(
                out,
                "Import #{} — {}",
                number(&report["import_id"]),
                safe(label(&report["source_id"], "unknown"))
            );
            let _ = writeln!(
                out,
                "  Accepted: {}  Duplicates: {}  Rejected: {}",
                number(&a["accepted"]),
                number(&a["duplicates"]),
                number(&a["rejected"])
            );
            if let Some(reasons) = a["rejection_reasons"].as_object() {
                for (reason, count) in reasons {
                    let _ = writeln!(out, "  Rejection: {reason} ({count})");
                }
            }
            if number(&a["rejected"]) > 0
                && number(&a["accepted"]) == 0
                && number(&a["duplicates"]) == 0
            {
                let _ = writeln!(
                    out,
                    "  No usable records imported. Analysis cannot use these records."
                );
                if a["rejection_reasons"]
                    .get("malformed_or_ambiguous_json_or_depth_limit")
                    .is_some()
                {
                    let _ = writeln!(
                        out,
                        "  Expected a JSON array or NDJSON. Plain-text logs require conversion."
                    );
                }
                let _ = writeln!(
                    out,
                    "  Details: specula import-report --import {}",
                    number(&report["import_id"])
                );
            }
        }
        "analyse" => {
            let _ = writeln!(out, "Analysis #{}", number(&report["analysis_id"]));
            let window = &report["snapshot"]["window"];
            if let (Some(from), Some(to)) = (
                window["from_unix_ns"].as_i64(),
                window["to_unix_ns"].as_i64(),
            ) {
                let _ = writeln!(
                    out,
                    "  Window (UTC): {} to {}",
                    chrono::DateTime::from_timestamp_nanos(from).to_rfc3339(),
                    chrono::DateTime::from_timestamp_nanos(to).to_rfc3339()
                );
            }
            let _ = writeln!(
                out,
                "  Events in window: {}",
                number(&report["analysis_event_count"])
            );
            if report["assessment_counts"].is_object() {
                let _ = writeln!(
                    out,
                    "  Observation groups: {}  Comparative finding groups: {}",
                    number(&report["assessment_counts"]["observation_groups"]),
                    number(&report["assessment_counts"]["finding_groups"])
                );
            } else {
                let _ = writeln!(
                    out,
                    "  Detector rows: {}",
                    number(&report["findings_count"])
                );
            }
            let _ = writeln!(
                out,
                "  Baseline: {}",
                label(&report["baseline_state"], "unknown")
            );
            if report["analysis_data_state"] == "no_events" {
                let _ = writeln!(
                    out,
                    "  No events in this window. Check import acceptance and the date range."
                );
                let _ = writeln!(
                    out,
                    "  This result cannot establish whether activity was unusual."
                );
            } else if report["baseline_id"].is_null() {
                let _ = writeln!(
                    out,
                    "  No historical baseline selected. Comparison detectors may abstain."
                );
            }
            let _ = writeln!(
                out,
                "  View: specula findings --analysis {}",
                number(&report["analysis_id"])
            );
        }
        "findings" => {
            let _ = writeln!(
                out,
                "Findings — analysis #{}",
                number(&report["analysis"]["analysis_id"])
            );
            if let Some(items) = report["findings"].as_array() {
                if items.is_empty() {
                    let _ = writeln!(out, "  No findings on this page.");
                    if report["analysis"]["analysis_data_state"] == "no_events" {
                        let _ = writeln!(out, "  No events were available in the analysis window.");
                    } else {
                        let _ = writeln!(
                            out,
                            "  Check analysis coverage and baseline availability before drawing conclusions."
                        );
                    }
                }
                let mut observations = 0;
                for item in items {
                    if specula::assessment_class(item) == "finding" {
                        finding(&mut out, item, true);
                    } else {
                        observations += 1;
                    }
                }
                if observations == items.len() && observations > 0 {
                    let _ = writeln!(out, "  No comparative findings on this page.");
                }
                if observations > 0 {
                    let _ = writeln!(
                        out,
                        "  {observations} observation row(s) on this page. Use observations --analysis {}.",
                        number(&report["analysis"]["analysis_id"])
                    );
                }
            }
            if let Some(offset) = report["next_offset"].as_i64() {
                let _ = writeln!(out, "  Next offset: {offset}");
            }
        }
        "explain" => {
            let item = &report["finding"];
            let context = &report["context"];
            finding(&mut out, item, false);
            let class = specula::assessment_class(item);
            if let Some(record) = report["evidence"]
                .as_array()
                .and_then(|items| items.first())
            {
                let record = &record["record"];
                let _ = writeln!(out, "What happened");
                let _ = writeln!(
                    out,
                    "  {} reported {} at {}.",
                    safe(label(&record["source_id"], "The source")),
                    safe(label(&record["severity"], "an event")),
                    time(&record["origin_unix_ns"])
                );
                let _ = writeln!(out, "  {}", plain_sample(&record["redacted_sample"]));
            }

            if class == "observation" {
                let _ = writeln!(
                    out,
                    "Assessment: explicit log observation. Historical significance is unproven."
                );
            } else {
                let _ = writeln!(
                    out,
                    "Assessment: comparative investigation lead. This does not confirm an incident."
                );
            }
            let _ = writeln!(out, "Why this was flagged");
            if let Some(detectors) = item["detectors"].as_array() {
                for detector in detectors {
                    let reason = match detector.as_str().unwrap_or("") {
                        "provisional_high_severity" => {
                            "The source explicitly marked these records as error or critical."
                        }
                        "template_novelty" => {
                            "This message pattern was absent from the eligible historical comparison."
                        }
                        "parameter_novelty" => "A previously observed parameter had a new value.",
                        "count_change" => {
                            "The observed count differed from the eligible historical comparison."
                        }
                        "missing_activity" => {
                            "Expected activity was absent in an attested coverage window."
                        }
                        _ => "A detector flagged this observation.",
                    };
                    let _ = writeln!(out, "  {reason}");
                }
            }
            if report["analysis"]["baseline_id"].is_null() {
                let _ = writeln!(
                    out,
                    "  No historical baseline was selected. Unusualness is unknown."
                );
            }
            let _ = writeln!(out, "Evidence (UTC, redacted)");
            if let Some(records) = report["evidence"].as_array() {
                for record in records.iter().take(5) {
                    event_line(&mut out, &record["record"], "  ");
                }
                if records.len() > 5 || !report["next_evidence_offset"].is_null() {
                    let _ = writeln!(
                        out,
                        "  More evidence is available with --output json and --evidence-offset."
                    );
                }
            }
            let pattern = &context["matching_pattern"];
            let _ = writeln!(out, "Pattern across this window");
            let _ = writeln!(out, "  {} matching record(s)", number(&pattern["count"]));
            if !pattern["first_unix_ns"].is_null() {
                let _ = writeln!(
                    out,
                    "  First: {}  Last: {}",
                    time(&pattern["first_unix_ns"]),
                    time(&pattern["last_unix_ns"])
                );
            }
            let _ = writeln!(out, "  {}", label(&context["matching_note"], ""));
            let mut linked = 0;
            let mut nearby = 0;
            if let Some(groups) = context["nearby"].as_array() {
                for group in groups {
                    if let Some(records) = group["neighbours"].as_array() {
                        for record in records {
                            if record["relationship"] == "shared_trace"
                                || record["relationship"] == "shared_process_instance"
                            {
                                linked += 1;
                            } else {
                                nearby += 1;
                            }
                        }
                    }
                }
            }
            let _ = writeln!(out, "Context");
            let _ = writeln!(
                out,
                "  {linked} sampled neighbours share a trace or process instance; {nearby} are nearby only."
            );
            let _ = writeln!(
                out,
                "  Shared identifiers do not establish causation. Use related to inspect records."
            );
            let _ = writeln!(out, "What remains unknown");
            if item["resource"]
                .as_object()
                .is_none_or(|r| r.values().all(Value::is_null))
            {
                let _ = writeln!(
                    out,
                    "  The originating process or service could not be identified from structured fields."
                );
            }
            if let Some(notes) = item["uncertainties"].as_array() {
                for note in notes {
                    let _ = writeln!(out, "  {}", safe(note.as_str().unwrap_or("")));
                }
            }
            if class == "observation" && report["analysis"]["baseline_id"].is_null() {
                let _ = writeln!(out, "Next step");
                let _ = writeln!(
                    out,
                    "  Compare with an earlier, comparable export from this source."
                );
            }
            if let Some(checks) = item["manual_next_checks"].as_array() {
                let _ = writeln!(out, "Suggested checks");
                for check in checks {
                    let _ = writeln!(out, "  {}", safe(check.as_str().unwrap_or("")));
                }
            }
            let id = safe(label(&item["id"], ""));
            let _ = writeln!(out, "  Timeline: specula timeline {id}");
            let _ = writeln!(out, "  Related: specula related {id}");
        }
        "observations" => {
            groups(&mut out, &report["observations"], "Noteworthy observations");
            if report["observations"].as_array().is_none_or(Vec::is_empty) {
                let _ = writeln!(out, "No noteworthy observation groups.");
            }
            let _ = writeln!(
                out,
                "  Observation groups: {} (up to 10 shown)",
                number(&report["counts"]["observation_groups"])
            );
        }
        "process" => {
            let _ = writeln!(
                out,
                "Process activity — {}",
                safe(label(&report["source"], "unknown"))
            );
            let _ = writeln!(out, "  Candidate PIDs: {}", report["pids"]);
            let _ = writeln!(out, "  {}", label(&report["note"], ""));
            if let Some(records) = report["records"].as_array() {
                if records.is_empty() {
                    let _ = writeln!(
                        out,
                        "  No matching structured process records are available."
                    );
                }
                for entry in records {
                    let record = &entry["record"];
                    let group = entry["identity_group"]
                        .as_u64()
                        .map(|g| format!("identity {g}"))
                        .unwrap_or_else(|| "unresolved identity".into());
                    let _ = writeln!(
                        out,
                        "  {group} · {}",
                        safe(label(&entry["identity_status"], "unknown"))
                    );
                    event_line(&mut out, record, "    ");
                }
            }
            if report["truncated"] == true {
                let _ = writeln!(out, "  First 200 records shown. Narrow the window.");
            }
        }
        "graph" => {
            let data = serde_json::to_string(report)
                .unwrap_or_else(|_| "{}".into())
                .replace('&', r"\u0026")
                .replace('<', r"\u003c")
                .replace('>', r"\u003e")
                .replace('\u{2028}', r"\u2028")
                .replace('\u{2029}', r"\u2029");
            let logo = include_str!("../docs/images/logo.svg");
            return include_str!("graph.html")
                .replace("__SPECULA_GRAPH_DATA__", &data)
                .replace("__SPECULA_LOGO__", logo);
        }
        "diagram" => {
            let format = label(&report["diagram_format"], "mermaid");
            return label(&report[format], "").to_owned();
        }
        "timeline" => timeline(&mut out, report),
        "related" => related(&mut out, report),
        "baseline" => {
            let _ = writeln!(out, "Baseline #{} created.", number(&report["baseline_id"]));
        }
        _ => {
            let _ = writeln!(
                out,
                "{}",
                serde_json::to_string_pretty(report).unwrap_or_default()
            );
        }
    }
    if color {
        out.lines().map(style_line).collect()
    } else {
        out
    }
}
