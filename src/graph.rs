use crate::{Error, Result, Store};
use regex::Regex;
use rusqlite::{OptionalExtension, Transaction, params};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::LazyLock;

const LAUNCHD_MESSAGE_FAMILIES: [(&str, &str); 3] = [
    ("job not found", "Job not found"),
    ("no client port found", "No client port found"),
    ("invalid client reply", "Invalid client reply"),
];

struct Graph {
    nodes: Vec<Value>,
}
impl Graph {
    fn node(
        &mut self,
        parent: Option<usize>,
        kind: &str,
        title: &str,
        relation: &str,
        details: Value,
    ) -> usize {
        let id = self.nodes.len();
        self.nodes
            .push(json!({"id":id,"parent":parent,"kind":kind,"title":title,
            "relation":relation,"details":details}));
        id
    }
    fn event(&mut self, parent: usize, record: &Value, relation: &str) -> usize {
        let sample = record["redacted_sample"].as_str().unwrap_or("Event");
        let title: String = sample.chars().take(90).collect();
        let time = record["origin_unix_ns"]
            .as_i64()
            .map(|ns| chrono::DateTime::from_timestamp_nanos(ns).to_rfc3339());
        self.node(
            Some(parent),
            "event",
            &title,
            relation,
            json!({
                "time_utc":time,"severity":record["severity"],"source":record["source_id"],
                "message":sample,"resource":record["resource"],"import_id":record["import_id"],
                "input_position":record["input_position"],"event_id":record["event_id"]
            }),
        )
    }
    fn evidence(
        &mut self,
        tx: &Transaction<'_>,
        parent: usize,
        ids: Vec<String>,
        grouped_launchd_families: &HashSet<&'static str>,
    ) -> Result<()> {
        for id in ids {
            let record = crate::analysis::event_record(tx, &id)?;
            let event = self.event(parent, &record, "supporting record");
            let batch = record["import_id"].as_i64().unwrap_or(0);
            let position = record["input_position"].as_i64().unwrap_or(0);
            let mut statement = tx.prepare(
                "SELECT id FROM events WHERE batch=?1 AND position BETWEEN ?2 AND ?3 AND id<>?4
                 ORDER BY position LIMIT 2",
            )?;
            let neighbours = statement
                .query_map(
                    params![
                        batch,
                        position.saturating_sub(1),
                        position.saturating_add(1),
                        id
                    ],
                    |r| r.get::<_, String>(0),
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for neighbour in neighbours {
                let other = crate::analysis::event_record(tx, &neighbour)?;
                if is_grouped_launchd_message(
                    other["source_id"].as_str().unwrap_or(""),
                    &other,
                    grouped_launchd_families,
                ) {
                    continue;
                }
                let shared_trace = record["trace_id"]
                    .as_str()
                    .zip(other["trace_id"].as_str())
                    .is_some_and(|(a, b)| a == b);
                let shared_process = crate::context::same_process_identity(tx, &record, &other)?;
                let relation = if shared_trace {
                    "shared trace · causation unknown"
                } else if shared_process {
                    "shared process instance · causation unknown"
                } else {
                    "nearby in export · causation unknown"
                };
                self.event(event, &other, relation);
            }
        }
        Ok(())
    }
    fn process_branch(&mut self, parent: usize, report: &Value) {
        let records = report["records"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        if records.is_empty() {
            self.node(Some(parent),"process","Process identity unavailable","structured evidence unavailable",
                json!({"assessment":"Unknown","reason":"No structured PID was available in the finding evidence, or no matching records were found.",
                    "note":"A PID mentioned in message text does not establish an actor or target."}));
            return;
        }
        let mut groups = BTreeMap::<String, usize>::new();
        for (index, entry) in records.iter().take(12).enumerate() {
            let record = &entry["record"];
            let group = entry["identity_group"].as_u64();
            // Unresolved records must never be joined merely because PIDs match.
            let key = group
                .map(|g| format!("group-{g}"))
                .unwrap_or_else(|| format!("record-{index}"));
            let node = *groups.entry(key).or_insert_with(|| {
                let pid = record["facts"]["pid"].as_u64();
                let title = match (pid,group) {
                    (Some(pid),Some(group)) => format!("PID {pid} · identity {group}"),
                    (Some(pid),None) => format!("PID {pid} · unresolved"),
                    _ => "Unresolved process".to_owned(),
                };
                self.node(Some(parent),"process",&title,"candidate process evidence",json!({
                    "pid":pid,"identity_status":entry["identity_status"],"source":report["source"],
                    "host":record["resource"]["host"],"process":record["resource"]["process"],
                    "process_instance":record["resource"]["process_instance"],
                    "note":"Candidate only. The recorded process may be the reporter. Actor and target remain unconfirmed."
                }))
            });
            self.event(node, record, "record with candidate PID");
        }
    }
    fn finish(self, title: &str) -> Value {
        json!({"schema_version":1,"title":title,"nodes":self.nodes,
            "note":"Analysis graphs show up to 10 finding and 10 observation groups, with up to two sample records per group. Finding graphs show up to six evidence records. Nearby records share adjacent input positions. Shared identifiers and proximity do not establish causation."})
    }
}

impl Store {
    /// Build a bounded, offline graph from a saved analysis or finding.
    pub fn investigation_graph(
        &mut self,
        analysis: Option<i64>,
        finding: Option<&str>,
    ) -> Result<Value> {
        if analysis.is_some() == finding.is_some() {
            return Err(Error::Invalid("provide one analysis ID or finding ID"));
        }
        let rollup = analysis.map(|id| self.finding_rollup(id)).transpose()?;
        let process = finding
            .map(|id| self.process_activity(Some(id), None, None, None))
            .transpose()?;
        let tx = self.connection.transaction()?;
        let mut graph = Graph { nodes: Vec::new() };
        if let Some(id) = finding {
            crate::check_finding_id(id)?;
            let report: String = tx
                .query_row("SELECT report FROM findings WHERE id=?1", [id], |r| {
                    r.get(0)
                })
                .optional()?
                .ok_or(Error::Invalid(
                    "unknown finding ID; check the selected --db",
                ))?;
            let report: Value = serde_json::from_str(&report)?;
            let title = report["title"].as_str().unwrap_or("Finding");
            let root = graph.node(None,"finding",title,"",json!({
                "finding_id":id,"source":report["source_id"],"detectors":report["detectors"],
                "assessment":crate::assessment_class(&report),"investigation_priority":report["investigation_priority"],
                "uncertainties":report["uncertainties"]
            }));
            let mut statement = tx.prepare(
                "SELECT v.event FROM evidence v JOIN events e ON e.id=v.event WHERE v.finding=?1
                 ORDER BY CASE v.kind WHEN 'analysis' THEN 0 ELSE 1 END,e.origin_ns LIMIT 6",
            )?;
            let ids = statement
                .query_map([id], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            if let Some(first) = ids.first() {
                let record = crate::analysis::event_record(&tx, first)?;
                if let Some(sample) = record["redacted_sample"].as_str() {
                    graph.nodes[root]["title"] = json!(sample.chars().take(90).collect::<String>());
                }
            }
            graph.evidence(&tx, root, ids, &HashSet::new())?;
            if let Some(process) = process.as_ref() {
                graph.process_branch(root, process);
            }
            Ok(graph.finish("Finding evidence graph"))
        } else {
            let id = analysis.unwrap();
            let (start, end, cutoff, report): (i64, i64, i64, String) = tx.query_row(
                "SELECT start_ns,end_ns,cutoff,report FROM analyses WHERE id=?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?;
            let metadata: Value = serde_json::from_str(&report)?;
            let root = graph.node(
                None,
                "analysis",
                &format!("Analysis #{id}"),
                "",
                json!({
                    "window_start_utc":chrono::DateTime::from_timestamp_nanos(start).to_rfc3339(),
                    "window_end_utc":chrono::DateTime::from_timestamp_nanos(end).to_rfc3339(),
                    "events":metadata["analysis_event_count"],"baseline":metadata["baseline_id"],
                    "scope":metadata["source_filter"]
                }),
            );
            let mut sources = BTreeMap::<String, usize>::new();
            let rollup = rollup.unwrap();
            for (section, kind) in [("findings", "finding"), ("observations", "observation")] {
                if let Some(groups) = rollup[section].as_array() {
                    for group in groups {
                        let source = group["source_id"].as_str().unwrap_or("unknown");
                        let source_node = *sources.entry(source.to_owned()).or_insert_with(|| {
                            graph.node(
                                Some(root),
                                "source",
                                source,
                                "source in analysis",
                                json!({"source":source}),
                            )
                        });
                        let sample = group["sample"].as_str().unwrap_or("");
                        let title: String = sample.chars().take(90).collect();
                        let title = if title.is_empty() {
                            group["title"].as_str().unwrap_or(kind).to_owned()
                        } else {
                            title
                        };
                        let pattern = graph.node(
                            Some(source_node),
                            kind,
                            &title,
                            "group in analysis",
                            group.clone(),
                        );
                        let ids = if let Some(finding_id) = group["id"].as_str() {
                            let mut statement = tx.prepare(
                                "SELECT v.event FROM evidence v JOIN events e ON e.id=v.event WHERE v.finding=?1
                                 ORDER BY CASE v.kind WHEN 'analysis' THEN 0 ELSE 1 END,e.origin_ns LIMIT 2"
                            )?;
                            statement
                                .query_map([finding_id], |r| r.get::<_, String>(0))?
                                .collect::<rusqlite::Result<Vec<_>>>()?
                        } else if !sample.is_empty() {
                            let mut statement = tx.prepare(
                                "SELECT id FROM events WHERE source=?1 AND sample=?2 AND origin_ns>=?3
                                 AND origin_ns<?4 AND batch<=?5 ORDER BY origin_ns LIMIT 2"
                            )?;
                            statement
                                .query_map(params![source, sample, start, end, cutoff], |r| {
                                    r.get::<_, String>(0)
                                })?
                                .collect::<rusqlite::Result<Vec<_>>>()?
                        } else {
                            Vec::new()
                        };
                        graph.evidence(&tx, pattern, ids, &HashSet::new())?;
                    }
                }
            }
            Ok(graph.finish("Analysis graph"))
        }
    }
}

impl Store {
    /// Bounded source view, ordered by supplied severity then most recent time.
    pub fn source_graph(&mut self, source: &str, offset: usize) -> Result<Value> {
        if source.is_empty() || source.len() > 128 || offset > i64::MAX as usize {
            return Err(Error::Invalid("invalid source or offset"));
        }
        let tx = self.connection.transaction()?;
        let count: i64 = tx.query_row(
            "SELECT count(*) FROM events WHERE source=?1",
            [source],
            |r| r.get(0),
        )?;
        if count == 0 {
            return Err(Error::Invalid("source has no stored records"));
        }
        let mut graph = Graph { nodes: Vec::new() };
        let root = graph.node(None, "source", source, "", json!({
            "source":source,"events":count,"offset":offset,"page_size":100,
            "note":"Records are ordered by supplied severity, then newest first. Colours indicate attention, not confirmed incidents."
        }));
        let mut stmt = tx.prepare(
            "SELECT id FROM events WHERE source=?1 ORDER BY
             CASE severity WHEN 'critical' THEN 0 WHEN 'error' THEN 1 WHEN 'warning' THEN 2 ELSE 3 END,
             origin_ns DESC,id LIMIT 100 OFFSET ?2"
        )?;
        let ids = stmt
            .query_map(params![source, offset as i64], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for id in ids {
            let record = crate::analysis::event_record(&tx, &id)?;
            graph.event(root, &record, "record from source");
        }
        Ok(graph.finish("Source log graph"))
    }
}

impl Store {
    /// Overview of saved findings and observations, with bounded evidence per item.
    pub fn overview_graph(&mut self, offset: usize) -> Result<Value> {
        if offset > i64::MAX as usize {
            return Err(Error::Invalid("invalid overview offset"));
        }
        let tx = self.connection.transaction()?;
        let count: i64 = tx.query_row("SELECT count(*) FROM findings", [], |r| r.get(0))?;
        let mut graph = Graph { nodes: Vec::new() };
        let root = graph.node(None, "overview", "System overview", "", json!({
            "events":count, "offset":offset, "page_size":30,
            "note":"Sources contain saved findings and observations. The same activity may appear in more than one analysis. Offset applies within each source."
        }));
        // Saved assessments include comparative findings and severity observations.
        // Keep the distinction in the view while retaining sources with either.
        let mut finding_sources = HashSet::new();
        let mut comparative_sources = HashSet::new();
        let mut flagged_events = HashSet::new();
        let mut comparative_events = HashSet::new();
        let mut saved = tx.prepare("SELECT id,report FROM findings")?;
        let rows = saved
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut evidence_ids =
            tx.prepare("SELECT event FROM evidence WHERE finding=?1 AND kind='analysis'")?;
        for (id, raw) in rows {
            let report: Value = serde_json::from_str(&raw)?;
            let Some(source) = report["source_id"].as_str() else {
                continue;
            };
            finding_sources.insert(source.to_owned());
            let comparative = crate::assessment_class(&report) == "finding";
            if comparative {
                comparative_sources.insert(source.to_owned());
            }
            for event in evidence_ids.query_map([id], |r| r.get::<_, String>(0))? {
                let event = event?;
                if comparative {
                    comparative_events.insert(event.clone());
                }
                flagged_events.insert(event);
            }
        }
        // Raw logs are an inventory of stored observations, not an inventory of
        // detector output. A source with records remains browsable even when no
        // analysis has produced a saved assessment for it.
        let mut sources = Vec::new();
        let mut source_stmt = tx.prepare(
            "SELECT s.id FROM sources s WHERE EXISTS(SELECT 1 FROM events e WHERE e.source=s.id)
             ORDER BY s.id LIMIT 100",
        )?;
        for source in source_stmt.query_map([], |r| r.get::<_, String>(0))? {
            sources.push(source?);
        }
        let raw = graph.node(
            Some(root),
            "raw_logs",
            "Raw logs",
            "stored sources",
            json!({
                "note":"Browse original stored sources, findings and records."
            }),
        );
        let applications = graph.node(Some(root), "applications", "Applications", "inferred application context", json!({
            "note":"Application grouping uses application bundle paths and component names in messages. It does not establish process ownership."
        }));
        // Other sources may supply bundle-name hints without being displayed.
        let mut catalog_sources = sources.clone();
        let mut catalog_stmt = tx.prepare("SELECT id FROM sources ORDER BY id LIMIT 100")?;
        for source in catalog_stmt.query_map([], |r| r.get::<_, String>(0))? {
            let source = source?;
            if !catalog_sources.contains(&source) {
                catalog_sources.push(source);
            }
        }
        graph.application_branches(
            &tx,
            applications,
            &catalog_sources,
            &flagged_events,
            &comparative_events,
        )?;
        // Embed bounded additional pages for the offline viewer.
        let cache_per_source = ((3000 / sources.len().max(1) / 30) * 30).clamp(30, 300);
        for source in sources {
            let source_count: i64 = tx.query_row(
                "SELECT count(*) FROM findings WHERE json_extract(report, '$.source_id')=?1",
                [&source],
                |r| r.get(0),
            )?;
            let event_count: i64 = tx.query_row(
                "SELECT count(*) FROM events WHERE source=?1",
                [&source],
                |r| r.get(0),
            )?;
            let source_node = graph.node(
                Some(raw),
                "source",
                &source,
                "collected log source",
                json!({"source":source,"saved_records":source_count,"event_count":event_count,"offset":offset,"overview_source":true,
                    "visibility":if comparative_sources.contains(&source) {"has_findings"}
                        else if finding_sources.contains(&source) {"has_observations"} else {"has_records"},
                    "note":"Expand to browse saved findings, observations and recent log records."}),
            );
            let mut stmt = tx.prepare(
                "SELECT id, analysis, report FROM findings WHERE json_extract(report, '$.source_id')=?2
                 ORDER BY priority DESC, analysis DESC, sort_key, id LIMIT ?3 OFFSET ?1"
            )?;
            let rows = stmt
                .query_map(
                    params![offset as i64, source, cache_per_source as i64],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, String>(2)?,
                        ))
                    },
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let launchd_families =
                add_launchd_message_families(&mut graph, &tx, source_node, &source)?;
            let repeated_templates =
                add_repeated_observation_templates(&mut graph, &tx, source_node, &source, &rows)?;
            for (id, analysis, raw) in rows {
                let report: Value = serde_json::from_str(&raw)?;
                let kind = crate::assessment_class(&report);
                if kind == "observation" {
                    let mut evidence = tx.prepare(
                        "SELECT e.id,e.template,e.sample FROM evidence v JOIN events e ON e.id=v.event
                         WHERE v.finding=?1 AND v.kind='analysis'
                         ORDER BY event LIMIT 300",
                    )?;
                    let ids = evidence
                        .query_map([&id], |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, String>(2)?,
                            ))
                        })?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    let all_grouped = !ids.is_empty()
                        && ids.iter().all(|(_, template, sample)| {
                            repeated_templates.contains(template)
                                || is_grouped_launchd_sample(&source, sample, &launchd_families)
                        });
                    if all_grouped {
                        continue;
                    }
                }
                let mut evidence = tx.prepare(
                    "SELECT v.event FROM evidence v JOIN events e ON e.id=v.event WHERE v.finding=?1
                     ORDER BY CASE v.kind WHEN 'analysis' THEN 0 ELSE 1 END,e.origin_ns LIMIT 2",
                )?;
                let ids = evidence
                    .query_map([&id], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                let sample = ids
                    .first()
                    .map(|id| crate::analysis::event_record(&tx, id))
                    .transpose()?;
                let title = sample
                    .as_ref()
                    .and_then(|r| r["redacted_sample"].as_str())
                    .or_else(|| report["title"].as_str())
                    .unwrap_or("Finding");
                let title: String = title.chars().take(90).collect();
                let evidence_level: Option<String> = tx.query_row(
                    "SELECT e.severity FROM evidence v JOIN events e ON e.id=v.event
                     WHERE v.finding=?1 AND v.kind='analysis'
                     ORDER BY CASE e.severity WHEN 'critical' THEN 0 WHEN 'error' THEN 1
                     WHEN 'warning' THEN 2 WHEN 'info' THEN 3 WHEN 'debug' THEN 4 ELSE 5 END LIMIT 1",
                    [&id], |r| r.get(0)
                ).optional()?;
                let node = graph.node(Some(source_node), kind, &title, "saved analysis record", json!({
                    "finding_id":id,"analysis_id":analysis,"source":report["source_id"],
                    "detectors":report["detectors"],"assessment":kind,
                    "severity":evidence_level,"severity_basis":"Highest level among saved analysis evidence",
                    "evidence_count":report["evidence_count"],"investigation_priority":report["investigation_priority"],
                    "uncertainties":report["uncertainties"]
                }));
                graph.evidence(&tx, node, ids, &launchd_families)?;
            }
            if event_count > 0 {
                let logs = graph.node(Some(source_node), "records", "Recent log records",
                    "stored events", json!({"source":source,"event_count":event_count,
                        "note":"Up to 30 most recent records are shown. Use graph --source SOURCE to browse more."}));
                let mut events = tx.prepare(
                    "SELECT id FROM events WHERE source=?1 ORDER BY origin_ns DESC,id LIMIT 30",
                )?;
                let ids = events
                    .query_map([&source], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                let mut story = Vec::new();
                let mut questions = Vec::<&str>::new();
                let mut templates = HashSet::new();
                for id in ids {
                    let record = crate::analysis::event_record(&tx, &id)?;
                    if is_grouped_launchd_message(&source, &record, &launchd_families) {
                        continue;
                    }
                    let event = graph.event(logs, &record, "record from source");
                    if story.len() < 4
                        && templates.insert(record["template_id"].as_str().unwrap_or("").to_owned())
                    {
                        let component = crate::activity::component(&record);
                        let stage = crate::activity::stage(&record);
                        for question in questions_for(stage) {
                            if !questions.contains(&question) {
                                questions.push(question);
                            }
                        }
                        let text = match (component, stage) {
                            (Some(c), Some(s)) => format!("{c} reported {}", s.replace('_', " ")),
                            (_, Some(s)) => format!("Log reports {}", s.replace('_', " ")),
                            _ => record["redacted_sample"]
                                .as_str()
                                .unwrap_or("Log record")
                                .chars()
                                .take(90)
                                .collect(),
                        };
                        story.push(json!({"text":text,"node_id":event}));
                    }
                }
                graph.nodes[source_node]["details"]["story"] = json!(story);
                graph.nodes[source_node]["details"]["unknowns"] = json!(questions);
            }
        }
        Ok(graph.finish("Investigation overview"))
    }
}

impl Store {
    /// Show recent source records with explicitly qualified cross-source context.
    pub fn activity_graph(
        &mut self,
        source: &str,
        offset: usize,
        include_nearby: bool,
    ) -> Result<Value> {
        let report = self.activity_context_with_nearby(source, offset, include_nearby)?;
        let mut graph = Graph { nodes: Vec::new() };
        let root = graph.node(
            None,
            "source",
            source,
            "",
            json!({
                "source":source,"offset":offset,"note":report["note"],
                "next_offset":offset.saturating_add(10)
            }),
        );
        for activity in report["activities"].as_array().into_iter().flatten() {
            let anchor = &activity["anchor"];
            let component = activity["component_hint"]
                .as_str()
                .unwrap_or("Source activity");
            let stage = activity["stage_hint"]
                .as_str()
                .unwrap_or("record")
                .replace('_', " ");
            let group = graph.node(Some(root), "activity", &format!("{component} · {stage}"),
                "activity around source record", json!({
                    "component_hint":activity["component_hint"],"stage_hint":activity["stage_hint"],
                    "source":source,"reason":"The message supplies the component and stage hints when available.",
                    "note":report["note"],"unknowns":["Initiating request","Purpose","Outcome unless explicitly recorded"]
                }));
            let mut records = vec![(anchor, "anchor record", activity["stage_hint"].as_str())];
            let mut app_context = Vec::new();
            for related in activity["related"].as_array().into_iter().flatten() {
                match related["relationship_class"].as_str() {
                    Some("shared_identifier") => {
                        let label = if related["relationship"] == "shared_trace" {
                            "shared trace · causation unknown"
                        } else {
                            "shared process instance · causation unknown"
                        };
                        records.push((&related["record"], label, related["stage_hint"].as_str()));
                    }
                    _ => app_context.push(&related["record"]),
                }
            }
            records.sort_by_key(|(record, _, _)| record["origin_unix_ns"].as_i64().unwrap_or(0));
            for (record, relation, stage) in records {
                let event = graph.event(group, record, relation);
                graph.nodes[event]["details"]["stage_hint"] = json!(stage);
                graph.nodes[event]["details"]["relationship_basis"] = json!(relation);
            }
            if !app_context.is_empty() {
                let branch = graph.node(Some(group), "context",
                    &format!("Possible application context ({})", app_context.len()),
                    "matching text and time only", json!({
                        "note":"These records mention similar application text near the anchor time. They are not steps in the anchor operation."
                    }));
                app_context.sort_by_key(|r| r["origin_unix_ns"].as_i64().unwrap_or(0));
                for record in app_context {
                    let event =
                        graph.event(branch, record, "text and time only · relationship unproven");
                    graph.nodes[event]["details"]["relationship_basis"] =
                        json!("Text and time only");
                }
            }
            let mut nearby: Vec<_> = activity["nearby_unassociated"]
                .as_array()
                .into_iter()
                .flatten()
                .collect();
            if !nearby.is_empty() {
                let branch = graph.node(Some(group), "context",
                    &format!("Other nearby records ({})", nearby.len()), "time only",
                    json!({"note":"No shared identifier or application text was found. These records may be unrelated."}));
                nearby.sort_by_key(|r| r["record"]["origin_unix_ns"].as_i64().unwrap_or(0));
                for item in nearby {
                    graph.event(branch, &item["record"], "nearby in time only");
                }
            }
        }
        Ok(graph.finish("Activity context graph"))
    }
}

fn is_grouped_launchd_sample(
    source: &str,
    sample: &str,
    grouped_families: &HashSet<&'static str>,
) -> bool {
    source == "system-launchd"
        && grouped_families
            .iter()
            .any(|phrase| sample.to_ascii_lowercase().contains(phrase))
}

fn is_grouped_launchd_message(
    source: &str,
    record: &Value,
    grouped_families: &HashSet<&'static str>,
) -> bool {
    record["redacted_sample"]
        .as_str()
        .is_some_and(|sample| is_grouped_launchd_sample(source, sample, grouped_families))
}

fn add_repeated_observation_templates(
    graph: &mut Graph,
    tx: &Transaction<'_>,
    parent: usize,
    source: &str,
    rows: &[(String, i64, String)],
) -> Result<HashSet<String>> {
    let mut templates = HashMap::<String, HashSet<String>>::new();
    for (finding, _, raw) in rows {
        let report: Value = serde_json::from_str(raw)?;
        if crate::assessment_class(&report) != "observation" {
            continue;
        }
        let mut stmt = tx.prepare(
            "SELECT e.id,e.template FROM evidence v JOIN events e ON e.id=v.event
             WHERE v.finding=?1 AND v.kind='analysis' AND e.source=?2",
        )?;
        for row in stmt.query_map(params![finding, source], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })? {
            let (event, template) = row?;
            templates.entry(template).or_default().insert(event);
        }
    }
    let mut grouped = HashSet::new();
    for (template, observation_events) in templates {
        if observation_events.len() < 2 {
            continue;
        }
        let representative = observation_events.iter().next().unwrap();
        let sample: String = tx.query_row(
            "SELECT sample FROM events WHERE id=?1",
            [representative],
            |r| r.get(0),
        )?;
        if source == "system-launchd"
            && LAUNCHD_MESSAGE_FAMILIES
                .iter()
                .any(|(phrase, _)| sample.to_ascii_lowercase().contains(phrase))
        {
            continue;
        }
        let count: i64 = tx.query_row(
            "SELECT count(*) FROM events WHERE source=?1 AND template=?2",
            params![source, template],
            |r| r.get(0),
        )?;
        let mut stmt = tx.prepare(
            "SELECT id FROM events WHERE source=?1 AND template=?2
             ORDER BY origin_ns DESC,id LIMIT 300",
        )?;
        let ids = stmt
            .query_map(params![source, template], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let title: String = sample.chars().take(90).collect();
        let group = graph.node(
            Some(parent),
            "message_group",
            &title,
            &format!("repeated observation message · {count} records"),
            json!({"count":count,"saved_assessments":observation_events.len(),
                "heuristic":"same source and normalized message template",
                "note":"Repeated saved observations with the same message template are grouped here. Each event is shown as its own child node."}),
        );
        for id in ids {
            let record = crate::analysis::event_record(tx, &id)?;
            graph.event(group, &record, "event in repeated observation template");
        }
        grouped.insert(template);
    }
    Ok(grouped)
}

fn add_launchd_message_families(
    graph: &mut Graph,
    tx: &Transaction<'_>,
    parent: usize,
    source: &str,
) -> Result<HashSet<&'static str>> {
    let mut grouped = HashSet::new();
    if source != "system-launchd" {
        return Ok(grouped);
    }
    for (phrase, title) in LAUNCHD_MESSAGE_FAMILIES {
        let count: i64 = tx.query_row(
            "SELECT count(*) FROM events WHERE source=?1 AND instr(lower(sample),?2)>0",
            params![source, phrase],
            |r| r.get(0),
        )?;
        if count <= 1 {
            continue;
        }
        grouped.insert(phrase);
        let saved_assessments: i64 = tx.query_row(
            "SELECT count(DISTINCT v.finding) FROM evidence v JOIN events e ON e.id=v.event
             JOIN findings f ON f.id=v.finding
             WHERE json_extract(f.report,'$.source_id')=?1 AND e.source=?1
               AND instr(lower(e.sample),?2)>0",
            params![source, phrase],
            |r| r.get(0),
        )?;
        let mut severity_counts = serde_json::Map::new();
        let mut levels = tx.prepare(
            "SELECT severity,count(*) FROM events WHERE source=?1 AND instr(lower(sample),?2)>0
             GROUP BY severity ORDER BY severity",
        )?;
        for row in levels.query_map(params![source, phrase], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })? {
            let (severity, count) = row?;
            severity_counts.insert(severity, json!(count));
        }
        let mut stmt = tx.prepare(
            "SELECT id FROM events WHERE source=?1 AND instr(lower(sample),?2)>0
             ORDER BY origin_ns DESC,id LIMIT 300",
        )?;
        let ids = stmt
            .query_map(params![source, phrase], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let displayed = ids.len() as i64;
        let family = graph.node(
            Some(parent),
            "message_group",
            title,
            &format!("repeated launchd message phrase · {count} records"),
            json!({"count":count,"shown_count":displayed,"omitted_count":count.saturating_sub(displayed),
                "saved_assessments":saved_assessments,"severity_counts":severity_counts,
                "heuristic":format!("case-insensitive fixed phrase: {phrase}"),
                "note":if displayed==count {"Grouped by message text. Every matching event is shown as its own child node."}
                    else {"Grouped by message text. Showing up to 300 matching events; the source graph provides paginated raw records."}}),
        );
        for id in ids {
            let record = crate::analysis::event_record(tx, &id)?;
            graph.event(family, &record, "event in message family");
        }
    }
    Ok(grouped)
}

static APP_BUNDLE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)/Applications/([A-Za-z0-9 _.-]{2,64})\.app/").unwrap());

fn app_key(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// Collector-generated user source IDs preserve the log filename stem before
/// a 16-hex path suffix. Treat that name as a weak application hint only.
fn user_log_name_hint(source: &str) -> Option<String> {
    let generated = source.strip_prefix("user-")?;
    let (stem, suffix) = generated.rsplit_once('-')?;
    if suffix.len() != 16 || !suffix.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut words: Vec<&str> = stem
        .split(['-', '_'])
        .filter(|word| !word.is_empty())
        .collect();
    if words.len() >= 5 {
        let uuid = &words[words.len() - 5..];
        if [8, 4, 4, 4].iter().zip(uuid).all(|(size, word)| {
            word.len() == *size && word.bytes().all(|byte| byte.is_ascii_hexdigit())
        }) && (4..=12).contains(&uuid[4].len())
            && uuid[4].bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            words.truncate(words.len() - 5);
        }
    }
    if words.is_empty() {
        return None;
    }
    Some(
        words
            .into_iter()
            .map(|word| match word.to_ascii_lowercase().as_str() {
                "ai" => "AI".to_owned(),
                "ssh" => "SSH".to_owned(),
                _ => {
                    let mut chars = word.chars();
                    chars
                        .next()
                        .map(|first| first.to_uppercase().chain(chars).collect())
                        .unwrap_or_default()
                }
            })
            .collect::<Vec<_>>()
            .join(" "),
    )
}

#[cfg(test)]
mod tests {
    use super::user_log_name_hint;

    #[test]
    fn generated_user_source_hints_strip_uuid_like_filename_suffixes() {
        assert_eq!(
            user_log_name_hint("user-codex-desktop-7126f393-8233-4a5c-8149-2ba9-703cf562b3b0a543"),
            Some("Codex Desktop".into())
        );
        assert_eq!(
            user_log_name_hint("user-claude-ai-web-c01532c0bfc2168c"),
            Some("Claude AI Web".into())
        );
        assert_eq!(user_log_name_hint("user-custom-log"), None);
    }
}

impl Graph {
    fn application_branches(
        &mut self,
        tx: &Transaction<'_>,
        parent: usize,
        sources: &[String],
        flagged_events: &HashSet<String>,
        comparative_events: &HashSet<String>,
    ) -> Result<()> {
        // Bound discovery to recent samples; do not claim exhaustive app attribution.
        let mut samples = Vec::new();
        let mut stmt = tx.prepare("SELECT id,sample,origin_ns FROM events WHERE source=?1 ORDER BY origin_ns DESC,id LIMIT 200")?;
        let mut catalog = BTreeMap::<String, String>::new();
        let mut source_hints = HashMap::<String, String>::new();
        for source in sources {
            if let Some(name) = user_log_name_hint(source) {
                let key = app_key(&name);
                if !key.is_empty() {
                    catalog.entry(key.clone()).or_insert(name);
                    source_hints.insert(source.clone(), key);
                }
            }
            let rows = stmt
                .query_map([source], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for (id, sample, time) in rows {
                for cap in APP_BUNDLE.captures_iter(&sample) {
                    let name = cap[1].to_owned();
                    let key = app_key(&name);
                    if key.len() >= 4 {
                        catalog.entry(key).or_insert(name);
                    }
                }
                samples.push((source.clone(), id, sample, time));
            }
        }
        let mut groups = BTreeMap::<String, BTreeMap<(String, String), Vec<(i64, String)>>>::new();
        for (source, id, sample, time) in samples {
            let direct: std::collections::BTreeSet<_> = APP_BUNDLE
                .captures_iter(&sample)
                .map(|cap| app_key(&cap[1]))
                .filter(|k| catalog.contains_key(k))
                .collect();
            let record = json!({"redacted_sample":sample});
            let component = crate::activity::component(&record);
            let mut matches: std::collections::BTreeSet<String> = if !direct.is_empty() {
                direct
            } else {
                component
                    .as_deref()
                    .map(app_key)
                    .map(|c| {
                        catalog
                            .keys()
                            .filter(|k| c.starts_with(k.as_str()))
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default()
            };
            if matches.is_empty() {
                if let Some(key) = source_hints.get(&source) {
                    matches.insert(key.clone());
                }
            }
            if matches.len() != 1 {
                continue;
            }
            let app = matches.into_iter().next().unwrap();
            let lower = sample.to_ascii_lowercase();
            let stage = if lower.contains("loaded ") && lower.contains("fonts from /applications/")
            {
                "local font loading"
            } else {
                crate::activity::stage(&record).unwrap_or("recorded activity")
            }
            .to_owned();
            let component = component.unwrap_or_else(|| {
                if stage == "local font loading" {
                    "Local fonts".into()
                } else {
                    "Application messages".into()
                }
            });
            groups
                .entry(app)
                .or_default()
                .entry((component, stage))
                .or_default()
                .push((time, id));
        }
        if groups.is_empty() {
            self.nodes[parent]["details"]["note"] = json!(
                "No application hints were identified in the sampled records. Raw logs remain available."
            );
        }
        let mut attention = None;
        let mut observations = None;
        let mut shown = 0;
        for (key, components) in groups {
            if shown == 30 {
                break;
            }
            let has_observation = components
                .values()
                .flatten()
                .any(|(_, id)| flagged_events.contains(id));
            shown += 1;
            let comparative = components
                .values()
                .flatten()
                .any(|(_, id)| comparative_events.contains(id));
            let group = if comparative {
                *attention.get_or_insert_with(|| self.node(Some(parent), "application_group",
                    "Needs attention", "linked comparative findings", json!({"default_open":true,"note":"Sampled records support a saved comparative finding."})))
            } else if has_observation {
                *observations.get_or_insert_with(|| self.node(Some(parent), "application_group",
                    "Observed activity", "linked severity observations", json!({"default_open":true,"note":"Sampled records link to saved observations. Unusualness is unconfirmed."})))
            } else {
                *observations.get_or_insert_with(|| self.node(Some(parent), "application_group",
                    "Observed activity", "message-derived activity", json!({"default_open":true,"note":"Sampled records contain application hints. Stage and component labels are inferred from message text."})))
            };
            let name = &catalog[&key];
            let app = self.node(Some(group), "application", name, "inferred from message or source-name hints", json!({
                "application":name, "note":"Grouping uses bundle paths, component prefixes, or a generated user log filename in recent records. These are application hints, not verified process ownership or causation."
            }));
            let mut components: Vec<_> = components.into_iter().collect();
            for (_, events) in &mut components {
                events.sort_by(|a, b| b.cmp(a));
            }
            components.sort_by_key(|(_, events)| std::cmp::Reverse(events[0].0));
            let mut story = Vec::new();
            for ((component, stage), events) in components.into_iter().take(12) {
                let label = format!("{component} · {}", stage.replace('_', " "));
                let node = self.node(Some(app), "component", &label, "message-derived component and stage", json!({
                    "component_hint":component,"stage_hint":stage,"sample_count":events.len(),
                    "unknowns":questions_for(Some(stage.as_str())),
                    "note":"Stage and component are message hints. Records do not establish a causal sequence."
                }));
                if story.len() < 6 {
                    let text = if stage == "recorded activity" {
                        format!("{component} logged activity")
                    } else {
                        format!("{component} reported {}", stage.replace('_', " "))
                    };
                    story.push(json!({"text":text,"node_id":node}));
                }
                for (_, id) in events.into_iter().take(3).rev() {
                    let record = crate::analysis::event_record(tx, &id)?;
                    self.event(node, &record, "supporting log record");
                }
            }
            self.nodes[app]["details"]["story"] = json!(story);
        }
        if shown == 0 {
            self.nodes[parent]["details"]["note"] = json!(
                "No application hints were identified in the sampled records. Raw logs remain available."
            );
        }
        Ok(())
    }
}

// Investigation prompts are questions to check, never claims of missing actions.
fn questions_for(stage: Option<&str>) -> Vec<&'static str> {
    match stage {
        Some("initialization") => vec![
            "What triggered initialization?",
            "Was a subsequent operation recorded?",
        ],
        Some("connection_attempt") => vec![
            "Which destination was requested?",
            "Was the connection established?",
        ],
        Some("authentication") => vec![
            "Which identity was used?",
            "What was the authentication outcome?",
        ],
        Some("connection_established") => vec![
            "Which endpoint was contacted?",
            "Was the connection later closed?",
        ],
        Some("closure") => vec!["What caused the connection to close?"],
        _ => Vec::new(),
    }
}
