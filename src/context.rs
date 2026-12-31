use crate::{Error, Result, Store};
use regex::Regex;
use rusqlite::{OptionalExtension, Transaction, params};
use serde_json::{Value, json};
use std::sync::LazyLock;

static SERVICE_HINT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\((system|gui/[0-9]+)/([^\s\[\]]+) \[([0-9]+)\]\)").unwrap());

// Process instance identifiers are only meaningful within a known host.
fn process_identity(transaction: &Transaction<'_>, id: &str) -> Result<Option<(String, String)>> {
    let identity: String = transaction.query_row(
        "SELECT resource_identity FROM events WHERE id=?1",
        [id],
        |row| row.get(0),
    )?;
    let identity: Value = serde_json::from_str(&identity)?;
    Ok(identity["host"]
        .as_str()
        .zip(identity["process_instance"].as_str())
        .map(|(host, instance)| (host.to_owned(), instance.to_owned())))
}

pub(crate) fn same_process_identity(
    transaction: &Transaction<'_>,
    first: &Value,
    second: &Value,
) -> Result<bool> {
    let Some((first_id, second_id)) = first["event_id"].as_str().zip(second["event_id"].as_str())
    else {
        return Ok(false);
    };
    let first_identity = process_identity(transaction, first_id)?;
    let conflicting_pids = first["facts"]["pid"]
        .as_u64()
        .zip(second["facts"]["pid"].as_u64())
        .is_some_and(|(a, b)| a != b);
    Ok(!conflicting_pids
        && first_identity.is_some()
        && first_identity == process_identity(transaction, second_id)?)
}

fn message_hint(record: &Value) -> Option<Value> {
    let sample = record["redacted_sample"].as_str()?;
    let captures = SERVICE_HINT.captures(sample)?;
    Some(
        json!({"service_mentioned": &captures[2], "pid_mentioned": &captures[3],
        "basis":"message prefix; attribution is unverified"}),
    )
}

pub(crate) fn context(transaction: &Transaction<'_>, id: &str) -> Result<Value> {
    crate::check_finding_id(id)?;
    let (analysis, report, start, end, cutoff): (i64, String, i64, i64, i64) = transaction
        .query_row(
            "SELECT f.analysis,f.report,a.start_ns,a.end_ns,a.cutoff
         FROM findings f JOIN analyses a ON a.id=f.analysis WHERE f.id=?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?
        .ok_or(Error::Invalid(
            "unknown finding ID; check the selected --db",
        ))?;
    let finding: Value = serde_json::from_str(&report)?;
    let source = finding["source_id"]
        .as_str()
        .ok_or(Error::Failed("finding source unavailable"))?;
    let mut statement = transaction.prepare(
        "SELECT count(*),min(e.origin_ns),max(e.origin_ns) FROM events e
         WHERE e.source=?1 AND e.origin_ns>=?2 AND e.origin_ns<?3 AND e.batch<=?4
         AND e.template IN (SELECT x.template FROM evidence v JOIN events x ON x.id=v.event
           WHERE v.finding=?5)",
    )?;
    let (matches, first, last): (i64, Option<i64>, Option<i64>) = statement
        .query_row(params![source, start, end, cutoff, id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?;
    let mut statement = transaction.prepare(
        "SELECT (e.origin_ns / 3600000000000) * 3600000000000,count(*) FROM events e
         WHERE e.source=?1 AND e.origin_ns>=?2 AND e.origin_ns<?3 AND e.batch<=?4
         AND e.template IN (SELECT x.template FROM evidence v JOIN events x ON x.id=v.event
           WHERE v.finding=?5)
         GROUP BY 1 ORDER BY 1",
    )?;
    let hourly = statement
        .query_map(params![source, start, end, cutoff, id], |r| {
            Ok(json!({"hour_start_unix_ns":r.get::<_,i64>(0)?,"count":r.get::<_,i64>(1)?}))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut anchors = transaction.prepare(
        "SELECT e.id,e.batch,e.position FROM evidence v JOIN events e ON e.id=v.event
         WHERE v.finding=?1 AND v.kind='analysis' ORDER BY e.origin_ns,e.id LIMIT 3",
    )?;
    let anchors = anchors
        .query_map([id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut nearby = Vec::new();
    for (event, batch, position) in anchors {
        let mut statement = transaction.prepare(
            "SELECT id FROM events WHERE batch=?1 AND position BETWEEN ?2 AND ?3
             AND id<>?4 AND batch<=?5 ORDER BY position LIMIT 6",
        )?;
        let ids = statement
            .query_map(
                params![
                    batch,
                    position.saturating_sub(2),
                    position.saturating_add(2),
                    event,
                    cutoff
                ],
                |r| r.get::<_, String>(0),
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut records = ids
            .iter()
            .map(|id| crate::analysis::event_record(transaction, id))
            .collect::<Result<Vec<_>>>()?;
        let anchor = crate::analysis::event_record(transaction, &event)?;
        for record in &mut records {
            let shared_trace = anchor["trace_id"]
                .as_str()
                .zip(record["trace_id"].as_str())
                .is_some_and(|(a, b)| a == b);
            let shared_process = same_process_identity(transaction, &anchor, record)?;
            record["relationship"] = json!(if shared_trace {
                "shared_trace"
            } else if shared_process {
                "shared_process_instance"
            } else {
                "nearby_only"
            });
        }
        let hint = message_hint(&anchor);
        nearby.push(json!({"anchor":anchor,"neighbours":records,"attribution_hint":hint}));
    }
    Ok(json!({
        "schema_version":1,"finding_id":id,"analysis_id":analysis,"source_id":source,
        "matching_pattern":{"count":matches,"first_unix_ns":first,"last_unix_ns":last,"hours":hourly},
        "nearby":nearby,
        "context_note":"Nearby records share an import and nearby input positions. Proximity does not establish a causal relationship.",
        "matching_note":"Pattern counts cover the analysis window and may include other resources."
    }))
}

impl Store {
    /// Retrieve bounded evidence context from the saved analysis snapshot.
    pub fn finding_context(&mut self, id: &str) -> Result<Value> {
        let transaction = self.connection.transaction()?;
        context(&transaction, id)
    }
}

/// Comparative detectors create investigation leads. Explicit severity alone
/// describes an observation and does not establish unusual behaviour.
pub fn assessment_class(finding: &Value) -> &'static str {
    let comparative = finding["detectors"].as_array().is_some_and(|detectors| {
        detectors.iter().filter_map(Value::as_str).any(|code| {
            matches!(
                code,
                "template_novelty" | "parameter_novelty" | "count_change" | "missing_activity"
            )
        })
    });
    if comparative {
        "finding"
    } else {
        "observation"
    }
}

impl Store {
    /// Group repeated finding rows for a concise investigation summary.
    /// Resource, detector and template identities must agree.
    pub fn finding_rollup(&self, analysis: i64) -> Result<Value> {
        use std::collections::BTreeMap;
        crate::positive_id(analysis)?;
        let exists: bool = self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM analyses WHERE id=?1)",
            [analysis],
            |r| r.get(0),
        )?;
        if !exists {
            return Err(Error::Invalid("unknown analysis ID"));
        }
        let mut statement = self.connection.prepare(
            "SELECT report FROM findings WHERE analysis=?1 ORDER BY priority DESC,sort_key,id LIMIT 8193"
        )?;
        let rows = statement.query_map([analysis], |r| r.get::<_, String>(0))?;
        let mut groups = BTreeMap::<String, usize>::new();
        let mut result: Vec<Value> = Vec::new();
        for (index, row) in rows.enumerate() {
            if index >= 8192 {
                return Err(Error::Failed("finding summary exceeds limit"));
            }
            let finding: Value = serde_json::from_str(&row?)?;
            let mut templates = finding["observations"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|o| o["template_id"].as_str())
                .collect::<Vec<_>>();
            templates.sort_unstable();
            templates.dedup();
            let key = serde_json::to_string(&json!([
                finding["source_id"],
                finding["resource"],
                finding["detectors"],
                templates
            ]))?;
            let count: u64 = finding["observations"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|o| o["observed_count"].as_u64())
                .sum();
            if let Some(&i) = groups.get(&key) {
                let group: &mut Value = &mut result[i];
                group["finding_rows"] = json!(group["finding_rows"].as_u64().unwrap_or(0) + 1);
                group["observed_count"] =
                    json!(group["observed_count"].as_u64().unwrap_or(0) + count);
            } else {
                groups.insert(key, result.len());
                result.push(json!({"id":finding["id"],"title":finding["title"],
                    "source_id":finding["source_id"],"detectors":finding["detectors"],
                    "investigation_priority":finding["investigation_priority"],
                    "finding_rows":1,"observed_count":count}));
            }
        }
        let mut observations = Vec::new();
        let mut findings = Vec::new();
        for group in result {
            if assessment_class(&group) == "finding" {
                findings.push(group);
            } else {
                observations.push(group);
            }
        }
        // Explicit warnings are observations even when no detector created a row.
        let (start, end, cutoff, metadata): (i64, i64, i64, String) = self.connection.query_row(
            "SELECT start_ns,end_ns,cutoff,report FROM analyses WHERE id=?1",
            [analysis],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        let metadata: Value = serde_json::from_str(&metadata)?;
        let source = metadata["source_filter"].as_str();
        let mut statement = self.connection.prepare(
            "SELECT source,count(*),min(sample),min(origin_ns),max(origin_ns),count(*) OVER ()
             FROM events WHERE origin_ns>=?1 AND origin_ns<?2 AND batch<=?3
               AND (?4 IS NULL OR source=?4) AND severity='warning'
             GROUP BY source,template,resource_identity ORDER BY count(*) DESC,source,template LIMIT 10"
        )?;
        let warnings = statement
            .query_map(params![start, end, cutoff, source], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, u64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, u64>(5)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let warning_groups = warnings.first().map_or(0, |w| w.5);
        let shown_warnings = warnings.len() as u64;
        for (source, count, sample, first, last, _) in warnings {
            observations.push(
                json!({"id":null,"title":"Explicit warning observed","source_id":source,
                "sample":sample,"finding_rows":0,"observed_count":count,"level":"warning",
                "first_unix_ns":first,"last_unix_ns":last}),
            );
        }
        let counts = json!({"observation_groups":observations.len() as u64 + warning_groups.saturating_sub(shown_warnings),"finding_groups":findings.len()});
        observations.truncate(10);
        findings.truncate(10);
        for group in observations.iter_mut().chain(findings.iter_mut()) {
            if group["id"].is_null() {
                continue;
            }
            let id = group["id"].as_str().unwrap_or("");
            let sample: Option<String> = self.connection.query_row(
                "SELECT e.sample FROM evidence v JOIN events e ON e.id=v.event
                 WHERE v.finding=?1 ORDER BY CASE v.kind WHEN 'analysis' THEN 0 ELSE 1 END,e.origin_ns LIMIT 1",
                [id], |r| r.get(0)
            ).optional()?;
            group["sample"] = json!(sample);
        }
        Ok(json!({"counts":counts,"observations":observations,"findings":findings}))
    }
}

fn chart(title: &str, labels: &[String], counts: &[u64]) -> String {
    if labels.is_empty() {
        return "flowchart TD\n  A[\"No matching events\"]\n".into();
    }
    // Labels and title are generated internally from timestamps or known levels.
    let labels = labels
        .iter()
        .map(|s| format!("\"{s}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let values = counts
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let max = counts.iter().copied().max().unwrap_or(1).max(1);
    format!(
        "xychart-beta\n  title \"{title}\"\n  x-axis [{labels}]\n  y-axis \"Events\" 0 --> {max}\n  bar [{values}]\n"
    )
}

fn svg_chart(title: &str, labels: &[String], counts: &[u64]) -> String {
    // Labels are generated from UTC timestamps or fixed log levels.
    let mut svg = String::from(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 800 360\" role=\"img\">",
    );
    svg.push_str(&format!(
        "<title>{title}</title><desc>Event counts in the selected window</desc>"
    ));
    svg.push_str("<rect width=\"800\" height=\"360\" fill=\"#ffffff\"/><g font-family=\"system-ui,sans-serif\" fill=\"#1f2937\">");
    svg.push_str(&format!(
        "<text x=\"48\" y=\"28\" font-size=\"18\">{title}</text>"
    ));
    if labels.is_empty() {
        svg.push_str("<text x=\"48\" y=\"70\">No matching events</text></g></svg>");
        return svg;
    }
    let max = counts.iter().copied().max().unwrap_or(1).max(1);
    let slot = 700.0 / labels.len() as f64;
    svg.push_str("<path d=\"M 60 48 V 280 H 760\" fill=\"none\" stroke=\"#64748b\"/>");
    svg.push_str(&format!("<text x=\"52\" y=\"54\" text-anchor=\"end\" font-size=\"12\">{max}</text><text x=\"52\" y=\"284\" text-anchor=\"end\" font-size=\"12\">0</text>"));
    for (i, (label, count)) in labels.iter().zip(counts).enumerate() {
        let fill = match label.as_str() {
            "critical" => "#9333a5",
            "error" => "#c62828",
            "warning" => "#b77900",
            _ => "#087e8b",
        };
        let x = 60.0 + i as f64 * slot + slot * 0.12;
        let height = 228.0 * *count as f64 / max as f64;
        let width = slot * 0.76;
        let y = 280.0 - height;
        svg.push_str(&format!("<rect x=\"{x:.2}\" y=\"{y:.2}\" width=\"{width:.2}\" height=\"{height:.2}\" fill=\"{fill}\"><title>{label}: {count}</title></rect>"));
        if i % labels.len().div_ceil(8) == 0 {
            svg.push_str(&format!("<text transform=\"translate({x:.2} 294) rotate(25)\" font-size=\"10\">{label}</text>"));
        }
    }
    svg.push_str("</g></svg>");
    svg
}

impl Store {
    /// Produce a Mermaid chart from saved, bounded evidence counts.
    pub fn finding_diagram(&mut self, id: &str) -> Result<Value> {
        use std::collections::BTreeMap;
        let context = self.finding_context(id)?;
        let pattern = &context["matching_pattern"];
        let hours = pattern["hours"].as_array().cloned().unwrap_or_default();
        let step = if hours.len() > 48
            || match (
                pattern["first_unix_ns"].as_i64(),
                pattern["last_unix_ns"].as_i64(),
            ) {
                (Some(a), Some(b)) => (b as i128 - a as i128) > 48 * crate::HOUR as i128,
                _ => false,
            } {
            24 * crate::HOUR
        } else {
            crate::HOUR
        };
        let mut bins = BTreeMap::<i64, u64>::new();
        for hour in hours {
            if let (Some(time), Some(count)) =
                (hour["hour_start_unix_ns"].as_i64(), hour["count"].as_u64())
            {
                *bins.entry(time.div_euclid(step) * step).or_default() += count;
            }
        }
        let mut labels = Vec::new();
        let mut counts = Vec::new();
        if let (Some((&first, _)), Some((&last, _))) =
            (bins.first_key_value(), bins.last_key_value())
        {
            let mut time = first;
            while time <= last && labels.len() < 800 {
                let date = chrono::DateTime::from_timestamp_nanos(time);
                labels.push(if step == crate::HOUR {
                    date.format("%m-%d %Hh").to_string()
                } else {
                    date.format("%Y-%m-%d").to_string()
                });
                counts.push(*bins.get(&time).unwrap_or(&0));
                let Some(next) = time.checked_add(step) else {
                    break;
                };
                time = next;
            }
        }
        Ok(
            json!({"schema_version":1,"finding_id":id,"bucket":if step == crate::HOUR {"hour"} else {"day"},
            "timezone":"UTC","mermaid":chart("Matching pattern activity (UTC)", &labels,&counts),
            "svg":svg_chart("Matching pattern activity (UTC)", &labels,&counts),
            "note":context["matching_note"]}),
        )
    }

    /// Chart explicit log levels in the saved analysis window.
    pub fn analysis_diagram(&mut self, analysis: i64) -> Result<Value> {
        crate::positive_id(analysis)?;
        let transaction = self.connection.transaction()?;
        let (start, end, cutoff, report): (i64, i64, i64, String) = transaction
            .query_row(
                "SELECT start_ns,end_ns,cutoff,report FROM analyses WHERE id=?1",
                [analysis],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?
            .ok_or(Error::Invalid("unknown analysis ID"))?;
        let metadata: Value = serde_json::from_str(&report)?;
        let source = metadata["source_filter"].as_str();
        let mut statement = transaction.prepare(
            "SELECT severity,count(*) FROM events WHERE origin_ns>=?1 AND origin_ns<?2
             AND batch<=?3 AND (?4 IS NULL OR source=?4) GROUP BY severity",
        )?;
        let rows = statement
            .query_map(params![start, end, cutoff, source], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, u64>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let levels = ["critical", "error", "warning", "info", "debug", "unknown"];
        let mut counts = vec![0u64; levels.len()];
        for (level, count) in rows {
            let index = levels
                .iter()
                .position(|v| *v == level)
                .unwrap_or(levels.len() - 1);
            counts[index] += count;
        }
        let labels = levels.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        Ok(
            json!({"schema_version":1,"analysis_id":analysis,"timezone":"UTC",
            "mermaid":chart("Recorded log levels", &labels,&counts),
            "svg":svg_chart("Recorded log levels", &labels,&counts),
            "note":"Log levels describe supplied severity and do not establish incidents."}),
        )
    }
}
