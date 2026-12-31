//! Bounded activity context. Relationships describe evidence, never causation.
use crate::{Result, Store};
use regex::Regex;
use rusqlite::{Transaction, params};
use serde_json::{Value, json};
use std::sync::LazyLock;

const RADIUS: i64 = 30_000_000_000;
static COMPONENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:\[[^\]\n]{1,16}\]\s*)?\[([A-Za-z][A-Za-z0-9_.-]{2,63})\]").unwrap()
});
static PREFIX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^([A-Z][a-z]{3,})").unwrap());
static STAGES: LazyLock<Vec<(&str, Regex)>> = LazyLock::new(|| {
    [
        ("initialization", r"(?i)\binitializ(?:ed|ing|ation)\b"),
        (
            "connection_attempt",
            r"(?i)\b(?:connecting to|connection attempt|opening connection)\b",
        ),
        (
            "authentication",
            r"(?i)\b(?:authentication (?:succeeded|failed|started)|authenticating)\b",
        ),
        (
            "connection_established",
            r"(?i)\b(?:connection established|connected to)\b",
        ),
        (
            "closure",
            r"(?i)\b(?:connection closed|disconnected from|closing connection)\b",
        ),
    ]
    .into_iter()
    .map(|(name, pattern)| (name, Regex::new(pattern).unwrap()))
    .collect()
});

pub(crate) fn component(record: &Value) -> Option<String> {
    let sample = record["redacted_sample"].as_str()?;
    let label = COMPONENT.captures(sample)?.get(1)?.as_str();
    if matches!(
        label.to_ascii_lowercase().as_str(),
        "debug"
            | "info"
            | "notice"
            | "default"
            | "warning"
            | "warn"
            | "error"
            | "fault"
            | "critical"
            | "trace"
    ) {
        return None;
    }
    Some(label.to_owned())
}

pub(crate) fn stage(record: &Value) -> Option<&'static str> {
    let sample = record["redacted_sample"].as_str()?;
    STAGES
        .iter()
        .find(|(_, pattern)| pattern.is_match(sample))
        .map(|(name, _)| *name)
}

fn relationship(
    tx: &Transaction<'_>,
    anchor: &Value,
    other: &Value,
    token: Option<&str>,
) -> Result<Option<&'static str>> {
    if anchor["trace_id"]
        .as_str()
        .zip(other["trace_id"].as_str())
        .is_some_and(|(a, b)| a == b)
    {
        return Ok(Some("shared_trace"));
    }
    if crate::context::same_process_identity(tx, anchor, other)? {
        return Ok(Some("shared_process_instance"));
    }
    let same_host_pid = anchor["facts"]["pid"]
        .as_u64()
        .zip(other["facts"]["pid"].as_u64())
        .is_some_and(|(first, second)| first == second)
        && anchor["resource"]["host"] == other["resource"]["host"]
        && anchor["resource"]["host"].is_string();
    if same_host_pid {
        return Ok(Some("pid_time_candidate"));
    }
    if token.is_some_and(|t| {
        other["redacted_sample"]
            .as_str()
            .is_some_and(|s| s.to_ascii_lowercase().contains(t))
    }) {
        return Ok(Some("text_match_and_time"));
    }
    Ok(None)
}

impl Store {
    /// Recent source records with bounded, explicitly qualified cross-source context.
    pub fn activity_context(&mut self, source: &str, offset: usize) -> Result<Value> {
        self.activity_context_with_nearby(source, offset, false)
    }

    pub fn activity_context_with_nearby(
        &mut self,
        source: &str,
        offset: usize,
        include_nearby: bool,
    ) -> Result<Value> {
        if offset > i64::MAX as usize || !crate::identifier(source) {
            return Err(crate::Error::Invalid("invalid source or offset"));
        }
        let tx = self.connection.transaction()?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sources WHERE id=?1)",
            [source],
            |r| r.get(0),
        )?;
        if !exists {
            return Err(crate::Error::Invalid("unknown source"));
        }
        let mut stmt = tx.prepare(
            "SELECT id FROM events WHERE source=?1 ORDER BY origin_ns DESC,id LIMIT 10 OFFSET ?2",
        )?;
        let ids = stmt
            .query_map(params![source, offset as i64], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut groups = Vec::new();
        for id in ids {
            let anchor = crate::analysis::event_record(&tx, &id)?;
            let component = component(&anchor);
            let token = component
                .as_deref()
                .and_then(|c| PREFIX.captures(c))
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().to_ascii_lowercase());
            let time = anchor["origin_unix_ns"].as_i64().unwrap_or(0);
            let trace = anchor["trace_id"].as_str();
            // Search only a short time window. Restrict text matches before limiting
            // so unrelated high-volume sources do not crowd out relevant records.
            let mut candidates = tx.prepare(
                "SELECT id FROM events WHERE id<>?1 AND origin_ns BETWEEN ?2 AND ?3
                 AND ((?4 IS NOT NULL AND instr(lower(sample),?4)>0)
                   OR (?5 IS NOT NULL AND trace=?5)
                   OR (json_extract(facts,'$.pid') IS NOT NULL
                     AND json_extract(facts,'$.pid')=(SELECT json_extract(facts,'$.pid') FROM events WHERE id=?1)
                     AND json_extract(resource_identity,'$.host') IS NOT NULL
                     AND json_extract(resource_identity,'$.host')=(SELECT json_extract(resource_identity,'$.host') FROM events WHERE id=?1))
                   OR (json_extract(resource_identity,'$.host') IS NOT NULL
                     AND json_extract(resource_identity,'$.process_instance') IS NOT NULL
                     AND json_extract(resource_identity,'$.host')=(SELECT json_extract(resource_identity,'$.host') FROM events WHERE id=?1)
                     AND json_extract(resource_identity,'$.process_instance')=(SELECT json_extract(resource_identity,'$.process_instance') FROM events WHERE id=?1)))
                 ORDER BY abs(origin_ns - ?6),id LIMIT 100",
            )?;
            let candidates = candidates
                .query_map(
                    params![
                        id,
                        time.saturating_sub(RADIUS),
                        time.saturating_add(RADIUS),
                        token,
                        trace,
                        time
                    ],
                    |r| r.get::<_, String>(0),
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut related = Vec::new();
            let mut per_source = std::collections::HashMap::<String, usize>::new();
            for candidate in candidates {
                let record = crate::analysis::event_record(&tx, &candidate)?;
                let Some(relation) = relationship(&tx, &anchor, &record, token.as_deref())? else {
                    continue;
                };
                let source_id = record["source_id"].as_str().unwrap_or("").to_owned();
                let count = per_source.entry(source_id).or_default();
                if *count >= 2 {
                    continue;
                }
                *count += 1;
                let class = match relation {
                    "text_match_and_time" => "application_context",
                    "pid_time_candidate" => "uncertain_process_candidate",
                    _ => "shared_identifier",
                };
                // Text matches describe possible application context, not a step in the anchor activity.
                let record_stage = if class == "shared_identifier" {
                    stage(&record)
                } else {
                    None
                };
                related.push(json!({"record":record,"relationship":relation,"relationship_class":class,"stage_hint":record_stage}));
                if related.len() == 5 {
                    break;
                }
            }
            let mut nearby = Vec::new();
            if include_nearby {
                let mut stmt = tx.prepare(
                    "SELECT id FROM events WHERE id<>?1 AND source<>?2 AND origin_ns BETWEEN ?3 AND ?4
                     ORDER BY abs(origin_ns - ?5),id LIMIT 40"
                )?;
                let ids = stmt
                    .query_map(
                        params![
                            id,
                            source,
                            time.saturating_sub(RADIUS),
                            time.saturating_add(RADIUS),
                            time
                        ],
                        |r| r.get::<_, String>(0),
                    )?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                for id in ids {
                    let record = crate::analysis::event_record(&tx, &id)?;
                    // Exclude matches even when the related-record limit was reached.
                    if relationship(&tx, &anchor, &record, token.as_deref())?.is_some() {
                        continue;
                    }
                    nearby.push(json!({"record":record,"relationship_class":"nearby_only"}));
                    if nearby.len() == 2 {
                        break;
                    }
                }
            }
            let anchor_stage = stage(&anchor);
            groups.push(
                json!({"anchor":anchor,"component_hint":component,"stage_hint":anchor_stage,
                "related":related,"nearby_unassociated":nearby}),
            );
        }
        Ok(
            json!({"schema_version":1,"source":source,"offset":offset,"activities":groups,
            "note":"Stage and component hints come from message text. PID and host matches within 30 seconds are candidates only because PIDs can be reused; they do not establish a process instance or causation. Other shared identifiers and nearby text also do not establish causation. Search is limited to 30 seconds, 100 candidates and five related records per anchor. Initiator, purpose and outcome may be unknown."}),
        )
    }
}
