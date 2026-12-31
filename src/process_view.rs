use crate::{Error, Result, Store, Window};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

impl Store {
    /// Show recorded process identities. A PID is a search key, never proof of identity.
    pub fn process_activity(
        &mut self,
        finding: Option<&str>,
        source: Option<&str>,
        pid: Option<u32>,
        window: Option<Window>,
    ) -> Result<Value> {
        let tx = self.connection.transaction()?;
        let (source, window, cutoff, pids) = if let Some(id) = finding {
            if source.is_some() || pid.is_some() || window.is_some() {
                return Err(Error::Invalid("use a finding ID or source, PID and window"));
            }
            crate::check_finding_id(id)?;
            let (report, start, end, cutoff): (String, i64, i64, i64) = tx
                .query_row(
                    "SELECT f.report,a.start_ns,a.end_ns,a.cutoff FROM findings f
                 JOIN analyses a ON a.id=f.analysis WHERE f.id=?1",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?
                .ok_or(Error::Invalid(
                    "unknown finding ID; check the selected --db",
                ))?;
            let report: Value = serde_json::from_str(&report)?;
            let source = report["source_id"]
                .as_str()
                .ok_or(Error::Failed("finding source unavailable"))?
                .to_owned();
            let mut statement = tx.prepare(
                "SELECT DISTINCT json_extract(e.facts,'$.pid') FROM evidence v
                 JOIN events e ON e.id=v.event WHERE v.finding=?1 AND v.kind='analysis'
                 AND json_type(e.facts,'$.pid')='integer' LIMIT 21",
            )?;
            let pids = statement
                .query_map([id], |r| r.get::<_, u32>(0))?
                .collect::<rusqlite::Result<BTreeSet<_>>>()?;
            if pids.len() > 20 {
                return Err(Error::Invalid(
                    "too many evidence PIDs; select a source and PID",
                ));
            }
            (source, Window::new(start, end)?, cutoff, pids)
        } else {
            let source = source
                .filter(|s| crate::identifier(s))
                .ok_or(Error::Invalid("provide a valid --source"))?;
            let pid = pid.ok_or(Error::Invalid("provide --pid"))?;
            let window = window.ok_or(Error::Invalid("provide --from and --to"))?;
            let cutoff =
                tx.query_row("SELECT coalesce(max(id),0) FROM batches", [], |r| r.get(0))?;
            (source.to_owned(), window, cutoff, BTreeSet::from([pid]))
        };
        let pid_json = serde_json::to_string(&pids)?;
        let mut statement = tx.prepare(
            "SELECT id,resource_identity FROM events WHERE source=?1 AND origin_ns>=?2
             AND origin_ns<?3 AND batch<=?4 AND json_extract(facts,'$.pid') IN
               (SELECT value FROM json_each(?5))
             ORDER BY origin_ns,id LIMIT 201",
        )?;
        let rows = statement
            .query_map(
                params![
                    source,
                    window.from_unix_ns,
                    window.to_unix_ns,
                    cutoff,
                    pid_json
                ],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let truncated = rows.len() > 200;
        let mut identities = BTreeMap::<(String, String), usize>::new();
        let mut records = Vec::new();
        let mut group_pids = BTreeMap::<usize, BTreeSet<u32>>::new();
        for (id, identity) in rows.into_iter().take(200) {
            let identity: Value = serde_json::from_str(&identity)?;
            let key = identity["host"]
                .as_str()
                .zip(identity["process_instance"].as_str());
            let group = key.map(|(host, instance)| {
                let next = identities.len() + 1;
                *identities
                    .entry((host.to_owned(), instance.to_owned()))
                    .or_insert(next)
            });
            let record = crate::analysis::event_record(&tx, &id)?;
            if let (Some(group), Some(pid)) = (
                group,
                record["facts"]["pid"]
                    .as_u64()
                    .and_then(|p| u32::try_from(p).ok()),
            ) {
                group_pids.entry(group).or_default().insert(pid);
            }
            records.push(
                json!({"identity_group":group,"identity_status":if group.is_some() {
                "host_and_process_instance_supplied"
            } else { "unresolved" },"record":record}),
            );
        }
        for record in &mut records {
            if let Some(group) = record["identity_group"].as_u64().map(|g| g as usize) {
                if group_pids.get(&group).is_some_and(|pids| pids.len() > 1) {
                    record["identity_status"] = json!("conflicting_pids_for_supplied_identity");
                }
            }
        }
        Ok(
            json!({"schema_version":1,"source":source,"pids":pids,"window":window,
            "records":records,"truncated":truncated,
            "note":"PID matches are candidates. Structured PID fields describe the recorded process and may identify the reporter. They do not establish the actor or target. Only supplied host and process-instance identifiers group records; unresolved records remain separate."}),
        )
    }
}
