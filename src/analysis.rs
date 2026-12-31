use crate::ingest::{Resource, TEMPLATE_VERSION};
use crate::{Error, HOUR, MAX_EVENTS_PER_WINDOW, Result, Store, Window, digest};
use rusqlite::{OptionalExtension, Statement, Transaction, params};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

const MIN_BUCKETS: usize = 5;
const MIN_HISTORY: usize = 20;
const MIN_COUNT_CHANGE: f64 = 4.0;
const MAX_BATCHES: usize = 4096;
const MAX_SOURCES: usize = 128;
const MAX_CANDIDATES: usize = 8192;
const MAX_COMPARISON_WORK: usize = 2_000_000;
const ASSOCIATION_NS: i64 = 600_000_000_000;
const MAX_GROUP: usize = 12;
const FINDING_PAGE: usize = 20;
const EVIDENCE_PAGE: usize = 30;

#[derive(Clone, Serialize)]
struct Declaration {
    import_id: i64,
    scope: String,
    redaction_policy: String,
    from_unix_ns: i64,
    to_unix_ns: i64,
    rejected_records: usize,
    has_position_ids: bool,
    fingerprint: String,
}

#[derive(Default)]
struct SourceCoverage {
    declarations: Vec<Declaration>,
    unbounded_parse_loss: bool,
    incompatible_template_version: bool,
    conflicting_origin_hours: BTreeSet<i64>,
    overlap_hours: BTreeSet<i64>,
    unattested_hours: BTreeSet<i64>,
    buckets: BTreeMap<i64, Bucket>,
}

#[derive(Default, Serialize)]
struct Bucket {
    status: &'static str,
    scope: Option<String>,
    redaction_policy: Option<String>,
    declarations: Vec<i64>,
}

impl Bucket {
    fn comparison_scope(&self) -> Option<(&str, &str)> {
        self.scope.as_deref().zip(self.redaction_policy.as_deref())
    }
}

impl SourceCoverage {
    fn evaluate(&self, start: i64, end: i64) -> Bucket {
        let declarations: Vec<_> = self
            .declarations
            .iter()
            .filter(|declaration| declaration.from_unix_ns < end && start < declaration.to_unix_ns)
            .collect();
        let hour = start.div_euclid(HOUR);
        let blocked =
            if self.unbounded_parse_loss || declarations.iter().any(|d| d.rejected_records > 0) {
                Some("parse_loss")
            } else if self.conflicting_origin_hours.contains(&hour) {
                Some("coverage_timestamp_conflict")
            } else if declarations
                .windows(2)
                .any(|pair| pair[0].scope != pair[1].scope)
            {
                Some("conflicting_export_scope")
            } else if declarations
                .windows(2)
                .any(|pair| pair[0].redaction_policy != pair[1].redaction_policy)
            {
                Some("conflicting_redaction_policy")
            } else if self.overlap_hours.contains(&hour)
                || possibly_overlapping(&declarations, start, end)
            {
                Some("suspected_export_overlap")
            } else if self.unattested_hours.contains(&hour) {
                Some("unattested_records")
            } else {
                None
            };
        if let Some(status) = blocked {
            return Bucket {
                status,
                ..Bucket::default()
            };
        }
        let mut covered_until = start;
        let mut supporting = Vec::new();
        for declaration in &declarations {
            if declaration.from_unix_ns > covered_until {
                break;
            }
            if declaration.to_unix_ns > covered_until {
                covered_until = declaration.to_unix_ns;
                supporting.push(declaration.import_id);
            }
            if covered_until >= end {
                return Bucket {
                    status: "complete",
                    scope: Some(declaration.scope.clone()),
                    redaction_policy: Some(declaration.redaction_policy.clone()),
                    declarations: supporting,
                };
            }
        }
        Bucket {
            status: "unknown",
            ..Bucket::default()
        }
    }

    fn summary(&self) -> Value {
        let mut buckets_by_status = BTreeMap::new();
        for bucket in self.buckets.values() {
            *buckets_by_status.entry(bucket.status).or_insert(0usize) += 1;
        }
        json!(buckets_by_status)
    }
}

// Intersecting declarations with fallback identities cannot prove that
// their records are disjoint. Exact replays share the file fingerprint.
fn possibly_overlapping(declarations: &[&Declaration], start: i64, end: i64) -> bool {
    let mut latest_by_file = BTreeMap::<&str, i64>::new();
    let mut latest_fallback_by_file = BTreeMap::<&str, i64>::new();
    for &declaration in declarations {
        let previous = if declaration.has_position_ids {
            &mut latest_by_file
        } else {
            &mut latest_fallback_by_file
        };
        let boundary = declaration.from_unix_ns.max(start);
        previous.retain(|_, until| *until > boundary);
        if previous
            .keys()
            .any(|&fingerprint| fingerprint != declaration.fingerprint)
        {
            return true;
        }
        let until = declaration.to_unix_ns.min(end);
        latest_by_file
            .entry(&declaration.fingerprint)
            .and_modify(|value| *value = (*value).max(until))
            .or_insert(until);
        if declaration.has_position_ids {
            latest_fallback_by_file
                .entry(&declaration.fingerprint)
                .and_modify(|value| *value = (*value).max(until))
                .or_insert(until);
        }
    }
    false
}

#[derive(Serialize)]
struct Snapshot {
    window: Window,
    cutoff_import: i64,
}

struct Observation {
    id: String,
    source: String,
    origin: i64,
    resource: Resource,
    resource_display: String,
    template: String,
    parameters: String,
    trace: Option<String>,
    severity: String,
    severity_conflict: bool,
    pid: Option<u32>,
    conflicting_process: bool,
    isolated_resource: bool,
    redaction_policy: String,
}

impl Observation {
    fn process_instance_key(&self) -> Option<(&str, &str, &str)> {
        Some((
            &self.source,
            self.resource.host.as_deref()?,
            self.resource.process_instance.as_deref()?,
        ))
    }

    fn hour(&self) -> i64 {
        self.origin.div_euclid(HOUR)
    }

    fn high_severity(&self) -> u8 {
        match self.severity.as_str() {
            "critical" => 35,
            "error" => 25,
            _ => 0,
        }
    }
}

fn isolate_conflicting_processes(historical: &mut [Observation], current: &mut [Observation]) {
    // A host-qualified instance is documented to identify one process within
    // its source. A second PID invalidates that claim for both snapshots.
    // Records without a PID cannot resolve a conflict for the same instance.
    let mut observed_pids = BTreeMap::new();
    for event in historical.iter().chain(current.iter()) {
        if let (Some(key), Some(pid)) = (event.process_instance_key(), event.pid) {
            observed_pids
                .entry(key)
                .and_modify(|known| {
                    if *known != Some(pid) {
                        *known = None;
                    }
                })
                .or_insert(Some(pid));
        }
    }
    let conflicts: Vec<_> = historical
        .iter()
        .chain(current.iter())
        .map(|event| {
            event
                .process_instance_key()
                .is_some_and(|key| observed_pids.get(&key) == Some(&None))
        })
        .collect();
    for (event, conflicting) in historical.iter_mut().chain(current).zip(conflicts) {
        event.conflicting_process = conflicting;
        event.isolated_resource |= conflicting;
    }
}

struct SnapshotData {
    coverage: BTreeMap<String, SourceCoverage>,
    events: Vec<Observation>,
}

impl SnapshotData {
    fn load(
        transaction: &Transaction<'_>,
        snapshot: &Snapshot,
        historical: Option<&Self>,
        source_filter: Option<&str>,
    ) -> Result<Self> {
        let bounds = params![
            snapshot.window.from_unix_ns,
            snapshot.window.to_unix_ns,
            snapshot.cutoff_import,
            source_filter
        ];
        let mut events = Vec::new();
        let mut coverage = BTreeMap::<String, SourceCoverage>::new();
        // Test coverage against export membership, including reliable duplicate
        // events in another export. Unknown exports never declare empty hours.
        // A policy that masks resource fields can collapse distinct identities.
        // Isolate those records without retaining the masked field values.
        let mut statement = transaction.prepare(
            "SELECT e.id,e.source,e.origin_ns,e.resource,e.template,e.parameters,e.trace,e.severity,
              EXISTS(SELECT 1 FROM owned_observations o JOIN batches b ON b.id=o.batch
                WHERE o.event=e.id AND b.id<=?3 AND b.coverage_from<=e.origin_ns AND b.coverage_to>e.origin_ns),
              (json_extract(e.facts,'$.unresolved_process')
               OR COALESCE(json_extract(e.facts,'$.masked_resource'),0)
               OR COALESCE(json_extract(e.facts,'$.discarded_resource'),0)
               OR EXISTS(SELECT 1 FROM json_each(b.redaction_policy)
                 WHERE value IN ('host','service','process','subsystem','category')
                    OR (value='processImagePath' AND s.adapter='macos'))),
              e.resource_identity,b.redaction_policy,
              (json_type(e.facts,'$.template_version') IS NOT 'integer'
               OR json_extract(e.facts,'$.template_version') IS NOT ?4),
              json_extract(e.facts,'$.pid'), COALESCE(json_extract(e.facts,'$.severity_conflict'),0)
             FROM events e JOIN batches b ON b.id=e.batch
             JOIN sources s ON s.id=e.source
             WHERE e.origin_ns>=?1 AND e.origin_ns<?2 AND e.batch<=?3 AND (?5 IS NULL OR e.source=?5)
             ORDER BY e.origin_ns,e.id"
        )?;
        let mut rows = statement.query(params![
            snapshot.window.from_unix_ns,
            snapshot.window.to_unix_ns,
            snapshot.cutoff_import,
            TEMPLATE_VERSION,
            source_filter
        ])?;
        while let Some(row) = rows.next()? {
            if events.len() == MAX_EVENTS_PER_WINDOW {
                return Err(Error::Failed("window exceeds event limit"));
            }
            let event = Observation {
                id: row.get(0)?,
                source: row.get(1)?,
                origin: row.get(2)?,
                resource: serde_json::from_str(&row.get::<_, String>(10)?)?,
                resource_display: row.get(3)?,
                template: row.get(4)?,
                parameters: row.get(5)?,
                trace: row.get(6)?,
                severity: row.get(7)?,
                severity_conflict: row.get(14)?,
                pid: row.get(13)?,
                conflicting_process: false,
                isolated_resource: row.get(9)?,
                redaction_policy: row.get(11)?,
            };
            let source = coverage.entry(event.source.clone()).or_default();
            source.incompatible_template_version |= row.get::<_, bool>(12)?;
            if !row.get::<_, bool>(8)? {
                source.unattested_hours.insert(event.hour());
            }
            events.push(event);
        }

        let mut statement = transaction.prepare(
            "SELECT source,id,scope,coverage_from,coverage_to,rejected,fingerprint,
                EXISTS(SELECT 1 FROM owned_observations o JOIN events e ON e.id=o.event
                    WHERE o.batch=batches.id AND e.explicit_id=0), redaction_policy
             FROM batches
             WHERE id<=?3 AND coverage_from<?2 AND coverage_to>?1 AND (?5 IS NULL OR source=?5)
             ORDER BY coverage_from,id LIMIT ?4",
        )?;
        let mut rows = statement.query(params![
            snapshot.window.from_unix_ns,
            snapshot.window.to_unix_ns,
            snapshot.cutoff_import,
            MAX_BATCHES + 1,
            source_filter
        ])?;
        let mut count = 0;
        while let Some(row) = rows.next()? {
            count += 1;
            if count > MAX_BATCHES {
                return Err(Error::Failed("window exceeds coverage declaration limit"));
            }
            coverage
                .entry(row.get(0)?)
                .or_default()
                .declarations
                .push(Declaration {
                    import_id: row.get(1)?,
                    scope: row.get(2)?,
                    from_unix_ns: row.get(3)?,
                    to_unix_ns: row.get(4)?,
                    rejected_records: row.get(5)?,
                    fingerprint: row.get(6)?,
                    has_position_ids: row.get(7)?,
                    redaction_policy: row.get(8)?,
                });
        }

        let mut statement = transaction.prepare(
            "SELECT b.source, o.origin_ns FROM overlap o JOIN batches b ON b.id=o.batch
             WHERE o.origin_ns>=?1 AND o.origin_ns<?2 AND b.id<=?3 AND (?4 IS NULL OR b.source=?4)",
        )?;
        let mut rows = statement.query(bounds)?;
        while let Some(row) = rows.next()? {
            let origin: i64 = row.get(1)?;
            coverage
                .entry(row.get(0)?)
                .or_default()
                .overlap_hours
                .insert(origin.div_euclid(HOUR));
        }
        let mut statement = transaction.prepare(
            "SELECT b.source, r.conflicting_origin_ns FROM rejections r JOIN batches b ON b.id=r.batch
             WHERE r.conflicting_origin_ns>=?1 AND r.conflicting_origin_ns<?2 AND b.id<=?3 AND (?4 IS NULL OR b.source=?4)",
        )?;
        let mut rows = statement.query(bounds)?;
        while let Some(row) = rows.next()? {
            let origin: i64 = row.get(1)?;
            coverage
                .entry(row.get(0)?)
                .or_default()
                .conflicting_origin_hours
                .insert(origin.div_euclid(HOUR));
        }
        if coverage.len() > MAX_SOURCES {
            return Err(Error::Failed("window exceeds source limit"));
        }
        // An unlocated rejection could fall in this window. Check only sources
        // represented here or in the selected baseline, using this cutoff.
        let mut statement = transaction.prepare(
            "SELECT EXISTS(SELECT 1 FROM batches WHERE source=?1 AND id<=?2
             AND (unlocated_rejection=1 OR (scope IS NULL AND rejected>0)))",
        )?;
        if let Some(historical) = historical {
            for source in historical.coverage.keys() {
                coverage.entry(source.clone()).or_default();
            }
        }
        for (source, source_coverage) in &mut coverage {
            source_coverage.unbounded_parse_loss =
                statement.query_row(params![source, snapshot.cutoff_import], |row| row.get(0))?;
        }
        let first_hour = snapshot.window.from_unix_ns.div_euclid(HOUR);
        let last_hour = (snapshot.window.to_unix_ns - 1).div_euclid(HOUR);
        for source in coverage.values_mut() {
            for hour in first_hour..=last_hour {
                let start = snapshot.window.from_unix_ns.max(hour.saturating_mul(HOUR));
                let end = snapshot
                    .window
                    .to_unix_ns
                    .min((hour + 1).saturating_mul(HOUR));
                source.buckets.insert(hour, source.evaluate(start, end));
            }
        }
        Ok(Self { coverage, events })
    }
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct TemplateKey<'a> {
    source: &'a str,
    resource: &'a Resource,
    template: &'a str,
    isolated: Option<&'a str>,
}

impl<'a> From<&'a Observation> for TemplateKey<'a> {
    fn from(event: &'a Observation) -> Self {
        Self {
            source: &event.source,
            resource: &event.resource,
            template: &event.template,
            isolated: event.isolated_resource.then_some(event.id.as_str()),
        }
    }
}

struct History<'a> {
    cutoff_import: i64,
    incompatible_sources: BTreeSet<&'a str>,
    conflicting_process_sources: BTreeSet<&'a str>,
    scopes: BTreeMap<(&'a str, &'a Resource, ComparisonScope<'a>), usize>,
    templates: BTreeMap<(TemplateKey<'a>, ComparisonScope<'a>), TemplateHistory<'a>>,
    complete_hours: BTreeMap<(&'a str, ComparisonScope<'a>), Vec<i64>>,
    resources: BucketResources<'a>,
    novelty_history: BTreeMap<(&'a str, &'a str, &'a str), HistoricalAttribution<'a>>,
}

type ComparisonScope<'a> = (&'a str, &'a str);

type BucketResources<'a> = BTreeMap<(&'a str, &'a str, i64), BTreeSet<(&'a Resource, bool)>>;
type HistoricalAttribution<'a> =
    BTreeMap<(&'a Resource, bool, Option<ComparisonScope<'a>>), Vec<&'a Observation>>;

fn index_resource<'a>(resources: &mut BucketResources<'a>, event: &'a Observation) {
    resources
        .entry((&event.source, &event.template, event.hour()))
        .or_default()
        .insert((&event.resource, event.isolated_resource));
}

fn charge_comparison(compared: &mut usize) -> Result<()> {
    *compared += 1;
    if *compared > MAX_COMPARISON_WORK {
        return Err(Error::Failed("comparison work limit reached"));
    }
    Ok(())
}

fn unresolved_match(
    resources: &BucketResources<'_>,
    key: TemplateKey<'_>,
    hour: i64,
    compared: &mut usize,
) -> Result<bool> {
    charge_comparison(compared)?;
    for &(resource, isolated) in resources
        .get(&(key.source, key.template, hour))
        .into_iter()
        .flatten()
    {
        charge_comparison(compared)?;
        // An exact, attributed record is already counted. Partial identities
        // can overlap, while any conflicting known field rules out a match.
        if (isolated || resource != key.resource) && key.resource.could_match(resource) {
            return Ok(true);
        }
    }
    Ok(false)
}

#[derive(Default)]
struct TemplateHistory<'a> {
    counts: BTreeMap<i64, usize>,
    parameter_keys: BTreeSet<String>,
    parameters: BTreeSet<(String, String)>,
    examples: BTreeMap<i64, Vec<&'a Observation>>,
}

impl<'a> TemplateHistory<'a> {
    fn examples(&self, hours: Option<&[i64]>) -> Vec<&'a Observation> {
        match hours {
            Some(hours) => hours
                .iter()
                .filter_map(|hour| self.examples.get(hour))
                .flatten()
                .copied()
                .take(3)
                .collect(),
            None => self.examples.values().flatten().copied().take(3).collect(),
        }
    }
}

impl<'a> History<'a> {
    fn build(
        snapshot: Option<&'a Snapshot>,
        data: Option<&'a SnapshotData>,
        current: &'a SnapshotData,
    ) -> Result<Self> {
        let mut history = Self {
            cutoff_import: snapshot.map_or(0, |snapshot| snapshot.cutoff_import),
            incompatible_sources: BTreeSet::new(),
            conflicting_process_sources: BTreeSet::new(),
            scopes: BTreeMap::new(),
            templates: BTreeMap::new(),
            complete_hours: BTreeMap::new(),
            resources: BTreeMap::new(),
            novelty_history: BTreeMap::new(),
        };
        let Some((snapshot, data)) = snapshot.zip(data) else {
            return Ok(history);
        };
        // A legacy observation can be the same activity under a different key.
        // Dropping only those records would turn them into apparent novelty,
        // count changes, or absence, even if they fell in an unattested hour.
        history.incompatible_sources = data
            .coverage
            .iter()
            .chain(&current.coverage)
            .filter(|(_, coverage)| coverage.incompatible_template_version)
            .map(|(source, _)| source.as_str())
            .collect();
        for (source, coverage) in &data.coverage {
            if history.incompatible_sources.contains(source.as_str()) {
                continue;
            }
            for (start, _) in snapshot.window.hours() {
                let hour = start.div_euclid(HOUR);
                if let Some(scope) = coverage.buckets[&hour].comparison_scope() {
                    history
                        .complete_hours
                        .entry((source, scope))
                        .or_default()
                        .push(hour);
                }
            }
        }
        for event in &data.events {
            if event.conflicting_process {
                history.conflicting_process_sources.insert(&event.source);
            }
            if history.incompatible_sources.contains(event.source.as_str()) {
                continue;
            }
            let comparison_scope =
                data.coverage[&event.source].buckets[&event.hour()].comparison_scope();
            history
                .novelty_history
                .entry((&event.source, &event.redaction_policy, &event.template))
                .or_default()
                .entry((&event.resource, event.isolated_resource, comparison_scope))
                .or_default()
                .push(event);
            let Some(scope) = comparison_scope else {
                continue;
            };
            index_resource(&mut history.resources, event);
            if event.isolated_resource {
                continue;
            }
            *history
                .scopes
                .entry((&event.source, &event.resource, scope))
                .or_default() += 1;
            let record = history.templates.entry((event.into(), scope)).or_default();
            *record.counts.entry(event.hour()).or_default() += 1;
            let examples = record.examples.entry(event.hour()).or_default();
            if examples.len() < 3 {
                examples.push(event);
            }
            for (key, value) in serde_json::from_str::<BTreeMap<String, Value>>(&event.parameters)?
            {
                record.parameter_keys.insert(key.clone());
                record.parameters.insert((key, value.to_string()));
            }
        }
        Ok(history)
    }

    fn novelty_abstention(
        &self,
        key: TemplateKey<'_>,
        scope: ComparisonScope<'_>,
        parameter: Option<(&str, &Value)>,
        compared: &mut usize,
        memberships: &mut Statement<'_>,
    ) -> Result<Option<&'static str>> {
        charge_comparison(compared)?;
        let (export_scope, policy) = scope;
        let Some(attribution) = self
            .novelty_history
            .get(&(key.source, policy, key.template))
        else {
            return Ok(None);
        };
        for (&(resource, isolated, covered_scope), records) in attribution {
            charge_comparison(compared)?;
            if !key.resource.could_match(resource) {
                continue;
            }
            // The caller has already checked the exact, eligible history.
            let reason = if !isolated && resource == key.resource {
                if covered_scope == Some(scope) {
                    continue;
                }
                "novelty_previously_observed_outside_comparable_history"
            } else {
                "novelty_unresolved_baseline_attribution"
            };
            for event in records {
                charge_comparison(compared)?;
                if let Some((name, value)) = parameter {
                    let parameters: BTreeMap<String, Value> =
                        serde_json::from_str(&event.parameters)?;
                    if parameters.get(name) != Some(value) {
                        continue;
                    }
                }
                if memberships.query_row(
                    params![event.id, self.cutoff_import, export_scope, policy],
                    |row| row.get::<_, bool>(0),
                )? {
                    return Ok(Some(reason));
                }
            }
        }
        Ok(None)
    }

    fn has_other_policy(&self, source: &str, (scope, policy): ComparisonScope<'_>) -> bool {
        self.complete_hours
            .range((source, (scope, ""))..)
            .take_while(|&(&(other_source, (other_scope, _)), _)| {
                other_source == source && other_scope == scope
            })
            .any(|(&(_, (_, other_policy)), _)| policy != other_policy)
    }

    fn comparable_hours(
        &self,
        key: TemplateKey<'_>,
        hours: &[i64],
        compared: &mut usize,
    ) -> Result<Vec<i64>> {
        let mut eligible = Vec::new();
        for &hour in hours {
            if !unresolved_match(&self.resources, key, hour, compared)? {
                eligible.push(hour);
            }
        }
        Ok(eligible)
    }
}

#[derive(Default, Serialize)]
struct Score {
    severity: u8,
    novelty: u8,
    magnitude: u8,
    recurrence: u8,
    context: u8,
    evidence_quality: u8,
    baseline_adequacy: u8,
}

impl Score {
    fn total(&self) -> u8 {
        self.severity
            + self.novelty
            + self.magnitude
            + self.recurrence
            + self.context
            + self.evidence_quality
            + self.baseline_adequacy
    }
}

#[derive(Serialize)]
struct Comparison {
    observed_count: usize,
    baseline_median: f64,
    median_absolute_deviation: f64,
    comparable_hours: usize,
    historically_active_hours: usize,
}

enum Detector {
    Severity,
    TemplateNovelty,
    ParameterNovelty,
    CountChange,
    Missing,
}

impl Detector {
    fn code(&self) -> &'static str {
        match self {
            Self::Severity => "provisional_high_severity",
            Self::TemplateNovelty => "template_novelty",
            Self::ParameterNovelty => "parameter_novelty",
            Self::CountChange => "count_change",
            Self::Missing => "missing_activity",
        }
    }

    fn next_check(&self) -> &'static str {
        match self {
            Self::Severity => {
                "Read the surrounding source records and check the service's reported error."
            }
            Self::TemplateNovelty => {
                "Compare the first occurrence with deployment and configuration history."
            }
            Self::ParameterNovelty => {
                "Check whether the new parameter is expected for this resource and operation."
            }
            Self::CountChange => "Compare workload and recent service changes during this hour.",
            Self::Missing => {
                "Verify export scope and collection health, then check whether the activity was scheduled."
            }
        }
    }
}

#[derive(Serialize)]
struct ParameterNoveltyExample<'a> {
    event_id: &'a str,
    value: Value,
}

struct Candidate<'a> {
    key: TemplateKey<'a>,
    hour: i64,
    events: Vec<&'a Observation>,
    historical: Vec<&'a Observation>,
    detectors: Vec<Detector>,
    parameter_novelty_examples: BTreeMap<String, ParameterNoveltyExample<'a>>,
    comparison: Option<Comparison>,
    scope_history_events: Option<usize>,
}

fn compare(hours: &[i64], template: &TemplateHistory<'_>, observed: usize) -> Comparison {
    let counts: Vec<_> = hours
        .iter()
        .map(|hour| *template.counts.get(hour).unwrap_or(&0) as f64)
        .collect();
    let median = median(counts.clone());
    let mad = self::median(counts.iter().map(|count| (count - median).abs()).collect());
    Comparison {
        observed_count: observed,
        baseline_median: median,
        median_absolute_deviation: mad,
        comparable_hours: hours.len(),
        historically_active_hours: counts.iter().filter(|&&count| count > 0.0).count(),
    }
}

fn median(mut values: Vec<f64>) -> f64 {
    values.sort_unstable_by(f64::total_cmp);
    (values[values.len() / 2] + values[(values.len() - 1) / 2]) / 2.0
}

type Abstentions = BTreeMap<String, BTreeMap<&'static str, usize>>;

fn detect<'a>(
    transaction: &Transaction<'_>,
    current: &'a SnapshotData,
    window: Window,
    history: &History<'a>,
    baseline_selected: bool,
) -> Result<(Vec<Candidate<'a>>, Abstentions)> {
    // Coverage qualifies the sample. Any compatible export membership in
    // the approved snapshot can establish that a deduplicated event was seen.
    let mut memberships = transaction.prepare(
        "SELECT EXISTS(SELECT 1 FROM owned_observations o JOIN batches b ON b.id=o.batch
         WHERE o.event=?1 AND o.batch<=?2 AND (b.scope IS NULL OR b.scope=?3)
           AND b.redaction_policy=?4)",
    )?;
    let mut groups = BTreeMap::<(TemplateKey, i64), Vec<_>>::new();
    let mut current_resources = BucketResources::new();
    for event in &current.events {
        groups
            .entry((event.into(), event.hour()))
            .or_default()
            .push(event);
        if !history.templates.is_empty() {
            index_resource(&mut current_resources, event);
        }
    }
    let first_complete = window
        .hours()
        .next()
        .map(|(start, _)| start.div_euclid(HOUR));
    let last_complete = window.to_unix_ns.div_euclid(HOUR);
    let hourly = |hour| first_complete.is_some_and(|first| first <= hour && hour < last_complete);
    let mut candidates = Vec::new();
    let mut abstentions = Abstentions::new();
    for &source in &history.incompatible_sources {
        abstentions
            .entry(source.to_owned())
            .or_default()
            .insert("missing_incompatible_normalization_version", 1);
    }
    for &source in &history.conflicting_process_sources {
        abstentions
            .entry(source.to_owned())
            .or_default()
            .insert("missing_conflicting_process_attribution", 1);
    }
    let mut compared = 0;
    for (&(key, hour), events) in &groups {
        let coverage = &current.coverage[key.source].buckets[&hour];
        let scope = coverage.comparison_scope();
        let historical = scope.and_then(|scope| history.templates.get(&(key, scope)));
        let historical_count = scope
            .filter(|_| key.isolated.is_none())
            .and_then(|scope| history.scopes.get(&(key.source, key.resource, scope)))
            .copied();
        let historical_hours = scope
            .and_then(|scope| history.complete_hours.get(&(key.source, scope)))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let policy_incompatible = coverage.status == "conflicting_redaction_policy"
            || (historical_hours.is_empty()
                && scope.is_some_and(|scope| history.has_other_policy(key.source, scope)));
        let normalization_incompatible = history.incompatible_sources.contains(key.source);
        let reasons = abstentions.entry(key.source.to_owned()).or_default();
        let mut detectors = Vec::new();
        let mut parameter_novelty_examples = BTreeMap::new();
        let mut comparison = None;
        let mut comparison_hours = None;
        if events.iter().any(|event| event.high_severity() > 0) {
            detectors.push(Detector::Severity);
        }
        if !baseline_selected || scope.is_none() || historical_count.unwrap_or(0) < MIN_HISTORY {
            let reason = if !baseline_selected {
                "novelty_baseline_not_selected"
            } else if normalization_incompatible {
                "novelty_incompatible_normalization_version"
            } else if policy_incompatible {
                "novelty_incompatible_redaction_policy"
            } else if key.isolated.is_some() {
                "novelty_unresolved_resource_identity"
            } else if scope.is_none() {
                "novelty_analysis_coverage_ineligible"
            } else {
                "novelty_fewer_than_20_comparable_events"
            };
            *reasons.entry(reason).or_default() += 1;
        } else if let Some(scope) = scope {
            let mut novelty_abstentions = BTreeSet::new();
            if let Some(historical) = historical {
                let mut uncertain_values = BTreeSet::new();
                for event in events {
                    for (name, value) in
                        serde_json::from_str::<BTreeMap<String, Value>>(&event.parameters)?
                    {
                        if !historical.parameter_keys.contains(&name)
                            || parameter_novelty_examples.contains_key(&name)
                        {
                            continue;
                        }
                        let pair = (name.clone(), value.to_string());
                        if historical.parameters.contains(&pair) || uncertain_values.contains(&pair)
                        {
                            continue;
                        }
                        if let Some(reason) = history.novelty_abstention(
                            key,
                            scope,
                            Some((&name, &value)),
                            &mut compared,
                            &mut memberships,
                        )? {
                            novelty_abstentions.insert(reason);
                            uncertain_values.insert(pair);
                            continue;
                        }
                        // Keep one triggering example per allowlisted name. All
                        // current records remain available as paginated evidence.
                        parameter_novelty_examples.insert(
                            name,
                            ParameterNoveltyExample {
                                event_id: &event.id,
                                value,
                            },
                        );
                    }
                }
                if !parameter_novelty_examples.is_empty() {
                    detectors.push(Detector::ParameterNovelty);
                }
            } else if let Some(reason) =
                history.novelty_abstention(key, scope, None, &mut compared, &mut memberships)?
            {
                novelty_abstentions.insert(reason);
            } else {
                detectors.push(Detector::TemplateNovelty);
            }
            for reason in novelty_abstentions {
                *reasons.entry(reason).or_default() += 1;
            }
        }

        if !baseline_selected
            || !hourly(hour)
            || historical_hours.len() < MIN_BUCKETS
            || historical.is_none()
        {
            let reason = if !baseline_selected {
                "count_baseline_not_selected"
            } else if normalization_incompatible {
                "count_incompatible_normalization_version"
            } else if policy_incompatible {
                "count_incompatible_redaction_policy"
            } else if key.isolated.is_some() {
                "count_unresolved_resource_identity"
            } else if !hourly(hour) {
                "count_partial_analysis_hour"
            } else if scope.is_none() {
                "count_analysis_coverage_ineligible"
            } else if historical_hours.len() < MIN_BUCKETS {
                "count_fewer_than_five_comparable_hours"
            } else {
                "count_no_historical_template"
            };
            *reasons.entry(reason).or_default() += 1;
        } else if let Some(historical) = historical {
            if unresolved_match(&current_resources, key, hour, &mut compared)? {
                *reasons
                    .entry("count_unresolved_analysis_attribution")
                    .or_default() += 1;
            } else {
                let hours = history.comparable_hours(key, historical_hours, &mut compared)?;
                if hours.len() < MIN_BUCKETS
                    || !hours
                        .iter()
                        .any(|hour| historical.counts.contains_key(hour))
                {
                    *reasons
                        .entry("count_unresolved_baseline_attribution")
                        .or_default() += 1;
                } else {
                    let stats = compare(&hours, historical, events.len());
                    let change = (events.len() as f64 - stats.baseline_median).abs();
                    if change >= MIN_COUNT_CHANGE
                        && change >= 3.0 * (1.4826 * stats.median_absolute_deviation).max(1.0)
                    {
                        detectors.push(Detector::CountChange);
                        comparison = Some(stats);
                        comparison_hours = Some(hours);
                    }
                }
            }
        }
        if !detectors.is_empty() {
            push_candidate(
                &mut candidates,
                Candidate {
                    key,
                    hour,
                    events: events.clone(),
                    historical: historical
                        .map(|h| h.examples(comparison_hours.as_deref()))
                        .unwrap_or_default(),
                    detectors,
                    parameter_novelty_examples,
                    comparison,
                    scope_history_events: historical_count,
                },
            )?;
        }
    }

    for (&(key, scope), template) in &history.templates {
        let reasons = abstentions.entry(key.source.to_owned()).or_default();
        let Some(hours) = history
            .complete_hours
            .get(&(key.source, scope))
            .filter(|hours| hours.len() >= MIN_BUCKETS)
        else {
            *reasons
                .entry("missing_fewer_than_five_comparable_hours")
                .or_default() += 1;
            continue;
        };
        let hours = history.comparable_hours(key, hours, &mut compared)?;
        if hours.len() < MIN_BUCKETS {
            *reasons
                .entry("missing_unresolved_baseline_attribution")
                .or_default() += 1;
            continue;
        }
        let stats = compare(&hours, template, 0);
        if stats.historically_active_hours * 5 < hours.len() * 4 {
            *reasons
                .entry("missing_historical_activity_below_80_percent")
                .or_default() += 1;
            continue;
        }
        let Some(coverage) = current.coverage.get(key.source) else {
            *reasons
                .entry("missing_analysis_coverage_ineligible")
                .or_default() += 1;
            continue;
        };
        for (&hour, bucket) in &coverage.buckets {
            charge_comparison(&mut compared)?;
            if bucket.status == "conflicting_redaction_policy"
                || bucket
                    .comparison_scope()
                    .is_some_and(|(current_scope, policy)| {
                        current_scope == scope.0 && policy != scope.1
                    })
            {
                *reasons
                    .entry("missing_incompatible_redaction_policy")
                    .or_default() += 1;
                continue;
            }
            if !hourly(hour) || bucket.comparison_scope() != Some(scope) {
                *reasons
                    .entry("missing_analysis_coverage_ineligible")
                    .or_default() += 1;
                continue;
            }
            if !groups.contains_key(&(key, hour)) {
                if unresolved_match(&current_resources, key, hour, &mut compared)? {
                    *reasons.entry("missing_unresolved_attribution").or_default() += 1;
                    continue;
                }
                push_candidate(
                    &mut candidates,
                    Candidate {
                        key,
                        hour,
                        events: vec![],
                        historical: template.examples(Some(&hours)),
                        detectors: vec![Detector::Missing],
                        parameter_novelty_examples: BTreeMap::new(),
                        comparison: Some(Comparison { ..stats }),
                        scope_history_events: history
                            .scopes
                            .get(&(key.source, key.resource, scope))
                            .copied(),
                    },
                )?;
            }
        }
    }
    Ok((candidates, abstentions))
}

fn push_candidate<'a>(candidates: &mut Vec<Candidate<'a>>, candidate: Candidate<'a>) -> Result<()> {
    if candidates.len() == MAX_CANDIDATES {
        return Err(Error::Failed(
            "window exceeds investigation candidate limit",
        ));
    }
    candidates.push(candidate);
    Ok(())
}

#[derive(Default)]
struct Group<'a> {
    members: Vec<Candidate<'a>>,
    anchor_ns: i64,
    association: Option<&'static str>,
}

fn group_candidates(mut candidates: Vec<Candidate<'_>>) -> Vec<Group<'_>> {
    let start = |candidate: &Candidate<'_>| {
        candidate
            .events
            .first()
            .map_or_else(|| candidate.hour.saturating_mul(HOUR), |event| event.origin)
    };
    candidates.sort_by(|left, right| {
        start(left)
            .cmp(&start(right))
            .then(left.key.cmp(&right.key))
    });
    let mut latest = BTreeMap::new();
    let mut groups = Vec::<Group<'_>>::new();
    for candidate in candidates {
        let anchor = start(&candidate);
        let trace = candidate
            .events
            .first()
            .and_then(|event| event.trace.as_deref())
            .filter(|trace| {
                candidate
                    .events
                    .iter()
                    .all(|event| event.trace.as_deref() == Some(*trace))
            });
        let association = if candidate.key.isolated.is_some() {
            None
        } else if trace.is_some() {
            Some("source_scoped_trace_and_time")
        } else if candidate.key.resource.known_identity() {
            Some("known_resource_and_time")
        } else {
            None
        };
        let key = (candidate.key.source, candidate.key.resource, trace);
        let end = candidate.events.last().map(|event| event.origin);
        if let Some(end) = end
            && association.is_some()
            && end.saturating_sub(anchor) <= ASSOCIATION_NS
        {
            if let Some(&index) = latest.get(&key) {
                let group: &mut Group<'_> = &mut groups[index];
                if end.saturating_sub(group.anchor_ns) <= ASSOCIATION_NS
                    && group.members.len() < MAX_GROUP
                {
                    group.members.push(candidate);
                    group.association = association;
                    continue;
                }
            }
            latest.insert(key, groups.len());
        }
        groups.push(Group {
            members: vec![candidate],
            anchor_ns: anchor,
            association: None,
        });
    }
    groups
}

fn persist_group(
    transaction: &Transaction<'_>,
    analysis: i64,
    window: Window,
    data: &SnapshotData,
    historical: Option<&SnapshotData>,
    group: Group<'_>,
) -> Result<()> {
    let first = &group.members[0];
    let event = first
        .events
        .first()
        .or_else(|| first.historical.first())
        .ok_or(Error::Failed("missing finding evidence"))?;
    let finding_id = digest(&[
        b"finding-v1",
        &analysis.to_be_bytes(),
        &first.hour.to_be_bytes(),
        event.id.as_bytes(),
    ]);
    // Finding IDs address feedback within one analysis. The signal anchor
    // keeps tied findings in the same order when the snapshot is rerun.
    let sort_key = digest(&[
        b"finding-order-v1",
        &first.hour.to_be_bytes(),
        event.id.as_bytes(),
    ]);
    let resource: Value = serde_json::from_str(&event.resource_display)?;
    let mut score = Score {
        evidence_quality: 6,
        context: u8::from(group.association.is_some()) * 5,
        ..Score::default()
    };
    let mut signals = Vec::new();
    let mut next = BTreeSet::new();
    let mut all_detectors = BTreeSet::new();
    let mut references = BTreeSet::new();
    let mut samples = BTreeSet::new();
    for member in &group.members {
        let coverage = &data.coverage[member.key.source].buckets[&member.hour];
        let mut detectors = Vec::new();
        for detector in &member.detectors {
            all_detectors.insert(detector.code());
            detectors.push(detector.code());
            next.insert(detector.next_check());
            match detector {
                Detector::Severity => {
                    score.severity = score.severity.max(
                        member
                            .events
                            .iter()
                            .map(|event| event.high_severity())
                            .max()
                            .unwrap_or(0),
                    );
                }
                Detector::TemplateNovelty => score.novelty = score.novelty.max(18),
                Detector::ParameterNovelty => score.novelty = score.novelty.max(16),
                Detector::CountChange => {
                    if let Some(comparison) = &member.comparison {
                        let delta =
                            (comparison.observed_count as f64 - comparison.baseline_median).abs();
                        score.magnitude = score.magnitude.max(delta.ceil().min(20.0) as u8);
                    }
                }
                Detector::Missing => score.magnitude = score.magnitude.max(12),
            }
        }
        if member.events.len() >= 3 {
            score.recurrence = score.recurrence.max(5);
        }
        if coverage.scope.is_some() {
            score.evidence_quality = 10;
        }
        if member.comparison.is_some() {
            score.baseline_adequacy = 7;
        } else if member.scope_history_events.unwrap_or(0) >= MIN_HISTORY {
            score.baseline_adequacy = score.baseline_adequacy.max(4);
        }
        references.extend(member.events.iter().map(|event| ("analysis", &event.id)));
        references.extend(
            member
                .historical
                .iter()
                .map(|event| ("historical", &event.id)),
        );
        let primary = member
            .events
            .iter()
            .max_by_key(|event| event.high_severity())
            .or_else(|| member.historical.first())
            .ok_or(Error::Failed("missing finding evidence"))?;
        if samples.len() < 3 || primary.high_severity() > 0 {
            samples.insert(primary.id.as_str());
        }
        let historical_coverage: Vec<_> = historical
            .and_then(|history| history.coverage.get(member.key.source))
            .into_iter()
            .flat_map(|source| {
                member.historical.iter().filter_map(|event| {
                    source
                        .buckets
                        .get(&event.hour())
                        .map(|bucket| (&event.id, &bucket.declarations))
                })
            })
            .collect();
        signals.push(json!({
            "hour_start_unix_ns": member.hour.saturating_mul(HOUR), "template_id": member.key.template, "detectors": detectors,
            "observed_count": member.events.len(), "high_severity_count": member.events.iter().filter(|event| event.high_severity() > 0).count(),
            "comparison": member.comparison, "qualifying_scope_history_events": member.scope_history_events,
            "new_parameter_names": member.parameter_novelty_examples.keys().collect::<Vec<_>>(),
            "parameter_novelty_examples": member.parameter_novelty_examples,
            "coverage_status": coverage.status, "coverage_scope": coverage.scope,
            "coverage_import_ids": coverage.declarations,
            "historical_coverage_by_example": historical_coverage,
        }));
    }
    samples.extend(group.members.iter().flat_map(|member| {
        member
            .parameter_novelty_examples
            .values()
            .map(|example| example.event_id)
    }));
    let title = if all_detectors.contains("provisional_high_severity") {
        "High-severity log activity"
    } else if all_detectors.contains("missing_activity") {
        "Expected log activity absent"
    } else if all_detectors.contains("count_change") {
        "Log activity count changed"
    } else if all_detectors.contains("template_novelty") {
        "Previously unseen log template"
    } else {
        "Previously unseen log parameter"
    };
    let mut uncertainties = vec![
        "Investigation priority is a heuristic.",
        "Resource attribution may be incomplete.",
    ];
    if score.severity > 0 {
        uncertainties.push("Severity mapping is provisional and reflects supplied log levels.");
    }
    if group
        .members
        .iter()
        .flat_map(|member| &member.events)
        .any(|event| event.severity_conflict)
    {
        uncertainties.push(
            "Supplied severity fields disagree; the strongest recognized level is provisional.",
        );
    }
    if event.conflicting_process {
        uncertainties
            .push("The source reported conflicting PIDs for this host and process instance.");
    }
    if group.association.is_some() {
        uncertainties.push("Grouped observations are associated; causality is unknown.");
    }
    if all_detectors.contains("missing_activity") {
        uncertainties.push("Absence relies on the operator's export coverage declaration.");
    }
    let report = json!({
        "id": finding_id, "title": title, "investigation_priority": score.total(), "score_version": 1,
        "score_components": score,
        "score_reasons": {
            "severity":"Highest supplied level among member observations",
            "novelty":"Template or previously observed parameter name with a new value",
            "magnitude":"Absolute count deviation or coverage-qualified missing activity",
            "recurrence":"Three or more current records for a member signal",
            "context":"Scoped trace or known resource association within ten minutes",
            "evidence_quality":"Resolvable event evidence and eligible export coverage where available",
            "baseline_adequacy":"Comparable historical hours or qualifying source/resource sample"
        }, "source_id": first.key.source, "resource": resource, "window": window,
        "detectors": all_detectors, "observations": signals, "grouped": group.members.len() > 1,
        "association": group.association, "uncertainties": uncertainties, "manual_next_checks": next,
        "evidence_count": references.len(), "sample_event_ids": samples,
    });
    transaction
        .prepare_cached(
            "INSERT INTO findings(id,analysis,priority,report,sort_key) VALUES (?1,?2,?3,?4,?5)",
        )?
        .execute(params![
            finding_id,
            analysis,
            score.total(),
            serde_json::to_string(&report)?,
            sort_key
        ])?;
    let mut statement = transaction.prepare_cached("INSERT INTO evidence VALUES (?1,?2,?3)")?;
    for (kind, id) in references {
        statement.execute(params![finding_id, id, kind])?;
    }
    Ok(())
}

pub fn positive_id(id: i64) -> Result<()> {
    if id <= 0 {
        return Err(Error::Invalid("ID must be positive"));
    }
    Ok(())
}

pub fn check_finding_id(id: &str) -> Result<()> {
    if id.len() != 64
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(Error::Invalid("invalid finding ID"));
    }
    Ok(())
}

fn latest_import(transaction: &Transaction<'_>) -> Result<i64> {
    Ok(
        transaction.query_row("SELECT coalesce(max(id),0) FROM batches", [], |row| {
            row.get(0)
        })?,
    )
}

impl Store {
    pub fn build_baseline(&mut self, window: Window) -> Result<Value> {
        let transaction = self.write()?;
        let cutoff_import = latest_import(&transaction)?;
        let snapshot = Snapshot {
            window,
            cutoff_import,
        };
        let data = SnapshotData::load(&transaction, &snapshot, None, None)?;
        transaction.execute(
            "INSERT INTO baselines(start_ns,end_ns,cutoff) VALUES (?1,?2,?3)",
            params![window.from_unix_ns, window.to_unix_ns, cutoff_import],
        )?;
        let baseline_id = transaction.last_insert_rowid();
        transaction.commit()?;
        let coverage: BTreeMap<_, _> = data
            .coverage
            .iter()
            .map(|(source, coverage)| (source, coverage.summary()))
            .collect();
        Ok(json!({
            "schema_version": 1, "baseline_id": baseline_id, "snapshot": snapshot,
            "event_count": data.events.len(), "source_coverage": coverage,
            "status": if data.events.is_empty() { "no_historical_events" } else { "approved_snapshot" },
        }))
    }

    pub fn analyse(&mut self, baseline_id: Option<i64>, window: Window) -> Result<Value> {
        self.analyse_scoped(baseline_id, window, None)
    }

    /// Restrict both current and historical observations to one source when supplied.
    pub fn analyse_scoped(
        &mut self,
        baseline_id: Option<i64>,
        window: Window,
        source: Option<&str>,
    ) -> Result<Value> {
        if source.is_some_and(|value| !crate::identifier(value)) {
            return Err(Error::Invalid("invalid source ID"));
        }
        let transaction = self.write()?;
        let baseline = baseline_id
            .map(|id| -> Result<Snapshot> {
                positive_id(id)?;
                let (from, to, cutoff_import) = transaction
                    .query_row(
                        "SELECT start_ns,end_ns,cutoff FROM baselines WHERE id=?1",
                        [id],
                        |row| {
                            Ok((
                                row.get::<_, i64>(0)?,
                                row.get::<_, i64>(1)?,
                                row.get::<_, i64>(2)?,
                            ))
                        },
                    )
                    .optional()?
                    .ok_or(Error::Invalid("unknown baseline ID"))?;
                if to > window.from_unix_ns {
                    return Err(Error::Invalid("baseline must end by the analysis start"));
                }
                Ok(Snapshot {
                    window: Window::new(from, to)?,
                    cutoff_import,
                })
            })
            .transpose()?;
        let snapshot = Snapshot {
            window,
            cutoff_import: latest_import(&transaction)?,
        };
        let mut historical = baseline
            .as_ref()
            .map(|snapshot| SnapshotData::load(&transaction, snapshot, None, source))
            .transpose()?;
        let mut current = SnapshotData::load(&transaction, &snapshot, historical.as_ref(), source)?;
        isolate_conflicting_processes(
            historical
                .as_mut()
                .map_or(&mut [], |data| data.events.as_mut_slice()),
            &mut current.events,
        );
        let history = History::build(baseline.as_ref(), historical.as_ref(), &current)?;
        let (candidates, abstentions) = detect(
            &transaction,
            &current,
            window,
            &history,
            baseline_id.is_some(),
        )?;
        let groups = group_candidates(candidates);
        let source_coverage: BTreeMap<_, _> = current
            .coverage
            .iter()
            .map(|(source, coverage)| {
                let history = historical
                    .as_ref()
                    .and_then(|data| data.coverage.get(source))
                    .map(SourceCoverage::summary);
                (
                    source,
                    json!({"analysis": coverage.summary(), "baseline": history}),
                )
            })
            .collect();
        let status = if baseline.is_none() {
            "no_baseline_selected"
        } else if history.scopes.is_empty() {
            "insufficient_covered_history"
        } else if !current
            .coverage
            .values()
            .any(|source| source.buckets.values().any(|bucket| bucket.scope.is_some()))
        {
            "insufficient_analysis_coverage"
        } else {
            "evaluate_per_source_and_detector"
        };
        let report = json!({
            "schema_version": 1, "detector_version": 8, "snapshot": snapshot,
            "baseline_id": baseline_id, "baseline_snapshot": baseline, "baseline_state": status,
            "source_filter": source,
            "analysis_event_count": current.events.len(), "historical_event_count": historical.as_ref().map(|data| data.events.len()),
            "findings_count": groups.len(), "source_coverage": source_coverage, "detector_abstentions": abstentions,
            "analysis_data_state": if current.events.is_empty() { "no_events" } else { "observations_available" },
        });
        transaction.execute(
            "INSERT INTO analyses(start_ns,end_ns,cutoff,baseline,report) VALUES (?1,?2,?3,?4,?5)",
            params![
                window.from_unix_ns,
                window.to_unix_ns,
                snapshot.cutoff_import,
                baseline_id,
                serde_json::to_string(&report)?
            ],
        )?;
        let analysis_id = transaction.last_insert_rowid();
        for group in groups {
            persist_group(
                &transaction,
                analysis_id,
                window,
                &current,
                historical.as_ref(),
                group,
            )?;
        }
        transaction.commit()?;
        let mut report = report;
        report["analysis_id"] = json!(analysis_id);
        Ok(report)
    }

    pub fn findings(&mut self, analysis: i64, offset: i64) -> Result<Value> {
        positive_id(analysis)?;
        check_offset(offset)?;
        let transaction = self.connection.transaction()?;
        let metadata = analysis_report(&transaction, analysis)?;
        let (findings, next_offset) = {
            let mut statement = transaction.prepare(
                "SELECT report,feedback FROM findings WHERE analysis=?1
                 ORDER BY priority DESC,sort_key,id LIMIT ?2 OFFSET ?3",
            )?;
            let mut rows = statement.query(params![analysis, FINDING_PAGE + 1, offset])?;
            let mut findings = Vec::new();
            let mut next_offset = None;
            while let Some(row) = rows.next()? {
                if findings.len() == FINDING_PAGE {
                    next_offset = Some(offset + FINDING_PAGE as i64);
                    break;
                }
                let mut report = serde_json::from_str::<Value>(&row.get::<_, String>(0)?)?;
                report["assessment_class"] = json!(crate::assessment_class(&report));
                report["feedback"] = json!(row.get::<_, Option<String>>(1)?);
                report["representative_evidence"] =
                    Value::Array(gather_samples(&transaction, &report)?);
                findings.push(report);
            }
            (findings, next_offset)
        };
        transaction.commit()?;
        Ok(
            json!({"schema_version":1,"analysis":metadata,"findings":findings,"next_offset":next_offset}),
        )
    }

    pub fn explain(&mut self, id: &str, offset: i64) -> Result<Value> {
        check_finding_id(id)?;
        check_offset(offset)?;
        let transaction = self.connection.transaction()?;
        let (analysis, finding, feedback): (i64, String, Option<String>) = transaction
            .query_row(
                "SELECT analysis,report,feedback FROM findings WHERE id=?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?
            .ok_or(Error::Invalid("unknown finding ID"))?;
        let metadata = analysis_report(&transaction, analysis)?;
        let mut finding: Value = serde_json::from_str(&finding)?;
        finding["assessment_class"] = json!(crate::assessment_class(&finding));
        finding["feedback"] = json!(feedback);
        let samples = gather_samples(&transaction, &finding)?;
        let mut import_ids = BTreeSet::new();
        if let Some(observations) = finding["observations"].as_array() {
            for observation in observations {
                if let Some(ids) = observation["coverage_import_ids"].as_array() {
                    import_ids.extend(ids.iter().filter_map(Value::as_i64));
                }
                if let Some(examples) = observation["historical_coverage_by_example"].as_array() {
                    for example in examples {
                        if let Some(ids) = example[1].as_array() {
                            import_ids.extend(ids.iter().filter_map(Value::as_i64));
                        }
                    }
                }
            }
        }
        let declarations: Vec<_> = import_ids.into_iter().map(|id| -> Result<Value> {
            Ok(transaction.query_row(
                "SELECT source,scope,coverage_from,coverage_to,rejected FROM batches WHERE id=?1", [id], |row| {
                Ok(json!({"import_id":id,"source_id":row.get::<_,String>(0)?,"scope":row.get::<_,String>(1)?,
                    "from_unix_ns":row.get::<_,i64>(2)?,"to_unix_ns":row.get::<_,i64>(3)?,
                    "rejected_records":row.get::<_,i64>(4)?,"origin":"operator_declaration"}))
            })?)
        }).collect::<Result<_>>()?;
        let (references, next_offset) = {
            let mut statement = transaction.prepare(
                "SELECT kind,event FROM evidence WHERE finding=?1 ORDER BY kind,event LIMIT ?2 OFFSET ?3"
            )?;
            let mut rows = statement.query(params![id, EVIDENCE_PAGE + 1, offset])?;
            let mut references = Vec::new();
            let mut next_offset = None;
            while let Some(row) = rows.next()? {
                if references.len() == EVIDENCE_PAGE {
                    next_offset = Some(offset + EVIDENCE_PAGE as i64);
                    break;
                }
                references.push(json!({"kind":row.get::<_,String>(0)?,"record":event_record(&transaction,&row.get::<_,String>(1)?)?}));
            }
            (references, next_offset)
        };
        let context = crate::context::context(&transaction, id)?;
        transaction.commit()?;
        Ok(
            json!({"schema_version":1,"analysis":metadata,"finding":finding,"context":context,"representative_evidence":samples,
            "coverage_declarations":declarations,"evidence":references,"next_evidence_offset":next_offset}),
        )
    }

    pub fn feedback(&mut self, id: &str, status: &str) -> Result<Value> {
        check_finding_id(id)?;
        if !matches!(status, "reviewed" | "dismissed") {
            return Err(Error::Invalid("invalid feedback status"));
        }
        let transaction = self.write()?;
        if transaction.execute(
            "UPDATE findings SET feedback=?2 WHERE id=?1",
            params![id, status],
        )? != 1
        {
            return Err(Error::Invalid("unknown finding ID"));
        }
        transaction.commit()?;
        Ok(json!({"schema_version":1,"finding_id":id,"feedback":status}))
    }
}

pub fn check_offset(offset: i64) -> Result<()> {
    if !(0..=1_000_000).contains(&offset) {
        return Err(Error::Invalid("offset must be between 0 and 1000000"));
    }
    Ok(())
}

fn analysis_report(transaction: &Transaction<'_>, analysis: i64) -> Result<Value> {
    let report: String = transaction
        .query_row(
            "SELECT report FROM analyses WHERE id=?1",
            [analysis],
            |row| row.get(0),
        )
        .optional()?
        .ok_or(Error::Invalid("unknown analysis ID"))?;
    let mut report: Value = serde_json::from_str(&report)?;
    report["analysis_id"] = json!(analysis);
    Ok(report)
}

fn gather_samples(transaction: &Transaction<'_>, report: &Value) -> Result<Vec<Value>> {
    let ids = report["sample_event_ids"]
        .as_array()
        .ok_or(Error::Failed("invalid finding samples"))?;
    ids.iter()
        .map(|id| {
            event_record(
                transaction,
                id.as_str().ok_or(Error::Failed("invalid sample ID"))?,
            )
        })
        .collect()
}

pub(crate) fn event_record(transaction: &Transaction<'_>, id: &str) -> Result<Value> {
    let record = transaction.prepare_cached(
        "SELECT e.source,s.adapter,e.batch,e.position,e.origin_ns,e.observed_ns,b.imported_ns,
            e.resource,e.template,e.parameters,e.facts,e.trace,e.severity,e.sample
         FROM events e JOIN batches b ON b.id=e.batch JOIN sources s ON s.id=e.source WHERE e.id=?1"
    )?.query_row([id], |row| {
        Ok(json!({
            "event_id": id, "source_id":row.get::<_,String>(0)?, "adapter":row.get::<_,String>(1)?,
            "import_id":row.get::<_,i64>(2)?, "input_position":row.get::<_,i64>(3)?,
            "origin_unix_ns":row.get::<_,i64>(4)?, "observed_unix_ns":row.get::<_,Option<i64>>(5)?,
            "imported_unix_ns":row.get::<_,i64>(6)?, "resource":row.get::<_,String>(7)?,
            "template_id":row.get::<_,String>(8)?, "parameters":row.get::<_,String>(9)?,
            "facts":row.get::<_,String>(10)?, "trace_id":row.get::<_,Option<String>>(11)?,
            "severity":row.get::<_,String>(12)?, "redacted_sample":row.get::<_,String>(13)?,
        }))
    })?;
    let mut record = record;
    for key in ["resource", "parameters", "facts"] {
        record[key] = serde_json::from_str(
            record[key]
                .as_str()
                .ok_or(Error::Failed("invalid event evidence"))?,
        )?;
    }
    Ok(record)
}
