CREATE TABLE settings (
    key TEXT PRIMARY KEY,
    value BLOB NOT NULL
) WITHOUT ROWID;
CREATE TABLE sources (
    id TEXT PRIMARY KEY,
    adapter TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE batches (
    id INTEGER PRIMARY KEY,
    source TEXT NOT NULL REFERENCES sources,
    fingerprint TEXT NOT NULL,
    context TEXT NOT NULL,
    redaction_policy TEXT NOT NULL,
    imported_ns INTEGER NOT NULL,
    coverage_from INTEGER,
    coverage_to INTEGER,
    scope TEXT,
    accepted INTEGER NOT NULL DEFAULT 0,
    duplicates INTEGER NOT NULL DEFAULT 0,
    rejected INTEGER NOT NULL DEFAULT 0,
    unlocated_rejection INTEGER NOT NULL DEFAULT 0,
    uncertain_overlaps INTEGER NOT NULL DEFAULT 0,
    UNIQUE(source, fingerprint, context)
);
CREATE INDEX batches_source ON batches(source, id);
CREATE INDEX batches_unbounded_parse_loss ON batches(source, id)
    WHERE unlocated_rejection=1 OR (scope IS NULL AND rejected>0);
CREATE TABLE rejections (
    batch INTEGER NOT NULL REFERENCES batches,
    position INTEGER NOT NULL,
    reason TEXT NOT NULL,
    conflicting_origin_ns INTEGER,
    PRIMARY KEY(batch, position)
) WITHOUT ROWID;
CREATE INDEX rejections_conflicting_origin ON rejections(conflicting_origin_ns, batch)
    WHERE conflicting_origin_ns IS NOT NULL;
CREATE TABLE events (
    id TEXT PRIMARY KEY,
    batch INTEGER NOT NULL REFERENCES batches,
    source TEXT NOT NULL REFERENCES sources,
    position INTEGER NOT NULL,
    origin_ns INTEGER NOT NULL,
    observed_ns INTEGER,
    content_key TEXT NOT NULL,
    overlap_key TEXT NOT NULL,
    explicit_id INTEGER NOT NULL,
    resource TEXT NOT NULL,
    template TEXT NOT NULL,
    parameters TEXT NOT NULL,
    facts TEXT NOT NULL,
    trace TEXT,
    severity TEXT NOT NULL,
    sample TEXT NOT NULL,
    resource_identity TEXT NOT NULL
) WITHOUT ROWID;
CREATE INDEX events_time ON events(origin_ns, id);
CREATE INDEX events_overlap ON events(source, overlap_key, explicit_id);
CREATE TABLE owned_observations (
    batch INTEGER NOT NULL REFERENCES batches,
    event TEXT NOT NULL REFERENCES events,
    PRIMARY KEY(batch, event)
) WITHOUT ROWID;
CREATE TABLE overlap (
    batch INTEGER NOT NULL REFERENCES batches,
    origin_ns INTEGER NOT NULL,
    PRIMARY KEY(batch, origin_ns)
) WITHOUT ROWID;
CREATE TABLE baselines (
    id INTEGER PRIMARY KEY,
    start_ns INTEGER NOT NULL,
    end_ns INTEGER NOT NULL,
    cutoff INTEGER NOT NULL
);
CREATE TABLE analyses (
    id INTEGER PRIMARY KEY,
    start_ns INTEGER NOT NULL,
    end_ns INTEGER NOT NULL,
    cutoff INTEGER NOT NULL,
    baseline INTEGER REFERENCES baselines,
    report TEXT NOT NULL
);
CREATE TABLE findings (
    id TEXT PRIMARY KEY,
    analysis INTEGER NOT NULL REFERENCES analyses,
    priority INTEGER NOT NULL,
    report TEXT NOT NULL,
    feedback TEXT CHECK(feedback IN ('reviewed', 'dismissed')),
    sort_key TEXT NOT NULL DEFAULT ''
) WITHOUT ROWID;
CREATE INDEX findings_order ON findings(analysis, priority DESC, sort_key, id);
CREATE TABLE evidence (
    finding TEXT NOT NULL REFERENCES findings,
    event TEXT NOT NULL REFERENCES events,
    kind TEXT NOT NULL CHECK(kind IN ('analysis', 'historical')),
    PRIMARY KEY(finding, kind, event)
) WITHOUT ROWID;
PRAGMA user_version = 25;
CREATE INDEX observations_event ON owned_observations(event, batch);
CREATE INDEX events_source_time ON events(source, origin_ns);
