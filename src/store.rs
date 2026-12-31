use crate::{Error, ImportOptions, Result};
use rusqlite::OptionalExtension;
use rusqlite::{Connection, Transaction, TransactionBehavior};
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(target_os = "macos")]
mod macos_acl;

pub struct Store {
    pub(crate) connection: Connection,
    pub(crate) local_key: Vec<u8>,
    path: PathBuf,
}

impl Store {
    pub fn open(path: Option<&Path>) -> Result<Self> {
        Self::open_with_inputs(path, None)
    }

    pub(crate) fn open_with_inputs(
        path: Option<&Path>,
        inputs: Option<&ImportOptions<'_>>,
    ) -> Result<Self> {
        let path = match path {
            Some(path) => std::path::absolute(path)?,
            None => std::path::absolute("specula.sqlite3")?,
        };
        if let Some(inputs) = inputs {
            reject_input_collisions(&path, inputs)?;
        }
        prepare_file(&path)?;
        let mut connection =
            Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.execute_batch(
            "PRAGMA foreign_keys=ON;
             PRAGMA trusted_schema=OFF;
             PRAGMA synchronous=FULL;
             PRAGMA temp_store=MEMORY;
             PRAGMA cache_spill=OFF;
             PRAGMA page_size=4096;",
        )?;
        // Setting journal_mode could rewrite an unrelated WAL database.
        let mode: String = connection.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
        if mode != "delete" {
            return Err(Error::Failed("unsupported store transaction mode"));
        }
        let page_size: u32 = connection.query_row("PRAGMA page_size", [], |row| row.get(0))?;
        if page_size != 4096 {
            return Err(Error::Failed("unsupported store page size"));
        }
        // At most 240 MiB of pages plus one rollback copy and its page headers.
        // With spilling disabled, the single atomic write has one journal segment.
        let cap: u32 = connection.query_row("PRAGMA max_page_count=61440", [], |row| row.get(0))?;
        if cap != 61440 {
            return Err(Error::Failed("store exceeds capacity"));
        }

        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: u32 = transaction.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        match version {
            0 => {
                // user_version defaults to zero even in populated SQLite databases.
                // Check under the same writer lock as initialization.
                let in_use: bool = transaction.query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_schema) OR
                            (SELECT application_id FROM pragma_application_id) <> 0",
                    [],
                    |row| row.get(0),
                )?;
                if in_use {
                    return Err(Error::Failed("expected an empty database or Specula store"));
                }
                transaction.execute_batch(include_str!("schema.sql"))?;
                let mut key = [0u8; 32];
                getrandom::fill(&mut key)
                    .map_err(|_| Error::Failed("local randomness unavailable"))?;
                transaction.execute("INSERT INTO settings VALUES ('local_key', ?1)", [&key[..]])?;
            }
            1 => {
                return Err(Error::Failed(
                    "prerelease store may contain unmasked data; use a fresh database and reimport",
                ));
            }
            2 => {
                return Err(Error::Failed(
                    "prerelease store lacks redaction policies and full templates; use a fresh database and reimport",
                ));
            }
            3 => {
                return Err(Error::Failed(
                    "prerelease store lacks distinct resource identities; use a fresh database and reimport",
                ));
            }
            4 | 5 => {
                return Err(Error::Failed(
                    "prerelease store may contain unmasked quoted credentials or incomplete executable identity; use a fresh database and reimport",
                ));
            }
            6 => {
                return Err(Error::Failed(
                    "prerelease store may contain unmasked authorization or escaped credentials; use a fresh database and reimport",
                ));
            }
            7 => {
                return Err(Error::Failed(
                    "prerelease store may contain unmasked overlapping credentials; use a fresh database and reimport",
                ));
            }
            8 => {
                return Err(Error::Failed(
                    "prerelease store may contain unmasked nested credentials or invalid coverage; use a fresh database and reimport",
                ));
            }
            9 => {
                return Err(Error::Failed(
                    "prerelease store may contain truncated timestamps; use a fresh database and reimport",
                ));
            }
            10 => {
                return Err(Error::Failed(
                    "prerelease store may lack conflicting severity evidence or contain merged process findings; use a fresh database and reimport",
                ));
            }
            11 => {
                return Err(Error::Failed(
                    "prerelease store may contain findings that combined records with redacted PIDs; use a fresh database and reimport",
                ));
            }
            12 => {
                return Err(Error::Failed(
                    "prerelease store may contain rounded record identities; use a fresh database and reimport",
                ));
            }
            13 => {
                return Err(Error::Failed(
                    "prerelease store may contain associations or historical comparisons based on blank identifiers; use a fresh database and reimport",
                ));
            }
            14 => {
                return Err(Error::Failed(
                    "prerelease store may contain records or findings based on blank event IDs or destinations; use a fresh database and reimport",
                ));
            }
            15 | 16 => {
                return Err(Error::Failed(
                    "prerelease store may contain unmasked multiline credentials; use a fresh database and reimport",
                ));
            }
            17 => {
                return Err(Error::Failed(
                    "prerelease store may contain unmasked OAuth credentials; use a fresh database and reimport",
                ));
            }
            18 => {
                return Err(Error::Failed(
                    "prerelease store uses incompatible request templates; use a fresh database and reimport",
                ));
            }
            19 => {
                return Err(Error::Failed(
                    "prerelease store may contain unmasked query credentials; use a fresh database and reimport",
                ));
            }
            20 => {
                return Err(Error::Failed(
                    "prerelease store lacks overlap fingerprints for changes in event ID availability; use a fresh database and reimport",
                ));
            }
            21 | 22 => {
                return Err(Error::Failed(
                    "prerelease store may contain unmasked URL passwords; use a fresh database and reimport",
                ));
            }
            23 => {
                return Err(Error::Failed(
                    "prerelease store may contain malformed macOS timestamps; use a fresh database and reimport",
                ));
            }
            24 => {
                return Err(Error::Failed(
                    "prerelease store may contain invalid timestamp offsets or generic PID attribution; use a fresh database and reimport",
                ));
            }
            25 => {}
            _ => return Err(Error::Failed("unsupported store schema version")),
        }
        let local_key = transaction.query_row(
            "SELECT value FROM settings WHERE key='local_key'",
            [],
            |row| row.get(0),
        )?;
        transaction.commit()?;
        Ok(Self {
            connection,
            local_key,
            path,
        })
    }

    pub(crate) fn write(&mut self) -> Result<Transaction<'_>> {
        validate_store_files(&self.path)?;
        Ok(self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?)
    }
}

#[cfg(unix)]
fn private(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid reads the current process identity and has no arguments.
    metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o077 == 0
}

#[cfg(not(unix))]
fn private(_: &fs::Metadata) -> bool {
    false
}

fn prepare_file(path: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    macos_acl::reject_inheritable_acl(path)?;

    // SQLite may delete an apparent rollback journal as soon as it opens
    // the database. Only an existing database can have recovery files.
    if !path.try_exists()? {
        for (suffix, candidate) in store_files(path) {
            if suffix.is_empty() {
                continue;
            }
            match fs::symlink_metadata(candidate) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
                // A concurrent initializer may have created the store meanwhile.
                Ok(_) if path.try_exists()? => break,
                Ok(_) => return Err(Error::Failed("new store has an existing SQLite sidecar")),
            }
        }
    }

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    validate_store_files(path)
}

fn store_files(path: &Path) -> impl Iterator<Item = (&'static str, PathBuf)> {
    ["", "-journal", "-wal", "-shm"]
        .into_iter()
        .map(move |suffix| {
            let mut candidate = path.as_os_str().to_owned();
            candidate.push(suffix);
            (suffix, PathBuf::from(candidate))
        })
}

fn reject_input_collisions(path: &Path, inputs: &ImportOptions<'_>) -> Result<()> {
    // SQLite can remove a rollback journal during open. Compare existing file
    // identities before even creating the database, including input aliases.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let identity = |file: fs::Metadata| (file.dev(), file.ino());
        let export = identity(fs::metadata(inputs.path)?);
        let manifest = inputs.coverage.map(fs::metadata).transpose()?.map(identity);
        for (_, candidate) in store_files(path) {
            let id = match fs::metadata(candidate) {
                Ok(file) => identity(file),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            };
            if id == export || Some(id) == manifest {
                return Err(Error::Invalid("input overlaps database or SQLite sidecar"));
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    Err(Error::Failed("cannot verify local file identity"))
}

// SQLite may unlink a non-journal even during a read. Recognize the bundled
// pager's writeJournalHdr layout before giving SQLite access to this path.
fn validate_rollback_journal(database: &Path, journal: &Path) -> Result<()> {
    use std::io::Read;

    const MAGIC: [u8; 8] = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];
    const INVALID: Error = Error::Failed("unrecognized rollback journal; check store path");
    let mut file = match fs::File::open(journal) {
        Ok(file) => file,
        // A concurrent writer may have finished since the metadata check.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let mut header = [0u8; 28];
    // Allow a concurrent writer to finish creating the first sector.
    let mut length = file.metadata()?.len();
    if length < header.len() as u64 {
        std::thread::sleep(Duration::from_millis(10));
        length = file.metadata()?.len();
    }
    if length < header.len() as u64 {
        return Err(INVALID);
    }
    file.read_exact(&mut header)?;
    let length = file.metadata()?.len();
    // Until sync, the magic and record count can both be zero. A killed
    // writer can leave this form even when the transaction never committed.
    let pending = header[..12] == [0; 12];
    let records = u32::from_be_bytes(header[8..12].try_into().unwrap());
    let original_pages = u32::from_be_bytes(header[16..20].try_into().unwrap());
    let sector = u32::from_be_bytes(header[20..24].try_into().unwrap());
    let page = u32::from_be_bytes(header[24..28].try_into().unwrap());
    if (!pending && header[..8] != MAGIC)
        || page != 4096
        || !sector.is_power_of_two()
        || !(32..=65536).contains(&sector)
        || length < u64::from(sector)
        // Each synced record includes a page number and checksum. SQLite
        // reserves u32::MAX for journals whose count is inferred from size.
        || (records != u32::MAX
            && u64::from(records) * (u64::from(page) + 8) > length - u64::from(sector))
        || u64::from(original_pages) * u64::from(page) > fs::metadata(database)?.len()
    {
        return Err(INVALID);
    }
    Ok(())
}

fn validate_store_files(path: &Path) -> Result<()> {
    // SQLite creates sidecars itself, so the directory must be safe before
    // beginning a transaction, even if the existing database has no ACL.
    #[cfg(target_os = "macos")]
    macos_acl::reject_inheritable_acl(path)?;

    for (suffix, candidate) in store_files(path) {
        match fs::symlink_metadata(&candidate) {
            Ok(metadata) if metadata.is_file() && private(&metadata) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if metadata.nlink() != 1 {
                        return Err(Error::Failed("store files require a single link"));
                    }
                }
                if matches!(suffix, "-wal" | "-shm") {
                    return Err(Error::Failed("unsupported store transaction mode"));
                }
                #[cfg(target_os = "macos")]
                macos_acl::reject_extended_acl(Path::new(&candidate))?;
                if suffix == "-journal" {
                    validate_rollback_journal(path, &candidate)?;
                }
            }
            Err(error) if !suffix.is_empty() && error.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(Error::Failed("store files must be private regular files")),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Store;
    use crate::{Adapter, Error, ImportOptions, InputFormat};
    use std::io::Write;

    #[test]
    fn full_database_rolls_back_and_can_retry() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("local.db");
        let export = directory.path().join("synthetic.ndjson");
        let mut output = std::io::BufWriter::new(std::fs::File::create(&export).unwrap());
        for id in 0..800 {
            writeln!(output, "{{\"timestamp\":\"2025-01-01T00:00:00Z\",\"message\":\"{}\",\"event_id\":\"event-{id}\"}}", "x".repeat(480)).unwrap();
        }
        output.flush().unwrap();
        let mut store = Store::open(Some(&path)).unwrap();
        let initial: u32 = store
            .connection
            .query_row("PRAGMA page_count", [], |row| row.get(0))
            .unwrap();
        let cap: u32 = store
            .connection
            .query_row("PRAGMA max_page_count", [], |row| row.get(0))
            .unwrap();
        assert_eq!(cap, 61_440);
        store
            .connection
            .pragma_update(None, "max_page_count", initial + 6)
            .unwrap();
        let options = || ImportOptions {
            input_format: InputFormat::Auto,
            adapter: Adapter::Json,
            source: "sample",
            path: &export,
            coverage: None,
            redact_fields: &[],
        };
        assert!(matches!(
            store.import(options()),
            Err(Error::Failed("storage capacity reached"))
        ));
        for table in ["batches", "sources", "events", "owned_observations"] {
            let count: i64 = store
                .connection
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(count, 0);
        }
        drop(store);
        let mut store = Store::open(Some(&path)).unwrap();
        assert_eq!(
            store.import(options()).unwrap()["accounting"]["accepted"],
            800
        );
    }
}

impl Store {
    /// Bound a guided investigation to the events associated with an import.
    pub fn import_window(&self, batch: i64) -> Result<Option<crate::Window>> {
        let (first, last): (Option<i64>, Option<i64>) = self.connection.query_row(
            "SELECT min(origin_ns), max(origin_ns) FROM events WHERE batch=?1",
            [batch],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        match (first, last) {
            (Some(first), Some(last)) => {
                let end = last
                    .checked_add(1)
                    .ok_or(crate::Error::Invalid("timestamp outside supported range"))?;
                let start = first.max(end.saturating_sub(31 * crate::HOUR * 24));
                Ok(Some(crate::Window::new(start, end)?))
            }
            _ => Ok(None),
        }
    }
}

impl Store {
    /// Return a small redacted preview from the selected import.
    pub fn import_preview(&mut self, batch: i64) -> Result<Vec<serde_json::Value>> {
        let transaction = self.connection.transaction()?;
        let ids = {
            let mut statement = transaction.prepare(
                "SELECT id FROM events WHERE batch=?1 ORDER BY origin_ns DESC,id LIMIT 5",
            )?;
            statement
                .query_map([batch], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        ids.iter()
            .map(|id| crate::analysis::event_record(&transaction, id))
            .collect()
    }
}

impl Store {
    /// Summarize common redacted templates within the imported batch.
    pub fn import_patterns(&self, batch: i64) -> Result<Vec<serde_json::Value>> {
        let mut statement = self.connection.prepare(
            "SELECT count(*),min(sample) FROM events WHERE batch=?1
             GROUP BY template ORDER BY count(*) DESC,template LIMIT 8",
        )?;
        let rows = statement.query_map([batch], |row| {
            let sample = row.get::<_,String>(1)?;
            Ok(serde_json::json!({"count":row.get::<_,i64>(0)?, "label":crate::textlog::summary_label(&sample), "sample":sample}))
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }
}

impl Store {
    /// Count explicit log levels and retrieve a bounded set of attention samples.
    pub fn import_attention(&self, batch: i64) -> Result<serde_json::Value> {
        let mut counts = serde_json::Map::new();
        let mut statement = self
            .connection
            .prepare("SELECT severity,count(*) FROM events WHERE batch=?1 GROUP BY severity")?;
        let mut rows = statement.query([batch])?;
        while let Some(row) = rows.next()? {
            counts.insert(
                row.get::<_, String>(0)?,
                serde_json::json!(row.get::<_, i64>(1)?),
            );
        }
        let unique: i64 = self.connection.query_row(
            "SELECT count(DISTINCT template) FROM events WHERE batch=?1",
            [batch],
            |row| row.get(0),
        )?;
        let mut statement = self.connection.prepare(
            "SELECT origin_ns,severity,sample FROM events WHERE batch=?1
             AND severity IN ('warning','error','critical')
             ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'error' THEN 1 ELSE 2 END,
             origin_ns DESC,id LIMIT 5",
        )?;
        let samples = statement
            .query_map([batch], |row| {
                Ok(serde_json::json!({"timestamp_ns":row.get::<_,i64>(0)?,
                "severity":row.get::<_,String>(1)?, "sample":row.get::<_,String>(2)?}))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(serde_json::json!({"levels":counts, "unique_patterns":unique, "samples":samples}))
    }
}

impl Store {
    /// Suggest an earlier operator-attested export for review. This does not
    /// approve a baseline or assert that detector-specific history is sufficient.
    pub fn baseline_candidate(
        &self,
        source: &str,
        window: crate::Window,
    ) -> Result<Option<serde_json::Value>> {
        let candidate: Option<(i64, i64, i64)> = self
            .connection
            .query_row(
                "SELECT b.coverage_from,b.coverage_to,count(DISTINCT o.event)
             FROM batches b JOIN owned_observations o ON o.batch=b.id
             JOIN events e ON e.id=o.event
             WHERE b.source=?1 AND b.scope IS NOT NULL AND b.rejected=0
               AND b.coverage_to<=?2 AND b.coverage_to-b.coverage_from<=?3
               AND e.origin_ns>=b.coverage_from AND e.origin_ns<b.coverage_to
             GROUP BY b.id HAVING count(DISTINCT o.event)>=10
             ORDER BY b.coverage_to DESC LIMIT 1",
                rusqlite::params![source, window.from_unix_ns, 31 * crate::HOUR * 24],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        Ok(candidate.map(|(from, to, count)| {
            serde_json::json!({
                "from":chrono::DateTime::from_timestamp_nanos(from).to_rfc3339(),
                "to":chrono::DateTime::from_timestamp_nanos(to).to_rfc3339(),
                "events":count
            })
        }))
    }
}

impl Store {
    /// Preview or remove investigation data while preserving the store schema and key.
    pub fn clear_data(&mut self, confirmed: bool) -> Result<serde_json::Value> {
        fn counts(connection: &rusqlite::Connection) -> Result<serde_json::Value> {
            let mut counts = serde_json::Map::new();
            for table in [
                "sources",
                "batches",
                "events",
                "analyses",
                "findings",
                "baselines",
            ] {
                let count: i64 =
                    connection.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                        row.get(0)
                    })?;
                counts.insert(table.to_owned(), serde_json::json!(count));
            }
            Ok(serde_json::Value::Object(counts))
        }
        let before_bytes = fs::metadata(&self.path)?.len();
        if !confirmed {
            // Estimate the compacted empty store using the same schema and key size.
            let empty = rusqlite::Connection::open_in_memory()?;
            empty.execute_batch(include_str!("schema.sql"))?;
            empty.execute(
                "INSERT INTO settings VALUES ('local_key', zeroblob(32))",
                [],
            )?;
            let pages: u64 = empty.query_row("PRAGMA page_count", [], |r| r.get(0))?;
            let page_size: u64 = empty.query_row("PRAGMA page_size", [], |r| r.get(0))?;
            let estimated = before_bytes.saturating_sub(pages.saturating_mul(page_size));
            return Ok(serde_json::json!({"schema_version":1,"status":"preview",
                "counts":counts(&self.connection)?,"before_bytes":before_bytes,
                "estimated_reclaim_bytes":estimated,
                "note":"Estimate for the main SQLite file after compaction. Run clear --yes to permanently remove this data."}));
        }
        self.connection.execute_batch("PRAGMA secure_delete=ON")?;
        let tx = self.write()?;
        let counts = counts(&tx)?;
        tx.execute_batch(
            "DELETE FROM evidence; DELETE FROM findings; DELETE FROM analyses;
             DELETE FROM baselines; DELETE FROM owned_observations; DELETE FROM overlap;
             DELETE FROM rejections; DELETE FROM events; DELETE FROM batches; DELETE FROM sources;",
        )?;
        tx.commit()?;
        // VACUUM needs free disk space. The deletion has already committed if it fails.
        let compacted = self.connection.execute_batch("VACUUM").is_ok();
        let after_bytes = fs::metadata(&self.path).ok().map(|m| m.len());
        let reclaimed_bytes = after_bytes.map(|after| before_bytes.saturating_sub(after));
        Ok(
            serde_json::json!({"schema_version":1,"status":"cleared","counts":counts,
            "before_bytes":before_bytes,"after_bytes":after_bytes,"reclaimed_bytes":reclaimed_bytes,
            "compacted":compacted,"note":if compacted { "Store space reclaimed." }
            else { "Data was cleared but compaction failed. Retry compaction when space is available." }}),
        )
    }
}
