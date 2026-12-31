use crate::{Error, ImportOptions, Result};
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
            None => default_path()?,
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

fn default_path() -> Result<PathBuf> {
    let home =
        PathBuf::from(std::env::var_os("HOME").ok_or(Error::Invalid("set HOME or supply --db"))?);
    #[cfg(target_os = "macos")]
    let root = home.join("Library/Application Support");
    #[cfg(not(target_os = "macos"))]
    let root = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| home.join(".local/share"));
    fs::create_dir_all(&root)?;
    let directory = root.join("specula");
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(&directory) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    let metadata = fs::symlink_metadata(&directory)?;
    if !metadata.is_dir() || !private(&metadata) {
        return Err(Error::Failed("default store directory must be private"));
    }
    #[cfg(target_os = "macos")]
    macos_acl::reject_extended_acl(&directory)?;
    Ok(directory.join("specula.sqlite3"))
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
