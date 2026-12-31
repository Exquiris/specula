use serde_json::Value;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

fn specula(db: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_specula"));
    command.arg("--db").arg(db);
    command
}

fn import(db: &Path, path: &Path) -> Command {
    let mut command = specula(db);
    command
        .args(["import", "--source", "json", "--source-id", "synthetic"])
        .arg(path);
    command
}

fn report(output: Output) -> Value {
    assert!(output.status.success(), "{:?}", output.stderr);
    serde_json::from_slice(&output.stdout).unwrap()
}

fn events(db: &Path) -> usize {
    let connection = rusqlite::Connection::open(db).unwrap();
    connection
        .query_row("SELECT count(*) FROM events", [], |row| row.get(0))
        .unwrap()
}

fn write_records(path: &Path, count: usize) {
    let mut writer = BufWriter::new(File::create(path).unwrap());
    for index in 0..count {
        writeln!(writer, "{{\"timestamp\":\"2025-01-01T00:00:00Z\",\"message\":\"testing local import\",\"event_id\":\"event-{index}\"}}").unwrap();
    }
    writer.flush().unwrap();
}

#[cfg(unix)]
#[test]
fn import_preserves_exports_and_manifests_that_collide_with_store_files() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    for suffix in ["", "-journal", "-wal", "-shm"] {
        for manifest_collision in [false, true] {
            let folder = tempfile::tempdir().unwrap();
            let db = folder.path().join("demo");
            let conflict = folder.path().join(format!("demo{suffix}"));
            let (export, manifest) = if manifest_collision {
                (folder.path().join("records"), conflict)
            } else {
                (conflict, folder.path().join("coverage"))
            };
            let records = if export == db {
                ""
            } else {
                "{\"timestamp\":\"2025-01-01T00:00:00Z\",\"message\":\"synthetic\"}\n"
            };
            let declaration = r#"{"from":"2025-01-01T00:00:00Z","to":"2025-01-01T01:00:00Z","scope":"all","complete":true}"#;
            for (path, contents) in [(&export, records), (&manifest, declaration)] {
                fs::write(path, contents).unwrap();
                fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
            }
            let alias = folder.path().join("export-alias");
            symlink(&export, &alias).unwrap();
            let output = import(&db, &alias)
                .arg("--coverage")
                .arg(&manifest)
                .output()
                .unwrap();
            assert_eq!(fs::read_to_string(&export).unwrap(), records);
            assert_eq!(fs::read_to_string(&manifest).unwrap(), declaration);
            if !suffix.is_empty() {
                assert!(!db.exists());
            }
            assert_eq!(output.status.code(), Some(2));
            assert!(String::from_utf8_lossy(&output.stderr).contains("overlaps"));
        }
    }
}

#[cfg(unix)]
#[test]
fn new_store_preserves_unrelated_rollback_journal_path() {
    use std::os::unix::fs::PermissionsExt;

    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("new");
    let journal = folder.path().join("new-journal");
    let export = folder.path().join("empty.ndjson");
    let records = "{\"timestamp\":\"2025-01-01T00:00:00Z\",\"message\":\"synthetic\"}\n";
    fs::write(&journal, records).unwrap();
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&export, "").unwrap();

    let output = import(&db, &export).output().unwrap();
    assert_eq!(fs::read_to_string(&journal).unwrap(), records);
    assert!(!db.exists());
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("sidecar"));

    fs::rename(&journal, folder.path().join("saved.ndjson")).unwrap();
    assert_eq!(
        report(import(&db, &export).output().unwrap())["accounting"]["accepted"],
        0
    );
}

#[test]
fn fatal_framing_capacity_and_invalid_arguments_have_safe_diagnostics() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("store");
    let malformed = folder.path().join("synthetic-sensitive-filename");
    fs::write(&malformed, r#"[{"timestamp":"2025-01-01T00:00:00Z","message":"local test"},{"message":"synthetic-sensitive-value"}"#).unwrap();
    let output = import(&db, &malformed).output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("synthetic-sensitive"));
    assert_eq!(events(&db), 0);

    let ambiguous = folder.path().join("ambiguous");
    fs::write(&ambiguous, r#"{"timestamp":"2025-01-01T00:00:00Z","message":"sample","attributes":{"destination_port":443,"destination_port":80}}"#).unwrap();
    let rejected = report(import(&db, &ambiguous).output().unwrap());
    assert_eq!(rejected["accounting"]["rejected"], 1);
    assert_eq!(rejected["accounting"]["rejection_examples"][0][0], 1);
    assert_eq!(events(&db), 0);

    let too_large = folder.path().join("oversized");
    File::create(&too_large)
        .unwrap()
        .set_len(64 * 1024 * 1024 + 1)
        .unwrap();
    assert_eq!(
        import(&db, &too_large).output().unwrap().status.code(),
        Some(1)
    );
    assert_eq!(events(&db), 0);

    let invalid = specula(&db)
        .arg("synthetic-sensitive-argument")
        .output()
        .unwrap();
    assert_eq!(invalid.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&invalid.stderr).contains("synthetic-sensitive"));
}

#[test]
fn prerelease_store_requires_a_fresh_import() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("store");
    let input = folder.path().join("records");
    write_records(&input, 1);
    report(import(&db, &input).output().unwrap());
    let connection = rusqlite::Connection::open(&db).unwrap();
    for version in 1..=24 {
        connection
            .pragma_update(None, "user_version", version)
            .unwrap();
        let original = fs::read(&db).unwrap();
        let output = import(&db, &input).output().unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr).contains("use a fresh database"));
        assert!(output.stdout.is_empty());
        assert_eq!(fs::read(&db).unwrap(), original);
    }
}

#[cfg(target_os = "macos")]
#[test]
fn macos_acls_block_database_and_journal_access() {
    use std::os::unix::fs::PermissionsExt;

    let folder = tempfile::tempdir().unwrap();
    let input = folder.path().join("records");
    write_records(&input, 1);
    let directory = folder.path().join("database-directory");
    fs::create_dir(&directory).unwrap();
    let db = directory.join("store");
    let journal = directory.join("store-journal");
    let set_acl = |rule: &str, path: &Path| {
        let output = Command::new("/bin/chmod")
            .args(["+a", rule])
            .arg(path)
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", output.stderr);
    };
    let reject = |output: Output, reason: &str| {
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains(reason));
    };
    set_acl("everyone allow read,file_inherit", &directory);
    let inherited = directory.join("inheritance-probe");
    fs::write(&inherited, "").unwrap();
    fs::set_permissions(&inherited, fs::Permissions::from_mode(0o600)).unwrap();
    let listing = Command::new("/bin/ls")
        .arg("-le")
        .arg(&inherited)
        .output()
        .unwrap();
    assert!(listing.status.success());
    assert!(String::from_utf8_lossy(&listing.stdout).contains("inherited allow read"));

    reject(import(&db, &input).output().unwrap(), "inheritable ACL");
    assert!(!db.exists() && !journal.exists());

    // Move a previously created private database into the directory. Opening
    // it here must fail before SQLite can create an inheriting journal.
    let private_db = folder.path().join("private-store");
    report(import(&private_db, &input).output().unwrap());
    let original = fs::read(&private_db).unwrap();
    fs::rename(private_db, &db).unwrap();
    reject(import(&db, &input).output().unwrap(), "inheritable ACL");
    assert_eq!(fs::read(&db).unwrap(), original);
    assert!(!journal.exists());

    // A mode-0600 existing sidecar or database can still carry an explicit ACL.
    let db = folder.path().join("store");
    let journal = folder.path().join("store-journal");
    report(import(&db, &input).output().unwrap());
    fs::write(&journal, "synthetic journal").unwrap();
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o600)).unwrap();
    set_acl("everyone allow read", &journal);
    reject(import(&db, &input).output().unwrap(), "extended ACL");
    assert_eq!(fs::read(&journal).unwrap(), b"synthetic journal");
    fs::remove_file(journal).unwrap();
    let analysis = report(
        specula(&db)
            .args([
                "analyse",
                "--baseline",
                "none",
                "--from",
                "2025-01-01T00:00:00Z",
                "--to",
                "2025-01-01T01:00:00Z",
            ])
            .output()
            .unwrap(),
    );
    set_acl("everyone allow read", &db);
    reject(
        specula(&db)
            .args([
                "findings",
                "--analysis",
                &analysis["analysis_id"].to_string(),
                "--format",
                "json",
            ])
            .output()
            .unwrap(),
        "extended ACL",
    );
}

#[test]
fn concurrent_replay_is_atomic() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("store");
    let input = folder.path().join("records");
    write_records(&input, 400);
    let first = import(&db, &input)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let second = import(&db, &input)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut results = [
        report(first.wait_with_output().unwrap()),
        report(second.wait_with_output().unwrap()),
    ];
    results.sort_by_key(|result| result["exact_replay"].as_bool().unwrap());
    assert_eq!(results[0]["import_id"], results[1]["import_id"]);
    assert_eq!(results[0]["accounting"]["accepted"], 400);
    assert_eq!(results[1]["accounting"]["duplicates"], 400);
    assert_eq!(events(&db), 400);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&db).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[cfg(unix)]
#[test]
fn existing_store_preserves_unrelated_files_at_journal_path() {
    use std::os::unix::fs::PermissionsExt;

    for initialized in [false, true] {
        let folder = tempfile::tempdir().unwrap();
        let db = folder.path().join("store");
        let journal = folder.path().join("store-journal");
        let export = folder.path().join("empty.ndjson");
        fs::write(&export, "").unwrap();
        if initialized {
            drop(specula::Store::open(Some(&db)).unwrap());
        } else {
            File::create(&db).unwrap();
            fs::set_permissions(&db, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let original = fs::read(&db).unwrap();
        let records = b"{\"timestamp\":\"2025-01-01T00:00:00Z\",\"message\":\"synthetic\"}\n";
        for contents in [
            records.as_slice(),
            &[],
            &[0; 4096],
            records.repeat(100).as_slice(),
        ] {
            fs::write(&journal, contents).unwrap();
            fs::set_permissions(&journal, fs::Permissions::from_mode(0o600)).unwrap();
            let output = import(&db, &export).output().unwrap();
            assert_eq!(output.status.code(), Some(1));
            assert!(String::from_utf8_lossy(&output.stderr).contains("journal"));
            assert_eq!(fs::read(&journal).unwrap(), contents);
            assert_eq!(fs::read(&db).unwrap(), original);
        }
        fs::remove_file(journal).unwrap();
        report(import(&db, &export).output().unwrap());
    }
}

#[test]
fn hot_journal_restores_flushed_uncommitted_page() {
    let folder = tempfile::tempdir().unwrap();
    let source = folder.path().join("source");
    let db = folder.path().join("snapshot");
    drop(specula::Store::open(Some(&source)).unwrap());
    let connection = rusqlite::Connection::open(&source).unwrap();
    let key = |connection: &rusqlite::Connection| -> Vec<u8> {
        connection
            .query_row(
                "SELECT value FROM settings WHERE key='local_key'",
                [],
                |row| row.get(0),
            )
            .unwrap()
    };
    let original = key(&connection);
    connection
        .execute_batch(
            "BEGIN IMMEDIATE; UPDATE settings SET value=zeroblob(32) WHERE key='local_key';",
        )
        .unwrap();
    connection.cache_flush().unwrap();
    // Snapshot a real dirty database and its synced journal before rollback.
    fs::copy(&source, &db).unwrap();
    fs::copy(
        folder.path().join("source-journal"),
        folder.path().join("snapshot-journal"),
    )
    .unwrap();
    connection.execute_batch("ROLLBACK").unwrap();
    assert_ne!(fs::read(&db).unwrap(), fs::read(&source).unwrap());
    drop(specula::Store::open(Some(&db)).unwrap());
    assert_eq!(key(&rusqlite::Connection::open(db).unwrap()), original);
}

#[test]
fn killed_writer_leaves_no_partial_import() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("store");
    let input = folder.path().join("records");
    let journal = folder.path().join("store-journal");
    let store = specula::Store::open(Some(&db)).unwrap();
    drop(store);
    write_records(&input, 60_000);
    let mut child = import(&db, &input)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let start = Instant::now();
    while !journal.exists() && start.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(2));
    }
    let saw_journal = journal.exists();
    let private_journal = if saw_journal {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(&journal).unwrap().permissions().mode() & 0o077 == 0
    } else {
        false
    };
    child.kill().unwrap();
    assert!(!child.wait().unwrap().success());
    assert!(
        saw_journal,
        "interrupted a transaction after it opened its journal"
    );
    assert!(private_journal, "active rollback journal is owner-only");
    // Exercise Specula's recovery path before a direct SQLite read can recover it.
    assert!(journal.exists());
    drop(specula::Store::open(Some(&db)).unwrap());
    assert_eq!(events(&db), 0);
    write_records(&input, 6);
    assert_eq!(
        report(import(&db, &input).output().unwrap())["accounting"]["accepted"],
        6
    );
}

#[test]
fn overlapping_exports_abstain_without_suppressing_severity() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("store");
    let input = folder.path().join("records");
    let declaration = folder.path().join("coverage");
    let coverage = |from: &str, to: &str| {
        fs::write(
            &declaration,
            serde_json::json!({"from":from,"to":to,"scope":"all","complete":true}).to_string(),
        )
        .unwrap();
    };
    let start = "2025-01-01T00:00:00Z";
    let split = "2025-01-01T05:00:00Z";
    let end = "2025-01-01T06:00:00Z";
    let mut history = String::new();
    for hour in 0..5 {
        history.push_str(&format!(
            "{{\"timestamp\":\"2025-01-01T0{hour}:15:00Z\",\"message\":\"expected task\"}}\n"
        ));
    }
    fs::write(&input, history).unwrap();
    coverage(start, split);
    report(
        import(&db, &input)
            .arg("--coverage")
            .arg(&declaration)
            .output()
            .unwrap(),
    );
    let baseline = report(
        specula(&db)
            .args(["baseline", "build", "--from", start, "--to", split])
            .output()
            .unwrap(),
    );
    coverage(split, end);
    for (time, message) in [
        ("05:12:00", "severity before"),
        ("05:23:00", "severity after"),
    ] {
        fs::write(&input, format!("{{\"timestamp\":\"2025-01-01T{time}Z\",\"message\":\"{message}\",\"severity\":\"error\"}}")).unwrap();
        report(
            import(&db, &input)
                .arg("--coverage")
                .arg(&declaration)
                .output()
                .unwrap(),
        );
    }
    let analysis = report(
        specula(&db)
            .args([
                "analyse",
                "--baseline",
                &baseline["baseline_id"].to_string(),
                "--from",
                split,
                "--to",
                end,
            ])
            .output()
            .unwrap(),
    );
    assert_eq!(
        analysis["source_coverage"]["synthetic"]["analysis"]["suspected_export_overlap"],
        1
    );
    let findings = report(
        specula(&db)
            .args([
                "findings",
                "--analysis",
                &analysis["analysis_id"].to_string(),
                "--format",
                "json",
            ])
            .output()
            .unwrap(),
    );
    let findings = findings["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 2);
    for finding in findings {
        assert_eq!(
            finding["detectors"],
            serde_json::json!(["provisional_high_severity"])
        );
    }
}

#[cfg(unix)]
#[test]
fn unrelated_databases_remain_unchanged() {
    use std::os::unix::fs::PermissionsExt;
    let folder = tempfile::tempdir().unwrap();
    for mode in ["delete", "wal"] {
        let db = folder.path().join(mode);
        File::create(&db)
            .unwrap()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .unwrap();
        let connection = rusqlite::Connection::open(&db).unwrap();
        connection
            .pragma_update(None, "journal_mode", mode)
            .unwrap();
        connection
            .execute_batch(
                "CREATE TABLE unrelated(data TEXT); INSERT INTO unrelated VALUES ('original');",
            )
            .unwrap();
        drop(connection);
        let before = fs::read(&db).unwrap();
        let output = specula(&db)
            .args(["findings", "--analysis", "1", "--format", "json"])
            .output()
            .unwrap();
        assert!(fs::read(&db).unwrap() == before, "{mode} database changed");
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn invalid_arguments_are_rejected_before_opening_the_store() {
    let folder = tempfile::tempdir().unwrap();
    let manifest = folder.path().join("bad-coverage.json");
    fs::write(&manifest, "{}").unwrap();
    let id = "a".repeat(64);
    let cases: &[&[&str]] = &[
        &["findings", "--analysis", "0", "--format", "json"],
        &["explain", "malformed"],
        &[
            "import",
            "--source",
            "json",
            "--source-id",
            "invalid id",
            "unused",
        ],
        &[
            "import",
            "--source",
            "json",
            "--source-id",
            "valid",
            "--redact-field",
            "timestamp",
            "unused",
        ],
        &[
            "import",
            "--source",
            "json",
            "--source-id",
            "valid",
            "--coverage",
            manifest.to_str().unwrap(),
            "unused",
        ],
        &["import-report", "--import", "0"],
        &["import-report", "--import", "1", "--offset", "250001"],
        &[
            "analyse",
            "--baseline",
            "0",
            "--from",
            "2025-01-01T00:00:00Z",
            "--to",
            "2025-01-01T01:00:00Z",
        ],
        &[
            "findings",
            "--analysis",
            "1",
            "--format",
            "json",
            "--offset",
            "1000001",
        ],
        &["explain", &id, "--evidence-offset", "1000001"],
        &["feedback", "malformed", "--status", "reviewed"],
    ];
    for args in cases {
        for path in ["fresh", "missing/store"] {
            let db = folder.path().join(path);
            let output = specula(&db).args(*args).output().unwrap();
            assert_eq!(output.status.code(), Some(2), "{args:?} at {path}");
            assert!(!db.try_exists().unwrap(), "{args:?} created {path}");
        }
    }
    let missing = folder.path().join("missing/store");
    let output = specula(&missing)
        .args(["findings", "--analysis", "1", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
}
