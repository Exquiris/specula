use serde_json::Value;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

// Promote synthetic saved observations to comparative findings for graph fixture tests.
fn comparative_graph_fixture(db: &Path) {
    let connection = rusqlite::Connection::open(db).unwrap();
    let updated = connection
        .execute(
            r#"UPDATE findings SET report=json_set(report,'$.detectors',json('["count_change"]'))"#,
            [],
        )
        .unwrap();
    assert!(updated > 0);
}

fn specula(db: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_specula"));
    command.arg("--db").arg(db);
    command
}

fn otel_command(db: &Path, home: &Path, args: &[&str]) -> Command {
    let mut command = specula(db);
    command
        .env("HOME", home)
        .env("XDG_DATA_HOME", home.join("xdg-data"))
        .args(args);
    command
}

fn otel_state(home: &Path) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        home.join("Library/Application Support/Specula/otel")
    }
    #[cfg(target_os = "linux")]
    {
        home.join("xdg-data/specula/otel")
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        home.join("unsupported/otel")
    }
}

fn import(db: &Path, path: &Path) -> Command {
    let mut command = specula(db);
    command
        .args(["import", "--source", "json", "--source-id", "synthetic"])
        .arg(path);
    command
}

fn report(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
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

#[test]
fn rejected_text_import_explains_expected_format_without_echoing_input() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("store.sqlite3");
    let input = folder.path().join("wifi.log");
    fs::write(&input, "synthetic-private-text\n").unwrap();
    let output = import(&db, &input).output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let result = report(output);
    assert_eq!(result["accounting"]["accepted"], 0);
    assert!(stderr.contains("Plain-text .log files are unsupported"));
    assert!(stderr.contains("no usable records"));
    assert!(!stderr.contains("synthetic-private-text"));
}

#[test]
fn readable_output_explains_empty_analysis_and_preserves_json_mode() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("store.sqlite3");
    let args = [
        "analyse",
        "--baseline",
        "none",
        "--from",
        "2025-01-01T00:00:00Z",
        "--to",
        "2025-01-02T00:00:00Z",
    ];
    let output = specula(&db)
        .args(["--output", "text"])
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("Events in window: 0"));
    assert!(text.contains("Check import acceptance and the date range"));
    let output = specula(&db)
        .args(["--output", "json"])
        .args(args)
        .output()
        .unwrap();
    let result = report(output);
    assert_eq!(result["analysis_data_state"], "no_events");
}

#[test]
fn investigate_text_log_reports_patterns_and_analysis() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("store.sqlite3");
    let input = folder.path().join("launchd.log");
    fs::write(&input, "2025-02-01 12:00:00Z host launchd[1]: synthetic start\n2025-02-01 12:01:00Z host launchd[1]: synthetic start\ninvalid line\n").unwrap();
    let result = report(
        specula(&db)
            .args(["--output", "json", "investigate"])
            .arg(&input)
            .output()
            .unwrap(),
    );
    assert_eq!(result["adapter"], "syslog");
    assert_eq!(result["import"]["accounting"]["accepted"], 2);
    assert_eq!(result["import"]["accounting"]["rejected"], 1);
    assert_eq!(result["analysis"]["analysis_event_count"], 2);
    assert_eq!(result["patterns"][0]["count"], 2);
    let output = specula(&db)
        .args(["--output", "text", "--color", "always", "investigate"])
        .arg(&input)
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("Common activity"));
    assert!(text.contains("\u{1b}[1;36m"));
}

#[test]
fn investigate_applies_explicit_redactions_and_coverage() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("store.sqlite3");
    let input = folder.path().join("export.ndjson");
    let coverage = folder.path().join("coverage.json");
    fs::write(
        &input,
        "{\"timestamp\":\"2025-02-01T12:05:00Z\",\"message\":\"SYNTHETIC_MESSAGE_MARKER\",\"attributes\":{\"destination\":\"SYNTHETIC_ATTRIBUTE_MARKER\"}}\n",
    )
    .unwrap();
    fs::write(
        &coverage,
        r#"{"from":"2025-02-01T12:00:00Z","to":"2025-02-01T13:00:00Z","scope":"synthetic-source","complete":true}"#,
    )
    .unwrap();

    let result = report(
        specula(&db)
            .args([
                "--output",
                "json",
                "investigate",
                "--adapter",
                "json",
                "--coverage",
            ])
            .arg(&coverage)
            .args(["--redact-field", "message", "--redact-field", "attributes"])
            .arg(&input)
            .output()
            .unwrap(),
    );

    assert_eq!(result["import"]["accounting"]["accepted"], 1);
    assert_eq!(
        result["import"]["coverage_declaration"],
        "operator_attested"
    );
    let connection = rusqlite::Connection::open(&db).unwrap();
    let (sample, parameters): (String, String) = connection
        .query_row("SELECT sample,parameters FROM events", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .unwrap();
    assert_eq!(sample, "[redacted]");
    assert!(!parameters.contains("SYNTHETIC_ATTRIBUTE_MARKER"));
}

#[test]
fn investigate_unrecognized_text_skips_analysis() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("store.sqlite3");
    let input = folder.path().join("unknown.log");
    fs::write(&input, "unrecognized log line\n").unwrap();
    let result = report(
        specula(&db)
            .args(["--output", "json", "investigate"])
            .arg(input)
            .output()
            .unwrap(),
    );
    assert!(result["analysis"].is_null());
    assert_eq!(result["import"]["accounting"]["accepted"], 0);
}

#[test]
fn investigate_weekday_timestamp_log() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("store.sqlite3");
    let input = folder.path().join("wifi.log");
    fs::write(
        &input,
        "Tue Feb  4 12:00:00.123 [wifi]/123 synthetic event\n",
    )
    .unwrap();
    let result = report(
        specula(&db)
            .args(["--output", "json", "investigate"])
            .arg(input)
            .output()
            .unwrap(),
    );
    assert_eq!(result["import"]["accounting"]["accepted"], 1);
    assert_eq!(result["analysis"]["analysis_event_count"], 1);
    assert!(result["timestamp_note"].as_str().unwrap().contains("UTC"));
}

#[test]
fn investigation_scopes_sources_and_extracts_warnings() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("store.sqlite3");
    let first = folder.path().join("launchd.log");
    let second = folder.path().join("wifi.log");
    fs::write(
        &first,
        "2025-02-01 12:00:00Z (system/example) <Warning>: lookup failed\n",
    )
    .unwrap();
    fs::write(&second, "2025-02-01 12:00:00Z [airport]/1 @[123.456] Health check alive fault[0]\n2025-02-01 12:00:01Z [airport]/2 @[124.456] Health check alive fault[0]\n").unwrap();
    let run = |path: &Path, all: bool| {
        let mut cmd = specula(&db);
        cmd.args(["--output", "json", "investigate"]).arg(path);
        if all {
            cmd.arg("--all-sources");
        }
        report(cmd.output().unwrap())
    };
    let launchd = run(&first, false);
    assert_eq!(launchd["attention"]["levels"]["warning"], 1);
    let wifi = run(&second, false);
    assert_eq!(wifi["analysis"]["analysis_event_count"], 2);
    assert_eq!(wifi["attention"]["unique_patterns"], 1);
    let all = run(&second, true);
    assert_eq!(all["analysis"]["analysis_event_count"], 3);
}

#[test]
fn suggests_only_attested_prior_history_without_approving_it() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("store.sqlite3");
    let history = folder.path().join("history.ndjson");
    let coverage = folder.path().join("coverage.json");
    let current = folder.path().join("current.ndjson");
    write_records(&history, 12);
    fs::write(&coverage, r#"{"from":"2025-01-01T00:00:00Z","to":"2025-01-02T00:00:00Z","scope":"synthetic","complete":true}"#).unwrap();
    let output = import(&db, &history)
        .arg("--coverage")
        .arg(coverage)
        .output()
        .unwrap();
    assert!(output.status.success());
    fs::write(
        &current,
        "{\"timestamp\":\"2025-01-03T00:00:00Z\",\"message\":\"current\"}\n",
    )
    .unwrap();
    let result = report(
        specula(&db)
            .args([
                "--output",
                "json",
                "investigate",
                "--source-id",
                "synthetic",
            ])
            .arg(current)
            .output()
            .unwrap(),
    );
    assert_eq!(result["baseline_candidate"]["events"], 12);
    assert!(result["analysis"]["baseline_id"].is_null());
}

#[test]
fn explain_shows_evidence_timeline_and_nearby_records() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("store.sqlite3");
    let input = folder.path().join("launchd.log");
    fs::write(
        &input,
        concat!(
            "2025-02-01 12:00:00Z (system/example [123]) <Notice>: starting\n",
            "2025-02-01 12:00:01Z (system/example [123]) <Error>: synthetic failure\n",
            "2025-02-01 12:00:02Z (system/example [123]) <Notice>: retrying\n",
            "2025-02-01 12:00:03Z (system/example [123]) <Error>: synthetic failure\n"
        ),
    )
    .unwrap();
    let result = report(
        specula(&db)
            .args(["--output", "json", "investigate"])
            .arg(input)
            .output()
            .unwrap(),
    );
    let id = result["findings"]["findings"][0]["id"].as_str().unwrap();
    let explained = report(
        specula(&db)
            .args(["--output", "json", "explain", id])
            .output()
            .unwrap(),
    );
    assert_eq!(explained["context"]["matching_pattern"]["count"], 2);
    assert!(
        !explained["context"]["nearby"][0]["neighbours"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        explained["context"]["nearby"][0]["attribution_hint"]["service_mentioned"],
        "example"
    );
    for command in ["timeline", "related"] {
        let result = report(
            specula(&db)
                .args(["--output", "json", command, id])
                .output()
                .unwrap(),
        );
        assert_eq!(result["matching_pattern"]["count"], 2);
    }
    let output = specula(&db)
        .args(["--output", "text", "explain", id])
        .output()
        .unwrap();
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("Why this was flagged")
    );
}

#[test]
fn severity_is_an_observation_and_diagrams_export_locally() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("store.sqlite3");
    let input = folder.path().join("launchd.log");
    fs::write(&input, "2025-02-01 12:00:00Z <Error>: synthetic failure\n2025-02-01 13:00:00Z <Warning>: synthetic warning\n").unwrap();
    let result = report(
        specula(&db)
            .args(["--output", "json", "investigate"])
            .arg(input)
            .output()
            .unwrap(),
    );
    assert_eq!(result["rollup"]["counts"]["observation_groups"], 2);
    assert_eq!(result["rollup"]["counts"]["finding_groups"], 0);
    let analysis = result["analysis"]["analysis_id"]
        .as_i64()
        .unwrap()
        .to_string();
    let finding = result["findings"]["findings"][0]["id"].as_str().unwrap();
    let observations = report(
        specula(&db)
            .args(["--output", "json", "observations", "--analysis", &analysis])
            .output()
            .unwrap(),
    );
    assert_eq!(observations["counts"]["observation_groups"], 2);
    let mermaid = specula(&db)
        .args(["diagram", "--analysis", &analysis])
        .output()
        .unwrap();
    assert!(mermaid.status.success());
    assert!(
        String::from_utf8(mermaid.stdout)
            .unwrap()
            .starts_with("xychart-beta")
    );
    let svg = specula(&db)
        .args(["diagram", finding, "--format", "svg"])
        .output()
        .unwrap();
    assert!(svg.status.success());
    let svg = String::from_utf8(svg.stdout).unwrap();
    assert!(svg.starts_with("<svg"));
    assert!(svg.trim_end().ends_with("</svg>"));
}

#[test]
fn comparative_detector_is_a_lead() {
    assert_eq!(
        specula::assessment_class(&serde_json::json!({"detectors":["provisional_high_severity"]})),
        "observation"
    );
    assert_eq!(
        specula::assessment_class(
            &serde_json::json!({"detectors":["count_change","provisional_high_severity"]})
        ),
        "finding"
    );
}

#[test]
fn interactive_graph_contains_navigable_evidence_and_safe_html() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("store.sqlite3");
    let input = folder.path().join("launchd.log");
    fs::write(
        &input,
        concat!(
            "2025-02-01 12:00:00Z <Notice>: starting\n",
            "2025-02-01 12:00:01Z <Error>: synthetic </script><script>alert(1)</script>\n",
            "2025-02-01 12:00:02Z <Notice>: retry\n"
        ),
    )
    .unwrap();
    let result = report(
        specula(&db)
            .args(["--output", "json", "investigate"])
            .arg(input)
            .output()
            .unwrap(),
    );
    let id = result["findings"]["findings"][0]["id"].as_str().unwrap();
    let graph = report(
        specula(&db)
            .args(["--output", "json", "graph", id])
            .output()
            .unwrap(),
    );
    let nodes = graph["nodes"].as_array().unwrap();
    assert!(nodes.iter().any(|n| n["relation"] == "supporting record"));
    assert!(
        nodes
            .iter()
            .any(|n| n["relation"].as_str().unwrap().contains("nearby"))
    );
    let output = specula(&db).args(["graph", id]).output().unwrap();
    assert!(output.status.success());
    let html = String::from_utf8(output.stdout).unwrap();
    assert!(html.starts_with("<!doctype html>"));
    assert!(html.contains("\\u003c/script"));
    assert!(!html.contains("synthetic </script><script>alert(1)</script>"));
    assert!(html.contains("Interactive investigation graph"));
    let analysis = result["analysis"]["analysis_id"]
        .as_i64()
        .unwrap()
        .to_string();
    let graph = report(
        specula(&db)
            .args(["--output", "json", "graph", "--analysis", &analysis])
            .output()
            .unwrap(),
    );
    assert!(
        graph["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["kind"] == "source")
    );
}

#[test]
fn process_view_separates_reused_pids_and_unresolved_records() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("store.sqlite3");
    let input = folder.path().join("events.ndjson");
    fs::write(&input, concat!(
        "{\"timestamp\":\"2025-02-01T12:00:00Z\",\"message\":\"first\",\"host\":\"host-a\",\"pid\":42,\"process_instance\":\"start-a\"}\n",
        "{\"timestamp\":\"2025-02-01T12:01:00Z\",\"message\":\"second\",\"host\":\"host-a\",\"pid\":42,\"process_instance\":\"start-b\"}\n",
        "{\"timestamp\":\"2025-02-01T12:02:00Z\",\"message\":\"third\",\"pid\":42}\n"
    )).unwrap();
    assert!(
        specula(&db)
            .args(["import", "--source", "json", "--source-id", "audit"])
            .arg(&input)
            .output()
            .unwrap()
            .status
            .success()
    );
    let result = report(
        specula(&db)
            .args([
                "--output",
                "json",
                "process",
                "--source",
                "audit",
                "--pid",
                "42",
                "--from",
                "2025-02-01T00:00:00Z",
                "--to",
                "2025-02-02T00:00:00Z",
            ])
            .output()
            .unwrap(),
    );
    assert_eq!(result["records"][0]["identity_group"], 1);
    assert_eq!(result["records"][1]["identity_group"], 2);
    assert!(result["records"][2]["identity_group"].is_null());
    assert_eq!(result["records"][2]["identity_status"], "unresolved");
}

#[test]
fn otel_process_metrics_import_as_process_evidence_with_instance_identity() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("store.sqlite3");
    let input = folder.path().join("otel-metrics.jsonl");
    fs::write(
        &input,
        concat!(
            "{\"resourceMetrics\":[{\"resource\":{\"attributes\":[",
            "{\"key\":\"host.name\",\"value\":{\"stringValue\":\"workstation\"}},",
            "{\"key\":\"process.pid\",\"value\":{\"intValue\":\"42\"}},",
            "{\"key\":\"process.executable.name\",\"value\":{\"stringValue\":\"worker\"}},",
            "{\"key\":\"process.command_line\",\"value\":{\"stringValue\":\"worker --token private-value\"}}]},",
            "\"scopeMetrics\":[{\"metrics\":[",
            "{\"name\":\"process.uptime\",\"gauge\":{\"dataPoints\":[{\"timeUnixNano\":\"1738411200000000000\",\"asDouble\":120},{\"timeUnixNano\":\"1738411215000000000\",\"asDouble\":135}]}},",
            "{\"name\":\"process.memory.usage\",\"gauge\":{\"dataPoints\":[{\"timeUnixNano\":\"1738411200000000000\",\"asInt\":\"4096\"},{\"timeUnixNano\":\"1738411215000000000\",\"asInt\":\"8192\"}]}}]}]}]}\n"
        ),
    )
    .unwrap();

    let imported = report(
        specula(&db)
            .args([
                "import",
                "--source",
                "otel",
                "--source-id",
                "local-processes",
            ])
            .arg(&input)
            .output()
            .unwrap(),
    );
    assert_eq!(imported["accounting"]["accepted"], 2, "{imported}");

    let processes = report(
        specula(&db)
            .args([
                "process",
                "--source",
                "local-processes",
                "--pid",
                "42",
                "--from",
                "2025-02-01T00:00:00Z",
                "--to",
                "2025-02-02T00:00:00Z",
            ])
            .output()
            .unwrap(),
    );
    assert_eq!(processes["records"].as_array().unwrap().len(), 2);
    assert_eq!(
        processes["records"][0]["identity_status"],
        "host_and_process_instance_supplied"
    );
    assert_eq!(
        processes["records"][0]["record"]["resource"]["process"],
        "worker"
    );
    assert_eq!(
        processes["records"][0]["identity_group"],
        processes["records"][1]["identity_group"]
    );
    assert!(
        processes["records"][0]["record"]["redacted_sample"]
            .as_str()
            .unwrap()
            .contains("process.memory.usage")
    );
    let saved = processes.to_string();
    assert!(!saved.contains("private-value"));

    let application_log = folder.path().join("application.ndjson");
    fs::write(
        &application_log,
        "{\"timestamp\":\"2025-02-01T12:00:10Z\",\"message\":\"service did work\",\"host\":\"workstation\",\"pid\":42}\n",
    )
    .unwrap();
    assert!(
        specula(&db)
            .args(["import", "--source", "json", "--source-id", "application"])
            .arg(&application_log)
            .output()
            .unwrap()
            .status
            .success()
    );
    let activity = report(
        specula(&db)
            .args(["activity", "--source", "application"])
            .output()
            .unwrap(),
    );
    assert!(
        activity["activities"][0]["related"]
            .as_array()
            .unwrap()
            .iter()
            .any(
                |related| related["record"]["source_id"] == "local-processes"
                    && related["relationship"] == "pid_time_candidate"
            )
    );
}

#[test]
fn otel_import_accounts_for_batches_without_process_identity() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("store.sqlite3");
    let input = folder.path().join("host-metrics.jsonl");
    fs::write(&input, "{\"resourceMetrics\":[]}\n").unwrap();
    let imported = report(
        specula(&db)
            .args([
                "import",
                "--source",
                "otel",
                "--source-id",
                "local-processes",
            ])
            .arg(&input)
            .output()
            .unwrap(),
    );
    assert_eq!(imported["accounting"]["accepted"], 0);
    assert_eq!(imported["accounting"]["rejected"], 1);
    assert_eq!(
        imported["accounting"]["rejection_reasons"]["missing_or_invalid_timestamp"],
        1
    );
}

#[test]
fn otel_lifecycle_commands_are_opt_in_and_validate_before_download() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("store.sqlite3");
    let invalid_version = otel_command(
        &db,
        folder.path(),
        &["otel", "install", "--version", "../../unexpected"],
    )
    .output()
    .unwrap();
    assert_eq!(invalid_version.status.code(), Some(2));

    let start = otel_command(&db, folder.path(), &["otel", "start"])
        .output()
        .unwrap();
    assert_eq!(start.status.code(), Some(1));
    assert!(!otel_state(folder.path()).join("config.yaml").exists());

    let stop = report(
        otel_command(&db, folder.path(), &["otel", "stop"])
            .output()
            .unwrap(),
    );
    assert_eq!(stop["status"], "not_running");
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn otel_lifecycle_manages_local_process_and_preserves_sampling_files() {
    use std::os::unix::fs::PermissionsExt;

    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("store.sqlite3");
    let state = otel_state(folder.path());
    fs::create_dir_all(&state).unwrap();
    let collector = state.join("otelcol-contrib");
    fs::write(&collector, "#!/bin/sh\nwhile :; do :; done\n").unwrap();
    fs::set_permissions(&collector, fs::Permissions::from_mode(0o700)).unwrap();

    let started = report(
        otel_command(&db, folder.path(), &["otel", "start"])
            .output()
            .unwrap(),
    );
    assert_eq!(started["status"], "started");
    let config = fs::read_to_string(state.join("config.yaml")).unwrap();
    assert!(config.contains("collection_interval: 15s"));
    assert!(config.contains("readers: []"));
    assert!(
        config.contains(
            state
                .join("process-metrics.jsonl")
                .to_string_lossy()
                .as_ref()
        )
    );

    let stopped = report(
        otel_command(&db, folder.path(), &["otel", "stop"])
            .output()
            .unwrap(),
    );
    assert_eq!(stopped["status"], "stopped");
    fs::write(state.join("process-metrics.jsonl"), "saved export\n").unwrap();
    fs::write(state.join("collector.log"), "saved log\n").unwrap();

    let removed = report(
        otel_command(&db, folder.path(), &["otel", "remove"])
            .output()
            .unwrap(),
    );
    assert_eq!(removed["status"], "removed");
    assert!(!collector.exists());
    assert!(state.join("config.yaml").exists());
    assert_eq!(
        fs::read_to_string(state.join("process-metrics.jsonl")).unwrap(),
        "saved export\n"
    );
    assert_eq!(
        fs::read_to_string(state.join("collector.log")).unwrap(),
        "saved log\n"
    );
}

#[cfg(unix)]
#[test]
fn otel_stop_refuses_to_signal_an_unmanaged_process_from_a_pid_file() {
    use std::process::Stdio;

    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("store.sqlite3");
    let state = otel_state(folder.path());
    fs::create_dir_all(&state).unwrap();
    let mut unrelated = Command::new("/bin/sleep")
        .arg("30")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    fs::write(state.join("collector.pid"), unrelated.id().to_string()).unwrap();

    let stopped = otel_command(&db, folder.path(), &["otel", "stop"])
        .output()
        .unwrap();
    assert_eq!(stopped.status.code(), Some(1));
    assert!(unrelated.try_wait().unwrap().is_none());

    unrelated.kill().unwrap();
    unrelated.wait().unwrap();
}

#[test]
fn finding_graph_includes_process_candidates_or_explicit_unknown() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("store.sqlite3");
    let input = folder.path().join("audit.ndjson");
    fs::write(&input, concat!(
        "{\"timestamp\":\"2025-02-01T12:00:00Z\",\"message\":\"failure\",\"severity\":\"error\",\"host\":\"host-a\",\"pid\":42,\"process_instance\":\"start-a\"}\n",
        "{\"timestamp\":\"2025-02-01T12:01:00Z\",\"message\":\"other\",\"host\":\"host-a\",\"pid\":42,\"process_instance\":\"start-a\"}\n"
    )).unwrap();
    let result = report(
        specula(&db)
            .args(["--output", "json", "investigate", "--source-id", "audit"])
            .arg(input)
            .output()
            .unwrap(),
    );
    let id = result["findings"]["findings"][0]["id"].as_str().unwrap();
    let graph = report(
        specula(&db)
            .args(["--output", "json", "graph", id])
            .output()
            .unwrap(),
    );
    let nodes = graph["nodes"].as_array().unwrap();
    assert!(
        nodes
            .iter()
            .any(|n| n["kind"] == "process" && n["details"]["pid"] == 42)
    );
    assert!(
        nodes
            .iter()
            .any(|n| n["relation"] == "record with candidate PID")
    );

    let plain = folder.path().join("plain.log");
    fs::write(
        &plain,
        "2025-02-01 12:00:00Z <Error>: no process information\n",
    )
    .unwrap();
    let result = report(
        specula(&db)
            .args(["--output", "json", "investigate"])
            .arg(plain)
            .output()
            .unwrap(),
    );
    let id = result["findings"]["findings"][0]["id"].as_str().unwrap();
    let graph = report(
        specula(&db)
            .args(["--output", "json", "graph", id])
            .output()
            .unwrap(),
    );
    assert!(
        graph["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["kind"] == "process" && n["relation"] == "structured evidence unavailable")
    );
}

#[test]
fn source_graph_pages_records_by_attention() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("test.sqlite3");
    let file = folder.path().join("demo.log");
    let mut lines = String::new();
    for i in 0..105 {
        let level = if i == 0 {
            "Error"
        } else if i == 1 {
            "Warning"
        } else {
            "Notice"
        };
        lines.push_str(&format!(
            "2026-12-31T09:{:02}:{:02}Z (demo) <{level}>: sample {i}\n",
            i / 60,
            i % 60
        ));
    }
    fs::write(&file, lines).unwrap();
    report(
        specula(&db)
            .args(["--output", "json", "investigate"])
            .arg(&file)
            .output()
            .unwrap(),
    );
    let first = report(
        specula(&db)
            .args(["--output", "json", "graph", "--source", "demo"])
            .output()
            .unwrap(),
    );
    let nodes = first["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 101);
    assert_eq!(nodes[1]["details"]["severity"], "error");
    assert_eq!(nodes[2]["details"]["severity"], "warning");
    let second = report(
        specula(&db)
            .args([
                "--output", "json", "graph", "--source", "demo", "--offset", "100",
            ])
            .output()
            .unwrap(),
    );
    assert_eq!(second["nodes"].as_array().unwrap().len(), 6);
    assert!(
        !specula(&db)
            .args(["graph", "--source", "missing"])
            .output()
            .unwrap()
            .status
            .success()
    );
}

#[test]
fn collect_list_is_non_importing() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("absent.sqlite3");
    let result = report(
        specula(&db)
            .args(["--output", "json", "collect", "--list"])
            .output()
            .unwrap(),
    );
    assert_eq!(result["list_only"], true);
    assert!(result["sources"].is_array());
    #[cfg(target_os = "macos")]
    {
        let paths: Vec<_> = result["sources"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|source| source["path"].as_str())
            .collect();
        assert!(paths.contains(&"/var/log/com.apple.xpc.launchd/launchd.log"));
        assert!(paths.contains(&"/var/log/wifi.log"));
        assert!(!paths.contains(&"/var/log/launchd.log"));
    }
    assert!(!db.exists());
}

#[test]
fn default_graph_overview_contains_collapsed_finding_branches() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("test.sqlite3");
    let file = folder.path().join("demo.log");
    fs::write(
        &file,
        "2026-12-31T09:00:00Z (demo) <Error>: synthetic failed registration\n",
    )
    .unwrap();
    report(
        specula(&db)
            .args(["--output", "json", "investigate"])
            .arg(file)
            .output()
            .unwrap(),
    );
    comparative_graph_fixture(&db);
    let overview = report(
        specula(&db)
            .args(["--output", "json", "graph"])
            .output()
            .unwrap(),
    );
    let nodes = overview["nodes"].as_array().unwrap();
    assert_eq!(nodes[0]["kind"], "overview");
    let raw = nodes.iter().find(|n| n["kind"] == "raw_logs").unwrap();
    let source = nodes
        .iter()
        .find(|n| n["parent"] == raw["id"] && n["kind"] == "source")
        .unwrap();
    assert!(
        nodes
            .iter()
            .any(|n| n["parent"] == source["id"] && n["details"]["finding_id"].is_string())
    );
    assert!(nodes.iter().any(|n| n["kind"] == "event"));
    let empty_page = report(
        specula(&db)
            .args(["--output", "json", "graph", "--offset", "30"])
            .output()
            .unwrap(),
    );
    assert!(
        empty_page["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|n| n["details"]["finding_id"].is_null())
    );
}

#[test]
fn default_database_is_relative_to_working_directory() {
    let folder = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_specula"))
        .current_dir(folder.path())
        .args(["--output", "json", "graph"])
        .output()
        .unwrap();
    report(output);
    assert!(folder.path().join("specula.sqlite3").exists());
    let output = Command::new(env!("CARGO_BIN_EXE_specula"))
        .current_dir(folder.path())
        .args(["--db", "other.sqlite3", "--output", "json", "graph"])
        .output()
        .unwrap();
    report(output);
    assert!(folder.path().join("other.sqlite3").exists());
}

#[test]
fn overview_groups_sources_before_paging_findings() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("test.sqlite3");
    for name in ["wifi", "launchd"] {
        let file = folder.path().join(format!("{name}.log"));
        fs::write(
            &file,
            "2026-12-31T09:00:00Z (demo) <Error>: synthetic error\n",
        )
        .unwrap();
        report(
            specula(&db)
                .args(["--output", "json", "investigate"])
                .arg(file)
                .output()
                .unwrap(),
        );
    }
    comparative_graph_fixture(&db);
    let overview = report(
        specula(&db)
            .args(["--output", "json", "graph"])
            .output()
            .unwrap(),
    );
    let nodes = overview["nodes"].as_array().unwrap();
    let raw = nodes.iter().find(|n| n["kind"] == "raw_logs").unwrap();
    assert!(
        nodes
            .iter()
            .any(|n| n["parent"] == 0 && n["kind"] == "applications")
    );
    let sources: Vec<_> = nodes
        .iter()
        .filter(|n| n["parent"] == raw["id"] && n["kind"] == "source")
        .collect();
    assert_eq!(sources.len(), 2);
    for source in sources {
        assert_eq!(source["kind"], "source");
        assert!(
            nodes
                .iter()
                .any(|n| n["parent"] == source["id"] && n["details"]["finding_id"].is_string())
        );
    }
}

#[test]
fn clear_requires_confirmation_and_compacts_only_selected_store() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("test.sqlite3");
    let file = folder.path().join("demo.log");
    fs::write(
        &file,
        "2026-12-31T09:00:00Z (demo) <Error>: synthetic error\n",
    )
    .unwrap();
    report(
        specula(&db)
            .args(["--output", "json", "investigate"])
            .arg(&file)
            .output()
            .unwrap(),
    );
    let preview = report(
        specula(&db)
            .args(["--output", "json", "clear"])
            .output()
            .unwrap(),
    );
    assert_eq!(preview["status"], "preview");
    assert!(preview["before_bytes"].as_u64().unwrap() > 0);
    assert!(preview["estimated_reclaim_bytes"].is_u64());
    assert_eq!(events(&db), 1);
    let cleared = report(
        specula(&db)
            .args(["--output", "json", "clear", "--yes"])
            .output()
            .unwrap(),
    );
    assert_eq!(cleared["status"], "cleared");
    assert_eq!(cleared["compacted"], true);
    let before = cleared["before_bytes"].as_u64().unwrap();
    let after = cleared["after_bytes"].as_u64().unwrap();
    assert_eq!(
        cleared["reclaimed_bytes"].as_u64().unwrap(),
        before.saturating_sub(after)
    );
    assert_eq!(events(&db), 0);
    assert!(file.exists());
    assert!(db.exists());
    report(
        specula(&db)
            .args(["--output", "json", "investigate"])
            .arg(file)
            .output()
            .unwrap(),
    );
    assert_eq!(events(&db), 1);
}

#[test]
fn overview_embeds_additional_pages_for_offline_browsing() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("test.sqlite3");
    let file = folder.path().join("demo.log");
    let lines: String = (0..45)
        .map(|i| {
            format!("2026-12-31T09:00:00Z (demo) <Error>: synthetic distinct error code A{i:03}\n")
        })
        .collect();
    fs::write(&file, lines).unwrap();
    report(
        specula(&db)
            .args(["--output", "json", "investigate"])
            .arg(file)
            .output()
            .unwrap(),
    );
    comparative_graph_fixture(&db);
    let overview = report(
        specula(&db)
            .args(["--output", "json", "graph"])
            .output()
            .unwrap(),
    );
    let nodes = overview["nodes"].as_array().unwrap();
    let source = nodes.iter().find(|n| n["kind"] == "source").unwrap();
    let records = nodes.iter().filter(|n| n["parent"] == source["id"]).count();
    assert!(records > 30 && records <= 300);
    assert_eq!(source["details"]["overview_source"], true);
}

#[test]
fn overview_exposes_unassessed_logs_and_application_hints() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("test.sqlite3");
    let file = folder.path().join("wifi.log");
    fs::write(
        &file,
        "2026-12-31T09:00:00Z (Claude) <Notice>: loaded component from /Applications/Claude.app/Contents/MacOS/Claude\n",
    )
    .unwrap();
    report(
        specula(&db)
            .args(["--output", "json", "investigate"])
            .arg(file)
            .output()
            .unwrap(),
    );
    let overview = report(
        specula(&db)
            .args(["--output", "json", "graph"])
            .output()
            .unwrap(),
    );
    let nodes = overview["nodes"].as_array().unwrap();
    let raw = nodes.iter().find(|n| n["kind"] == "raw_logs").unwrap();
    let source = nodes
        .iter()
        .find(|n| n["parent"] == raw["id"] && n["kind"] == "source")
        .unwrap();
    assert_eq!(source["details"]["source"], "wifi");
    assert!(
        nodes
            .iter()
            .any(|n| n["parent"] == source["id"] && n["kind"] == "records")
    );
    assert!(
        nodes
            .iter()
            .any(|n| n["kind"] == "application" && n["title"] == "Claude")
    );
    let source_graph = report(
        specula(&db)
            .args(["--output", "json", "graph", "--source", "wifi"])
            .output()
            .unwrap(),
    );
    assert!(
        source_graph["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["kind"] == "event")
    );
}

#[test]
fn overview_groups_launchd_messages_and_uses_generated_user_source_hints() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("test.sqlite3");
    let launchd = folder.path().join("launchd.log");
    fs::write(
        &launchd,
        concat!(
            "2026-12-31T09:00:00Z (launchd) <Error>: job not found, returning ENOSERVICE to alpha\n",
            "2026-12-31T09:00:01Z (launchd) <Error>: Job not found, returning ENOSERVICE to beta\n",
            "2026-12-31T09:00:02Z (launchd) <Error>: job not found for gamma\n",
            "2026-12-31T09:00:03Z (launchd) <Error>: no client port found for delta\n",
            "2026-12-31T09:00:04Z (launchd) <Error>: No client port found for epsilon\n",
            "2026-12-31T09:00:05Z (launchd) <Error>: invalid client reply from port 44\n",
            "2026-12-31T09:00:06Z (launchd) <Error>: Invalid client reply from port 44\n",
            "2026-12-31T09:00:07Z (launchd) <Error>: invalid client reply from port 44\n",
            "2026-12-31T09:00:08Z (launchd) <Error>: routine repeated launchd message\n",
            "2026-12-31T09:00:09Z (launchd) <Error>: routine repeated launchd message\n"
        ),
    )
    .unwrap();
    report(
        specula(&db)
            .args([
                "--output",
                "json",
                "investigate",
                "--source-id",
                "system-launchd",
            ])
            .arg(&launchd)
            .output()
            .unwrap(),
    );
    let claude = folder.path().join("claude.log");
    fs::write(&claude, "2026-12-31T09:00:00Z routine app log entry\n").unwrap();
    report(
        specula(&db)
            .args([
                "--output",
                "json",
                "investigate",
                "--source-id",
                "user-claude-ai-web-c01532c0bfc2168c",
            ])
            .arg(&claude)
            .output()
            .unwrap(),
    );
    let overview = report(
        specula(&db)
            .args(["--output", "json", "graph"])
            .output()
            .unwrap(),
    );
    let nodes = overview["nodes"].as_array().unwrap();
    let family = nodes
        .iter()
        .find(|node| node["kind"] == "message_group" && node["title"] == "Job not found")
        .unwrap();
    assert!(!nodes.iter().any(|node| node["kind"] == "observation_group"));
    assert_eq!(family["details"]["count"], 3);
    assert_eq!(
        nodes
            .iter()
            .filter(|node| node["parent"] == family["id"] && node["kind"] == "event")
            .count(),
        3
    );
    let port_family = nodes
        .iter()
        .find(|node| node["kind"] == "message_group" && node["title"] == "No client port found")
        .unwrap();
    assert_eq!(port_family["details"]["count"], 2);
    assert_eq!(
        nodes
            .iter()
            .filter(|node| node["parent"] == port_family["id"] && node["kind"] == "event")
            .count(),
        2
    );
    let invalid_reply = nodes
        .iter()
        .find(|node| node["kind"] == "message_group" && node["title"] == "Invalid client reply")
        .unwrap();
    assert_eq!(invalid_reply["details"]["count"], 3);
    assert_eq!(
        nodes
            .iter()
            .filter(|node| node["parent"] == invalid_reply["id"] && node["kind"] == "event")
            .count(),
        3
    );
    let repeated_template = nodes
        .iter()
        .find(|node| {
            node["kind"] == "message_group"
                && node["details"]["heuristic"] == "same source and normalized message template"
        })
        .unwrap();
    assert_eq!(repeated_template["details"]["count"], 2);
    assert!(!nodes.iter().any(|node| node["kind"] == "observation_group"));
    let launchd_source = nodes
        .iter()
        .find(|node| node["kind"] == "source" && node["title"] == "system-launchd")
        .unwrap();
    let recent = nodes
        .iter()
        .find(|node| node["kind"] == "records" && node["parent"] == launchd_source["id"])
        .unwrap();
    assert!(!nodes.iter().any(|node| {
        node["parent"] == recent["id"]
            && node["kind"] == "event"
            && node["details"]["message"].as_str().is_some_and(|message| {
                let message = message.to_ascii_lowercase();
                message.contains("job not found")
                    || message.contains("no client port found")
                    || message.contains("invalid client reply")
            })
    }));
    assert!(
        nodes
            .iter()
            .filter(|node| {
                node["kind"] == "event"
                    && node["details"]["source"] == "system-launchd"
                    && node["details"]["message"].as_str().is_some_and(|message| {
                        let message = message.to_ascii_lowercase();
                        message.contains("job not found")
                            || message.contains("no client port found")
                            || message.contains("invalid client reply")
                    })
            })
            .all(
                |node| nodes[node["parent"].as_u64().unwrap() as usize]["kind"] == "message_group"
            )
    );
    assert!(
        nodes
            .iter()
            .any(|node| node["kind"] == "application" && node["title"] == "Claude AI Web")
    );
    let source_graph = report(
        specula(&db)
            .args(["--output", "json", "graph", "--source", "system-launchd"])
            .output()
            .unwrap(),
    );
    assert_eq!(
        source_graph["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|node| node["kind"] == "event")
            .count(),
        10
    );
}

#[test]
fn install_process_blocks_are_joined_and_redacted() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("test.sqlite3");
    let file = folder.path().join("install.log");
    fs::write(&file,
        "2026-12-31T09:00:00Z Mac Installer[67]: Connected processes {\n  demo-process\n  token=synthetic-secret\n  }\n2026-12-31T09:00:01Z Mac Installer[67]: Finished\n"
    ).unwrap();
    let result = report(
        specula(&db)
            .args(["--output", "json", "investigate"])
            .arg(file)
            .output()
            .unwrap(),
    );
    assert_eq!(result["import"]["accounting"]["accepted"], 2);
    assert_eq!(result["import"]["accounting"]["rejected"], 0);
    let graph = report(
        specula(&db)
            .args(["--output", "json", "graph", "--source", "install"])
            .output()
            .unwrap(),
    );
    let serialized = serde_json::to_string(&graph).unwrap();
    assert!(serialized.contains("demo-process"));
    assert!(!serialized.contains("synthetic-secret"));
}

#[test]
fn install_blocks_preserve_readable_indentation() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("test.sqlite3");
    let file = folder.path().join("install.log");
    fs::write(&file, "2026-12-31T09:00:00Z Mac Installer[67]: Connected processes {\n\t\"example\" = {\n\t\t\"Process ID\" = 241;\n\t};\n\t}\n").unwrap();
    report(
        specula(&db)
            .args(["--output", "json", "investigate"])
            .arg(file)
            .output()
            .unwrap(),
    );
    let graph = report(
        specula(&db)
            .args(["--output", "json", "graph", "--source", "install"])
            .output()
            .unwrap(),
    );
    let message = graph["nodes"][1]["details"]["message"].as_str().unwrap();
    assert!(message.contains("\n    \"example\""));
    assert!(message.contains("\n        \"Process ID\""));
    assert!(!message.contains('�'));
}

#[test]
fn investigation_packet_preserves_evidence_and_scopes_process_identity() {
    let folder = tempfile::tempdir().unwrap();
    let db = folder.path().join("store.sqlite3");
    let input = folder.path().join("events.jsonl");
    fs::write(&input, concat!(
        "{\"timestamp\":\"2025-02-01T12:00:00Z\",\"message\":\"same host\",\"host\":\"host-a\",\"pid\":42,\"process_instance\":\"start-a\"}\n",
        "{\"timestamp\":\"2025-02-01T12:00:01Z\",\"message\":\"failure\",\"severity\":\"error\",\"host\":\"host-a\",\"pid\":42,\"process_instance\":\"start-a\"}\n",
        "{\"timestamp\":\"2025-02-01T12:00:02Z\",\"message\":\"other host\",\"host\":\"host-b\",\"pid\":42,\"process_instance\":\"start-a\"}\n"
    )).unwrap();
    let imported = import(&db, &input).output().unwrap();
    assert!(imported.status.success(), "{:?}", imported.stderr);
    let analysis = report(
        specula(&db)
            .args([
                "--output",
                "json",
                "analyse",
                "--baseline",
                "none",
                "--from",
                "2025-02-01T12:00:00Z",
                "--to",
                "2025-02-01T13:00:00Z",
            ])
            .output()
            .unwrap(),
    );
    let analysis_id = analysis["analysis_id"].as_i64().unwrap().to_string();
    let findings = report(
        specula(&db)
            .args(["--output", "json", "findings", "--analysis", &analysis_id])
            .output()
            .unwrap(),
    );
    let id = findings["findings"][0]["id"].as_str().unwrap();
    let packet = report(specula(&db).args(["packet", id]).output().unwrap());
    assert_eq!(packet["kind"], "investigation_packet");
    assert_eq!(packet["schema_version"], 1);
    assert_eq!(packet["investigation"]["finding"]["id"], id);
    assert!(
        !packet["investigation"]["evidence"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(packet["trust_notes"].as_array().unwrap().len() >= 3);
    let neighbours = packet["investigation"]["context"]["nearby"][0]["neighbours"]
        .as_array()
        .unwrap();
    let same = neighbours
        .iter()
        .find(|r| r["redacted_sample"] == "same host")
        .unwrap();
    let other = neighbours
        .iter()
        .find(|r| r["redacted_sample"] == "other host")
        .unwrap();
    assert_eq!(same["relationship"], "shared_process_instance");
    assert_eq!(other["relationship"], "nearby_only");
    let graph = report(
        specula(&db)
            .args(["--output", "json", "graph", id])
            .output()
            .unwrap(),
    );
    let other_node = graph["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|node| node["details"]["message"] == "other host")
        .unwrap();
    assert_eq!(
        other_node["relation"],
        "nearby in export · causation unknown"
    );
    assert_eq!(packet["process"]["records"].as_array().unwrap().len(), 3);
    let bad = specula(&db)
        .args(["packet", id, "--evidence-offset", "1000001"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
    let missing = folder.path().join("missing.sqlite3");
    let result = specula(&missing).args(["packet", id]).output().unwrap();
    assert!(!result.status.success());
    assert!(!missing.exists());
}
