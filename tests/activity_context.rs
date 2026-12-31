use std::{fs, process::Command};

#[test]
fn activity_labels_text_matches_without_claiming_causation() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("test.sqlite3");
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_specula"))
            .arg("--db")
            .arg(&db)
            .args(["--output", "json"])
            .args(args)
            .output()
            .unwrap()
    };
    for (source, name, message) in [
        (
            "ssh",
            "ssh.log",
            "2026-12-31T14:51:14Z [info] [ClaudeSSHManager] Initialized",
        ),
        (
            "main",
            "main.log",
            "2026-12-31T14:51:15Z [info] Claude Desktop started",
        ),
        (
            "other",
            "other.log",
            "2026-12-31T14:51:15Z [info] Unrelated job started",
        ),
    ] {
        let path = dir.path().join(name);
        fs::write(&path, format!("{message}\n")).unwrap();
        let output = run(&[
            "import",
            "--source",
            "syslog",
            "--source-id",
            source,
            path.to_str().unwrap(),
        ]);
        assert!(output.status.success());
    }
    let output = run(&["activity", "--source", "ssh"]);
    assert!(output.status.success());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let activities = report["activities"].as_array().unwrap();
    assert_eq!(activities.len(), 1);
    assert_eq!(activities[0]["stage_hint"], "initialization");
    let related = activities[0]["related"].as_array().unwrap();
    assert_eq!(related.len(), 1);
    assert_eq!(related[0]["relationship"], "text_match_and_time");
    assert_eq!(related[0]["record"]["source_id"], "main");
}

#[test]
fn graph_separates_application_context_and_optional_nearby_records() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("test.sqlite3");
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_specula"))
            .arg("--db")
            .arg(&db)
            .args(["--output", "json"])
            .args(args)
            .output()
            .unwrap()
    };
    for (source, message) in [
        (
            "ssh",
            "2026-12-31T14:51:14Z [info] [ClaudeSSHManager] Initialized",
        ),
        ("fonts", "2026-12-31T14:51:15Z [info] Claude loaded fonts"),
        ("other", "2026-12-31T14:51:16Z [info] Unrelated job"),
    ] {
        let path = dir.path().join(format!("{source}.log"));
        fs::write(&path, format!("{message}\n")).unwrap();
        assert!(
            run(&[
                "import",
                "--source",
                "syslog",
                "--source-id",
                source,
                path.to_str().unwrap()
            ])
            .status
            .success()
        );
    }
    let graph = run(&["graph", "--source", "ssh", "--context"]);
    assert!(graph.status.success());
    let graph: serde_json::Value = serde_json::from_slice(&graph.stdout).unwrap();
    let nodes = graph["nodes"].as_array().unwrap();
    let context = nodes.iter().find(|n| n["kind"] == "context").unwrap();
    assert!(
        context["title"]
            .as_str()
            .unwrap()
            .contains("application context")
    );
    assert!(
        nodes
            .iter()
            .any(|n| n["parent"] == context["id"] && n["details"]["source"] == "fonts")
    );
    assert!(!nodes.iter().any(|n| n["details"]["source"] == "other"));
    let graph = run(&["graph", "--source", "ssh", "--context", "--include-nearby"]);
    assert!(graph.status.success());
    let graph: serde_json::Value = serde_json::from_slice(&graph.stdout).unwrap();
    assert!(graph["nodes"].as_array().unwrap().iter().any(|n| {
        n["title"]
            .as_str()
            .is_some_and(|s| s.contains("Other nearby records"))
    }));
}

#[test]
fn overview_groups_application_hints_and_links_story_to_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("test.sqlite3");
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_specula"))
            .arg("--db")
            .arg(&db)
            .args(["--output", "json"])
            .args(args)
            .output()
            .unwrap()
    };
    for (source, message) in [
        (
            "ssh",
            "[2026-12-31 14:51:14] [error] [ClaudeSSHManager] Initialized",
        ),
        (
            "main",
            "2026-12-31T14:51:15Z [info] Loaded /Applications/Claude.app/Contents/main",
        ),
        ("other", "2026-12-31T14:51:16Z [info] Unrelated task"),
    ] {
        let path = dir.path().join(format!("{source}.log"));
        fs::write(&path, format!("{message}\n")).unwrap();
        assert!(
            run(&["investigate", "--source-id", source, path.to_str().unwrap()])
                .status
                .success()
        );
    }
    let connection = rusqlite::Connection::open(&db).unwrap();
    let updated = connection
        .execute(
            r#"UPDATE findings SET report=json_set(report,'$.detectors',json('["count_change"]'))"#,
            [],
        )
        .unwrap();
    assert!(updated > 0);
    drop(connection);
    let result = run(&["graph"]);
    assert!(result.status.success());
    let graph: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    let nodes = graph["nodes"].as_array().unwrap();
    assert!(
        nodes
            .iter()
            .any(|n| n["parent"] == 0 && n["kind"] == "raw_logs")
    );
    assert!(
        nodes
            .iter()
            .any(|n| n["parent"] == 0 && n["kind"] == "applications")
    );
    let app = nodes
        .iter()
        .find(|n| n["kind"] == "application" && n["title"] == "Claude")
        .unwrap();
    let story = app["details"]["story"].as_array().unwrap();
    assert!(
        story
            .iter()
            .any(|s| s["text"].as_str().unwrap().contains("ClaudeSSHManager"))
    );
    for item in story {
        assert!(
            nodes
                .iter()
                .any(|n| n["id"] == item["node_id"] && n["parent"] == app["id"])
        );
    }
}

#[test]
fn sources_without_findings_remain_browsable_with_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("test.sqlite3");
    let log = dir.path().join("codex.log");
    fs::write(
        &log,
        "2026-12-31T14:51:14Z [info] [CodexManager] Initialized\n",
    )
    .unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_specula"))
            .arg("--db")
            .arg(&db)
            .args(["--output", "json"])
            .args(args)
            .output()
            .unwrap()
    };
    assert!(
        run(&[
            "import",
            "--source",
            "syslog",
            "--source-id",
            "codex",
            log.to_str().unwrap()
        ])
        .status
        .success()
    );
    let result = run(&["graph"]);
    assert!(result.status.success());
    let graph: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    let nodes = graph["nodes"].as_array().unwrap();
    let raw = nodes.iter().find(|n| n["kind"] == "raw_logs").unwrap();
    let source = nodes
        .iter()
        .find(|n| n["parent"] == raw["id"] && n["kind"] == "source")
        .unwrap();
    assert_eq!(source["title"], "codex");
    assert_eq!(source["details"]["visibility"], "has_records");
    let records = nodes
        .iter()
        .find(|n| n["parent"] == source["id"] && n["kind"] == "records")
        .unwrap();
    assert!(
        nodes
            .iter()
            .any(|n| n["parent"] == records["id"] && n["kind"] == "event")
    );
    assert!(run(&["graph", "--source", "codex"]).status.success());
}
