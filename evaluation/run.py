#!/usr/bin/env python3
"""Synthetic CLI acceptance and chronological holdout. Uses local files only."""
import argparse
import datetime as dt
import errno
import json
import resource
import socket
import sqlite3
import subprocess
import tempfile
import time
from pathlib import Path

UTC = dt.timezone.utc


def stamp(base, hour, minute=0):
    return (base + dt.timedelta(hours=hour, minutes=minute)).isoformat().replace("+00:00", "Z")


def record(base, hour, minute, message="cycle completed", **fields):
    return {"timestamp": stamp(base, hour, minute), "message": message, **fields}


def series(base, count=4, hours=range(5), message="cycle completed", **fields):
    return [record(base, hour, minute + 1, message, **fields)
            for hour in hours for minute in range(count)]


class Scenario:
    def __init__(self, binary, root, name, date):
        self.binary = binary
        self.root = root / name
        self.root.mkdir()
        self.base = dt.datetime.fromisoformat(date).replace(tzinfo=UTC)
        self.name = name
        self.db = self.root / "store.db"
        self.export_count = 0
        self.input_counts = dict(records=0, accepted=0, duplicates=0, rejected=0)
        self.evidence = 0
        self.grouping_loss = 0

    def call(self, *args, status=0):
        result = subprocess.run([self.binary, "--db", self.db, *map(str, args)],
                                capture_output=True, check=False)
        assert result.returncode == status, (self.name, args, result.returncode, result.stderr)
        return json.loads(result.stdout) if status == 0 else result

    def load(self, records, start=None, end=None, source="sample", scope="full",
             adapter="json", as_array=False, redact=()):
        self.export_count += 1
        path = self.root / f"export-{self.export_count}"
        if isinstance(records, str):
            path.write_text(records)
        elif as_array:
            path.write_text(json.dumps(records))
        else:
            path.write_text("".join(json.dumps(event) + "\n" for event in records))
        arguments = ["import", "--source", adapter, "--source-id", source, path]
        for field in redact:
            arguments += ["--redact-field", field]
        if start is not None:
            coverage = path.with_suffix(".coverage")
            coverage.write_text(json.dumps({
                "from": stamp(self.base, start), "to": stamp(self.base, end),
                "scope": scope, "complete": True,
            }))
            arguments += ["--coverage", coverage]
        report = self.call(*arguments)
        self.account(report)
        return report, arguments

    def account(self, report):
        counts = report["accounting"]
        assert sum(counts[key] for key in ("accepted", "duplicates", "rejected")) == report["records"]
        assert 0 <= counts["suspected_overlap"] <= counts["accepted"], counts
        self.input_counts["records"] += report["records"]
        for key in ("accepted", "duplicates", "rejected"):
            self.input_counts[key] += counts[key]

    def baseline(self, start=0, end=5):
        return self.call("baseline", "build", "--from", stamp(self.base, start),
                         "--to", stamp(self.base, end))["baseline_id"]

    def analyse(self, baseline, start=5, end=6):
        return self.call("analyse", "--baseline", baseline, "--from", stamp(self.base, start),
                         "--to", stamp(self.base, end))

    def findings(self, analysis):
        arguments = ("findings", "--analysis", analysis["analysis_id"], "--format", "json")
        offset = 0
        findings = []
        while offset is not None:
            page = self.call(*arguments, "--offset", offset)
            assert page["analysis"] == analysis
            findings += page["findings"]
            offset = page["next_offset"]
        assert len(findings) == analysis["findings_count"]
        priorities = [f["investigation_priority"] for f in findings]
        assert priorities == sorted(priorities, reverse=True)
        for finding in findings:
            assert 0 < finding["investigation_priority"] <= 100
            assert finding["investigation_priority"] == sum(finding["score_components"].values())
            inspected = self.call("explain", finding["id"])
            page = inspected
            ids = set()
            member_count = 0
            while True:
                for reference in page["evidence"]:
                    entry = reference["record"]
                    ids.add(entry["event_id"])
                    assert entry["input_position"] > 0 and entry["import_id"] > 0
                    assert entry["source_id"] == finding["source_id"]
                    assert entry["facts"]["parse_status"] == "accepted"
                    member_count += 1
                if page["next_evidence_offset"] is None:
                    break
                page = self.call("explain", finding["id"], "--evidence-offset", page["next_evidence_offset"])
            assert member_count == finding["evidence_count"]
            assert {e["event_id"] for e in inspected["representative_evidence"]} <= ids
            declarations = {item["import_id"] for item in inspected["coverage_declarations"]}
            if "missing_activity" in finding["detectors"]:
                for observation in finding["observations"]:
                    assert observation["coverage_import_ids"]
                    assert set(observation["coverage_import_ids"]) <= declarations
                    assert observation["historical_coverage_by_example"]
                assert all(item["kind"] == "historical" for item in inspected["evidence"])
            if finding["grouped"]:
                with sqlite3.connect(self.db) as connection:
                    templates = {row[0] for row in connection.execute(
                        "SELECT DISTINCT e.template FROM events e JOIN evidence r ON r.event=e.id"
                        " WHERE r.finding=? AND r.kind='analysis'", (finding["id"],))}
                self.grouping_loss += len({o["template_id"] for o in finding["observations"]} - templates)
            self.evidence += member_count
        return findings


def detectors(findings):
    return [set(finding["detectors"]) for finding in findings]


def macos_worker(case, hour, minute, process_id, message="worker pulse", **extra):
    return dict(timestamp=stamp(case.base, hour, minute), eventMessage=message,
                host="vm-a", process="worker", processImagePath="/test/worker",
                process_instance="reported-instance", processID=process_id, **extra)


def check_conflicting_process_identity(case):
    for source, second_pid in (("conflicting-trace", 202), ("consistent-trace", 101)):
        case.load([macos_worker(case, 20, 1, 101, "worker fault", severity="error", trace_id="shared"),
                   macos_worker(case, 20, 2, second_pid, "worker failed", severity="error", trace_id="shared")],
                  20, 21, source=source, adapter="macos")
    findings = case.findings(case.analyse("none", 20, 21))
    separated = [f for f in findings if f["source_id"] == "conflicting-trace"]
    assert len(separated) == 2, "conflicting PIDs shared a trace group"
    assert all(f["evidence_count"] == 1 and f["association"] is None for f in separated)
    assert {f["representative_evidence"][0]["facts"]["pid"] for f in separated} == {101, 202}
    assert all(any("conflicting PIDs" in u for u in f["uncertainties"]) for f in separated)
    grouped, = [f for f in findings if f["source_id"] == "consistent-trace"]
    assert grouped["association"] == "source_scoped_trace_and_time" and grouped["evidence_count"] == 2


def check_conflicting_process_history(case):
    for source, current_pid, count in (("conflicting-heartbeat", 202, 1),
                                       ("consistent-heartbeat", 101, 6)):
        case.load([macos_worker(case, hour, 1, 101) for hour in range(5)],
                  0, 5, source=source, adapter="macos")
        case.load([macos_worker(case, 21, minute, current_pid, severity="error")
                   for minute in range(1, count + 1)], 21, 22, source=source, adapter="macos")
    analysis = case.analyse(case.baseline(), 21, 22)
    findings = case.findings(analysis)
    conflicted, = [f for f in findings if f["source_id"] == "conflicting-heartbeat"]
    assert conflicted["detectors"] == ["provisional_high_severity"]
    assert conflicted["evidence_count"] == 1, "conflicting PID borrowed the historical heartbeat"
    assert analysis["source_coverage"]["conflicting-heartbeat"] == {
        "analysis": {"complete": 1}, "baseline": {"complete": 5}}
    abstentions = analysis["detector_abstentions"]["conflicting-heartbeat"]
    assert abstentions["count_unresolved_resource_identity"] == 1
    assert abstentions["novelty_unresolved_resource_identity"] == 1
    assert abstentions["missing_conflicting_process_attribution"] == 1
    consistent, = [f for f in findings if f["source_id"] == "consistent-heartbeat"]
    assert set(consistent["detectors"]) == {"count_change", "provisional_high_severity"}
    comparison = consistent["observations"][0]["comparison"]
    assert (comparison["baseline_median"], comparison["observed_count"]) == (1, 6)


def check_redacted_process_identity(case):
    for source, pids, alias in (
        ("masked-pid-trace", (101, 202), False),
        ("retained-pid-alias", (101, 101), True),
        ("no-pid-trace", (None, None), False),
    ):
        events = [
            macos_worker(case, 23, minute, pid, message, severity="error", trace_id="shared",
                         **({"pid": pid} if alias else {}))
            for minute, (pid, message) in enumerate(zip(pids, ("worker fault", "worker failed")), 1)
        ]
        case.load(events, 23, 24, source=source, adapter="macos", redact=["processID"])
    findings = case.findings(case.analyse("none", 23, 24))
    separated = [f for f in findings if f["source_id"] == "masked-pid-trace"]
    assert len(separated) == 2, "fully redacted PIDs shared a trace group"
    for finding in separated:
        assert finding["detectors"] == ["provisional_high_severity"]
        assert finding["evidence_count"] == 1 and finding["association"] is None
        facts = finding["representative_evidence"][0]["facts"]
        assert facts["pid"] is None and facts["unresolved_process"] is True
    for source, retained_pid in (("retained-pid-alias", 101), ("no-pid-trace", None)):
        grouped, = [f for f in findings if f["source_id"] == source]
        assert grouped["association"] == "source_scoped_trace_and_time" and grouped["evidence_count"] == 2
        assert all(e["facts"]["pid"] == retained_pid and e["facts"]["unresolved_process"] is False
                   for e in grouped["representative_evidence"])


def check_redacted_process_history(case):
    source = "masked-pid-history"
    case.load([macos_worker(case, hour, 1, 101) for hour in range(5)],
              0, 5, source=source, adapter="macos", redact=["processID"])
    case.load([macos_worker(case, 24, minute, 202, severity="error") for minute in range(1, 7)],
              24, 25, source=source, adapter="macos", redact=["processID"])
    analysis = case.analyse(case.baseline(), 24, 25)
    findings = case.findings(analysis)
    assert analysis["source_coverage"][source] == {
        "analysis": {"complete": 1}, "baseline": {"complete": 5}}
    assert detectors(findings) == [{"provisional_high_severity"}] * 6, (
        "fully redacted PIDs borrowed historical counts or merged evidence", detectors(findings))
    assert sum(f["evidence_count"] for f in findings) == 6
    for finding in findings:
        evidence, = case.call("explain", finding["id"])["evidence"]
        assert evidence["kind"] == "analysis"
        assert evidence["record"]["facts"]["pid"] is None
        assert evidence["record"]["facts"]["unresolved_process"] is True
    abstentions = analysis["detector_abstentions"][source]
    assert abstentions["count_unresolved_resource_identity"] == 6
    assert abstentions["novelty_unresolved_resource_identity"] == 6


def check_blank_trace_identity(case):
    case.load([
        record(case.base, 25, minute, message, severity="error", trace_id="   ",
               span_id="\u2003", correlation_id=" \t ")
        for minute, message in enumerate(("exporter fault", "scheduler failed"), 1)
    ], source="blank-trace")
    findings = case.findings(case.analyse("none", 25, 26))
    assert detectors(findings) == [{"provisional_high_severity"}] * 2, (
        "blank trace ID grouped unrelated errors", detectors(findings))
    for finding in findings:
        evidence, = case.call("explain", finding["id"])["evidence"]
        event = evidence["record"]
        assert finding["association"] is None and not finding["grouped"]
        assert event["trace_id"] is None
        assert event["facts"]["span_id"] is None and event["facts"]["correlation_id"] is None


def check_blank_process_history(case):
    source = "blank-process-instance"
    case.load([dict(macos_worker(case, hour, 1, 101), process_instance="   ")
               for hour in range(5)], 0, 5, source=source, adapter="macos")
    case.load([dict(macos_worker(case, 26, minute, 101, severity="error"), process_instance="   ")
               for minute in range(1, 7)], 26, 27, source=source, adapter="macos")
    analysis = case.analyse(case.baseline(), 26, 27)
    findings = case.findings(analysis)
    assert analysis["source_coverage"][source] == {
        "analysis": {"complete": 1}, "baseline": {"complete": 5}}
    assert detectors(findings) == [{"provisional_high_severity"}] * 6, (
        "blank process instance established historical comparison or grouping", detectors(findings))
    for finding in findings:
        evidence, = case.call("explain", finding["id"])["evidence"]
        event = evidence["record"]
        assert evidence["kind"] == "analysis" and event["resource"]["process_instance"] is None
        assert event["facts"]["pid"] == 101 and event["facts"]["unresolved_process"] is True
    abstentions = analysis["detector_abstentions"][source]
    assert abstentions["count_unresolved_resource_identity"] == 6
    assert abstentions["novelty_unresolved_resource_identity"] == 6


def check_conflicting_severity(case):
    for source, message_type, supplied, redact in (
        ("explicit-critical", "Default", "critical", []),
        ("native-fault", "Fault", "info", []),
        ("equivalent-levels", "Fault", "critical", []),
        ("masked-critical", "Default", "critical", ["severity"]),
        ("unknown-primary", "Unmapped", "error", []),
    ):
        case.load([dict(timestamp=stamp(case.base, 22, 1), eventMessage="worker report",
                        messageType=message_type, severity=supplied)],
                  22, 23, source=source, adapter="macos", redact=redact)
    findings = case.findings(case.analyse("none", 22, 23))
    by_source = {f["source_id"]: f for f in findings}
    assert set(by_source) == {"explicit-critical", "native-fault", "equivalent-levels", "unknown-primary"}, by_source.keys()
    for source, (level, conflict) in {
        "explicit-critical": ("critical", True), "native-fault": ("critical", True),
        "equivalent-levels": ("critical", False), "unknown-primary": ("error", False),
    }.items():
        finding = by_source[source]
        assert finding["detectors"] == ["provisional_high_severity"]
        evidence, = finding["representative_evidence"]
        assert evidence["severity"] == level and evidence["facts"]["severity_conflict"] is conflict
        assert any("severity fields disagree" in u for u in finding["uncertainties"]) is conflict


def request_comparison(fixture, source, messages, expected_templates):
    rows = series(fixture.base, hours=range(8, 14))
    assert len(rows) == len(messages) == 24
    for row, message in zip(rows, messages):
        row["message"] = message
    fixture.load(rows[:20], 8, 13, source=source)
    baseline = fixture.baseline(8, 13)
    fixture.load(rows[20:], 13, 14, source=source)
    analysis = fixture.analyse(baseline, 13, 14)
    assert analysis["source_coverage"][source] == {
        "baseline": {"complete": 5}, "analysis": {"complete": 1}}
    with sqlite3.connect(fixture.db) as db:
        counts = db.execute("SELECT count(*), count(DISTINCT template) FROM events WHERE source=?",
                            (source,)).fetchone()
        assert counts == (24, expected_templates), (source, counts)
    return fixture.findings(analysis)


def check_timestamp_offset_signs(case, end_ns):
    start = "2016-12-31T23:30:00-00:30"
    end = "2017-01-01T05:30:00-00:30"
    origin = "2017-01-01T05:05:00-00:30"
    observed = "2017-01-01T05:06:00-00:30"
    sources = {}
    for adapter, message_key in (("json", "message"), ("macos", "eventMessage")):
        valid = {"timestamp": origin, "observed_timestamp": observed,
                 message_key: "negative offset sample", "severity": "error"}
        for field, reason in (("timestamp", "missing_or_invalid_timestamp"),
                              ("observed_timestamp", "invalid_observed_timestamp")):
            source = f"{adapter}-{field}-offset-sign"
            sources[source] = {"parse_loss": 6}
            invalid = dict(valid, **{field: valid[field].replace("-00:30", "−00:30")})
            report, _ = case.load([valid, invalid], 24, 30, adapter=adapter, source=source)
            counts = report["accounting"]
            assert (counts["accepted"], counts["duplicates"], counts["rejected"]) == (1, 0, 1), counts
            assert counts["rejection_examples"] == [[2, reason]], counts

        source = f"{adapter}-ascii-offset"
        sources[source] = {"complete": 6}
        path = case.root / f"{source}.ndjson"
        path.write_text(json.dumps(valid) + "\n")
        manifest = path.with_suffix(".coverage")
        arguments = ["import", "--source", adapter, "--source-id", source, path, "--coverage", manifest]
        declaration = {"from": start, "to": end, "scope": "full", "complete": True}
        for field, endpoint in (("from", b"start"), ("to", b"end")):
            malformed = declaration[field].replace("-00:30", "−00:30")
            manifest.write_text(json.dumps(dict(declaration, **{field: malformed})))
            failed = case.call(*arguments, status=2)
            assert not failed.stdout and b"invalid window " + endpoint in failed.stderr
            assert malformed.encode() not in failed.stderr
        manifest.write_text(json.dumps(declaration))
        report = case.call(*arguments)
        case.account(report)
        assert report["accounting"]["accepted"] == 1

    for command in (("baseline", "build"), ("analyse", "--baseline", "none")):
        for index, endpoint in ((0, b"start"), (1, b"end")):
            bounds = [start, end]
            malformed = bounds[index].replace("-00:30", "−00:30")
            bounds[index] = malformed
            failed = case.call(*command, "--from", bounds[0], "--to", bounds[1], status=2)
            assert not failed.stdout and b"invalid window " + endpoint in failed.stderr
            assert malformed.encode() not in failed.stderr

    # These ASCII-offset endpoints normalize to 00:00 and 06:00 UTC.
    assert case.call("baseline", "build", "--from", start, "--to", end)["baseline_id"]
    analysis = case.call("analyse", "--baseline", "none", "--from", start, "--to", end)
    for source, expected in sources.items():
        assert analysis["source_coverage"][source]["analysis"] == expected
    findings = [finding for finding in case.findings(analysis) if finding["source_id"] in sources]
    assert {finding["source_id"] for finding in findings} == sources.keys()
    assert len(findings) == len(sources)
    for finding in findings:
        evidence, = finding["representative_evidence"]
        assert finding["evidence_count"] == 1 and evidence["input_position"] == 1
        assert evidence["origin_unix_ns"] == end_ns + 20_100_000_000_000
        assert evidence["observed_unix_ns"] == end_ns + 20_160_000_000_000


def check_generic_pid_fields(case):
    records = [
        record(case.base, 30, 1, "opaque alias", processID="opaque-label", severity="error"),
        record(case.base, 30, 2, "documented pid", pid=7, processID=8, severity="error"),
        record(case.base, 30, 3, "numeric alias", processID=9, severity="error"),
    ]
    source = "generic-pid-fields"
    report, _ = case.load(records, 30, 36, source=source)
    counts = report["accounting"]
    assert (counts["accepted"], counts["duplicates"], counts["rejected"]) == (3, 0, 0), counts
    analysis = case.analyse("none", 30, 36)
    assert analysis["source_coverage"][source]["analysis"] == {"complete": 6}
    findings = [f for f in case.findings(analysis) if f["source_id"] == source]
    facts = {}
    for finding in findings:
        assert finding["evidence_count"] == 1
        evidence, = finding["representative_evidence"]
        facts[evidence["input_position"]] = (evidence["facts"]["pid"],
                                              evidence["facts"]["unresolved_process"])
    assert len(findings) == 3
    assert facts == {1: (None, False), 2: (7, True), 3: (None, False)}


def run_development(binary, root):
    results = []

    def case(number, date="2025-02-01"):
        scenario = Scenario(binary, root, f"FX-{number:02}", date)
        results.append(scenario)
        return scenario

    case1 = case(1)
    churn = [record(case1.base, hour, minute + 1, f"accepted request_id=req-{hour}-{minute} at "
                  f"{stamp(case1.base, hour, minute)}", attributes={"status_code": 201})
             for hour in range(6) for minute in range(4)]
    case1.load(churn[:20], 0, 5)
    baseline = case1.baseline()
    case1.load(churn[20:], 5, 6)
    assert not case1.findings(case1.analyse(baseline))
    with sqlite3.connect(case1.db) as db:
        assert db.execute("SELECT count(*), count(DISTINCT template) FROM events").fetchone() == (24, 1)
    quoted = [f'request_id="req-{index}"' for index in range(24)]
    assert not request_comparison(case1, "quoted", quoted, 1)
    structured = [json.dumps({"request_id": f"req-{index}"}) for index in range(24)]
    assert not request_comparison(case1, "json-key", structured, 1)
    raw_baseline = case1.call("baseline", "build", "--from", stamp(case1.base, 5),
                              "--to", stamp(case1.base, 7))["baseline_id"]
    case1.call("analyse", "--baseline", raw_baseline, "--from", stamp(case1.base, 6),
               "--to", stamp(case1.base, 7), status=2)

    for number, expected in [(2, "count_change"), (3, "template_novelty"), (4, "parameter_novelty")]:
        fixture = case(number)
        history_fields = {"attributes": {"destination": "alpha.example.test", "destination_port": 443}} if number == 4 else {}
        prefix = "x" * 660
        history_message = prefix + " cache unchanged" if number == 3 else "cycle completed"
        fixture.load(series(fixture.base, count=1 if number == 2 else 4,
                            message=history_message, **history_fields), 0, 5)
        baseline = fixture.baseline()
        if number == 4:
            blank_destinations = [
                record(fixture.base, 6, minute,
                       attributes={"destination": destination, "destination_port": 443})
                for minute, destination in enumerate(["   ", "\u2003\u00a0", "", "alpha.example.test"], 1)
            ]
            report, _ = fixture.load(blank_destinations, 6, 7)
            assert report["accounting"]["accepted"] == 4
            analysis = fixture.analyse(baseline, 6, 7)
            assert analysis["source_coverage"]["sample"]["analysis"] == {"complete": 1}
            findings = fixture.findings(analysis)
            assert not findings, ("blank destinations produced findings", detectors(findings))
        if number == 2:
            after = series(fixture.base, count=36, hours=[5])
        elif number == 3:
            after = series(fixture.base, hours=[5], message=history_message) + [
                record(fixture.base, 5, 11, prefix + " cache mode changed")]
        else:
            after = series(fixture.base, count=3, hours=[5], **history_fields) + [
                record(fixture.base, 5, 11, attributes={"destination": "beta.example.test", "destination_port": 8443})]
            after[0]["attributes"] = {"destination": "   ", "destination_port": 443}
        fixture.load(after, 5, 6)
        findings = fixture.findings(fixture.analyse(baseline))
        assert detectors(findings) == [{expected}]
        if number == 2:
            comparison = findings[0]["observations"][0]["comparison"]
            assert (comparison["observed_count"], comparison["baseline_median"]) == (36, 1)
        if number == 3:
            example, = findings[0]["representative_evidence"]
            assert example["redacted_sample"] == prefix[:512] + "… [sample truncated]"
            assert example["facts"]["template_version"] == 15

            outcomes = ["request=success"] * 20 + ["request=failed"] * 4
            changed = request_comparison(fixture, "outcomes", outcomes, 2)
            novelty, = [item for item in changed if "template_novelty" in item["detectors"]]
            assert novelty["source_id"] == "outcomes"
            assert novelty["observations"][0]["observed_count"] == 4
            assert novelty["representative_evidence"][0]["redacted_sample"] == "request=failed"

            # The redacted prefix exceeds 256 KiB even though each input fits.
            expanded = [
                record(fixture.base, 6, minute, f"token={value} " * 24000 + outcome)
                for minute, (value, outcome) in enumerate([
                    ("x", "worker failed"), ("y", "worker failed"), ("x", "worker recovered")
                ])
            ]
            report, _ = fixture.load(expanded, source="expanded")
            assert report["accounting"]["accepted"] == 3
            with sqlite3.connect(fixture.db) as db:
                rows = db.execute("SELECT template, sample FROM events WHERE source='expanded' "
                                  "ORDER BY position").fetchall()
            assert len(rows) == 3
            assert rows[0][0] == rows[1][0] != rows[2][0]
            assert {sample for _, sample in rows} == {("[redacted] " * 47)[:512] + "… [sample truncated]"}
        if number == 4:
            finding = findings[0]
            observation = finding["observations"][0]
            assert observation["new_parameter_names"] == ["destination", "destination_port"]
            changes = observation["parameter_novelty_examples"]
            assert changes["destination_port"]["value"] == 8443
            for name, change in changes.items():
                example, = [record for record in finding["representative_evidence"]
                            if record["event_id"] == change["event_id"]]
                assert example["input_position"] == 4
                assert example["parameters"][name] == change["value"]
            explained = fixture.call("explain", finding["id"])
            blank, = [item["record"] for item in explained["evidence"]
                      if item["kind"] == "analysis" and item["record"]["input_position"] == 1]
            assert blank["parameters"] == {"destination_port": 443}

    cold = case(5)
    empty = cold.baseline()
    cold.load([record(cold.base, 5, 2, "startup issue", severity="critical")])
    for baseline, state in [("none", "no_baseline_selected"), (empty, "insufficient_covered_history")]:
        analysis = cold.analyse(baseline)
        assert analysis["baseline_state"] == state
        assert detectors(cold.findings(analysis)) == [{"provisional_high_severity"}]
    for number in range(129):
        cold.load("{\n", source=f"unrelated-{number}")
    analysis = cold.analyse("none", 6, 7)
    assert analysis["source_coverage"] == {} and analysis["analysis_data_state"] == "no_events"
    assert not cold.findings(analysis)

    for number in (6, 7):
        absence = case(number)
        absence.load(series(absence.base, count=1), 0, 5)
        baseline = absence.baseline()
        if number == 6:
            absence.load([], 5, 6, as_array=True)
        else:
            absence.load([], as_array=True)
        analysis = absence.analyse(baseline)
        assert analysis["source_coverage"] == {"sample": {
            "analysis": {"complete" if number == 6 else "unknown": 1},
            "baseline": {"complete": 5},
        }}
        assert detectors(absence.findings(analysis)) == (
            [{"missing_activity"}] if number == 6 else [])
        if number == 7:
            report, _ = absence.load("[\f]", 5, 6)
            analysis = absence.analyse(baseline)
            assert not absence.findings(analysis), "malformed array established coverage"
            assert analysis["source_coverage"]["sample"]["analysis"] == {"parse_loss": 1}
            assert report["records"] == 1 and report["accounting"]["accepted"] == 0
            assert report["accounting"]["rejection_examples"] == [
                [1, "malformed_or_ambiguous_json_or_depth_limit"]]
        if number == 6:
            absence.load([], 7, 8, as_array=True)
            absence.load([], 8, 9, as_array=True)
            rejected, _ = absence.load([record(absence.base, 5, 12),
                                        record(absence.base, 7, 12, observed_timestamp="invalid")], 6, 7)
            assert rejected["accounting"]["rejection_reasons"] == {
                "timestamp_outside_declared_coverage": 1, "invalid_observed_timestamp": 1}
            analysis = absence.analyse(baseline, 5, 9)
            assert analysis["source_coverage"]["sample"]["analysis"] == {
                "coverage_timestamp_conflict": 2, "parse_loss": 1, "complete": 1}
            finding, = absence.findings(analysis)
            assert finding["detectors"] == ["missing_activity"]
            assert finding["observations"][0]["hour_start_unix_ns"] == (
                int(absence.base.timestamp()) + 8 * 3600) * 10**9
            oversized, _ = absence.load([record(absence.base, 8, 10, "x" * (256 * 1024))], 6, 7)
            assert oversized["accounting"]["rejection_reasons"] == {"record_too_large": 1}
            uncertain = absence.analyse(baseline, 8, 9)
            assert uncertain["source_coverage"]["sample"]["analysis"] == {"parse_loss": 1}
            assert uncertain["source_coverage"]["sample"]["baseline"] == {"complete": 5}
            assert not absence.findings(uncertain)
            assert absence.findings(analysis) == [finding]

    grouping = case(8)
    identity = {"host": "vm-a", "service": "scheduler"}
    grouping.load(series(grouping.base, **identity), 0, 5)
    baseline = grouping.baseline()
    current = series(grouping.base, hours=[5], **identity) + [
        record(grouping.base, 5, 7, detail, trace_id="synthetic-update", **identity)
        for detail in ["update started", "new mode activated", "configuration loaded", "restart complete"]]
    grouping.load(current, 5, 6)
    analysis = grouping.analyse(baseline)
    first = grouping.findings(analysis)
    assert detectors(first) == [{"template_novelty"}] and first[0]["grouped"]
    assert len(first[0]["observations"]) == 4
    assert grouping.call("findings", "--analysis", analysis["analysis_id"], "--format", "json")["findings"] == first
    grouping.call("feedback", first[0]["id"], "--status", "dismissed")
    explained = grouping.call("explain", first[0]["id"])["finding"]
    assert explained["feedback"] == "dismissed"
    assert explained["investigation_priority"] == first[0]["investigation_priority"]
    for number in range(6):
        grouping.load([record(grouping.base, 6, 1, severity="error")],
                      6, 7, source=f"tied-{number}")
    repeated = [grouping.findings(grouping.analyse("none", 6, 7)) for _ in range(3)]
    assert all(len(report) == 6 and len({f["investigation_priority"] for f in report}) == 1
               for report in repeated)
    orders = [[f["source_id"] for f in report] for report in repeated]
    assert orders[0] == orders[1] == orders[2], "analysis IDs changed tied finding order"
    assert len({f["id"] for report in repeated for f in report}) == 18

    severity = case(9)
    severity.load(series(severity.base, severity="error"), 0, 5)
    baseline = severity.baseline()
    severity.load(series(severity.base, hours=[5], severity="error"), 5, 6)
    assert detectors(severity.findings(severity.analyse(baseline))) == [{"provisional_high_severity"}]

    replay = case(10, "2016-12-31")
    event = record(replay.base, 5, 5, "do not interpret $(printf synthetic)\x1b[2J", severity="error")
    late = record(replay.base, 5, 1, "earlier event", event_id="reliable")
    body = "\n".join(map(json.dumps, [event, event, late, dict(late, message="conflict")]))
    report, arguments = replay.load(body + "\n{bad\n42\n{\"message\":\"no date\"}\n" + (" " * 270000) + "{}\n", 5, 6)
    counts = report["accounting"]
    assert (counts["accepted"], counts["duplicates"], counts["rejected"]) == (3, 0, 5)
    assert replay.call("import-report", "--import", report["import_id"])["accounting"] == counts
    repeated = replay.call(*arguments)
    replay.account(repeated)
    assert repeated["exact_replay"] and repeated["accounting"]["duplicates"] == 3
    repeated_event, _ = replay.load([event])
    assert repeated_event["accounting"]["suspected_overlap"] == 1
    explicit, _ = replay.load([late])
    assert explicit["accounting"]["duplicates"] == 1
    replay_analysis = replay.analyse("none")
    assert replay_analysis["source_coverage"]["sample"]["analysis"] == {"parse_loss": 1}
    finding = replay.findings(replay_analysis)[0]
    assert finding["evidence_count"] == 3
    assert "\x1b" not in finding["representative_evidence"][0]["redacted_sample"]

    first, _ = replay.load([event], source="fallback", as_array=True)
    assert first["accounting"]["suspected_overlap"] == 0
    overlap, arguments = replay.load([event], source="fallback")
    original = overlap["accounting"]
    assert (original["accepted"], original["suspected_overlap"]) == (1, 1)
    repeated = replay.call(*arguments)
    replay.account(repeated)
    assert repeated["exact_replay"] and repeated["import_id"] == overlap["import_id"]
    assert repeated["accounting"] == dict(original, accepted=0, duplicates=1, suspected_overlap=0)
    assert replay.call("import-report", "--import", overlap["import_id"])["accounting"] == original

    pulse = record(replay.base, 5, 12)
    identified = dict(pulse, event_id="pulse-1")
    for source, first_record, second_record, expected in [
        ("id-added", pulse, identified, 1),
        ("id-removed", identified, pulse, 1),
        ("id-null", dict(pulse, event_id=None), pulse, 1),
        ("distinct-ids", identified, dict(pulse, event_id="pulse-2"), 0),
        ("nested-id", dict(pulse, attributes={"event_id": "a"}),
         dict(identified, attributes={"event_id": "b"}), 0),
    ]:
        first, _ = replay.load([first_record], source=source)
        assert first["accounting"]["suspected_overlap"] == 0
        second, _ = replay.load([second_record], source=source)
        counts = second["accounting"]
        assert (counts["accepted"], counts["suspected_overlap"]) == (1, expected), (source, counts)
    coverage = replay.analyse("none")["source_coverage"]
    for source in ("id-added", "id-removed", "id-null"):
        assert coverage[source]["analysis"] == {"suspected_export_overlap": 1}, coverage[source]

    blank_ids = [dict(late, message=f"reading {position}", event_id=event_id)
                 for position, event_id in enumerate(["   ", "   ", "\u2003\u00a0", ""], 1)]
    report, _ = replay.load([*blank_ids, late], source="blank-id")
    counts = report["accounting"]
    assert (counts["accepted"], counts["duplicates"], counts["rejected"]) == (1, 0, 4), counts
    assert counts["rejection_examples"] == [[position, "invalid_event_id"] for position in range(1, 5)]
    valid_replay, _ = replay.load([late], source="blank-id")
    assert not valid_replay["exact_replay"]
    assert valid_replay["accounting"]["duplicates"] == 1

    # Write decimal literals directly so Python never rounds them to float.
    reading = record(replay.base, 5, 1, event_id="meter", attributes={"value": "DECIMAL"})
    decimal = json.dumps(reading).replace('"DECIMAL"', "1.000000000000000001")
    changed = json.dumps(reading).replace('"DECIMAL"', "1.000000000000000002")
    reordered = json.dumps(reading, sort_keys=True).replace('"DECIMAL"', "1.000000000000000001")
    report, _ = replay.load("\n".join([decimal, changed, reordered]), source="decimal")
    counts = report["accounting"]
    assert (counts["accepted"], counts["duplicates"], counts["rejected"]) == (1, 1, 1), counts
    assert counts["rejection_examples"] == [[2, "conflicting_event_id"]]

    # A user object shaped like serde_json's internal number must stay an object.
    imitation = dict(reading, attributes={"value": {"$serde_json::private::Number": "1.000000000000000001"}})
    report, _ = replay.load([imitation], source="decimal")
    assert report["accounting"]["rejection_examples"] == [[1, "conflicting_event_id"]]

    for counter, overlap in [(18446744073709551616, 0), (18446744073709551617, 0),
                             (18446744073709551616, 1)]:
        reading = record(replay.base, 5, 1, attributes={"counter": counter})
        report, _ = replay.load([reading], source="counter", as_array=bool(overlap))
        counts = report["accounting"]
        assert counts["accepted"] == 1 and counts["suspected_overlap"] == overlap, counts

    mixed = replay.root / "array-record.ndjson"
    mixed.write_text("\ufeff[]\n\n" + json.dumps(event) + "\n")
    arguments = ["import", "--source", "json", "--source-id", "mixed", mixed]
    replay.call(*arguments, status=1)
    report = replay.call(*arguments, "--input-format", "ndjson")
    replay.account(report)
    counts = report["accounting"]
    assert (counts["accepted"], counts["duplicates"], counts["rejected"]) == (1, 0, 1)
    assert counts["rejection_examples"] == [[1, "unsupported_record"]]
    repeated = replay.call(*arguments, "--input-format", "ndjson")
    replay.account(repeated)
    assert repeated["exact_replay"] and repeated["accounting"]["duplicates"] == 1
    assert replay.call("import-report", "--import", report["import_id"])["accounting"] == counts

    multiline = replay.root / "multiline-array.json"
    multiline.write_text("[\n" + json.dumps(event) + "\n]\n")
    arguments = ["import", "--source", "json", "--source-id", "multiline", multiline]
    array_import = replay.call(*arguments)
    replay.account(array_import)
    array_replay = replay.call(*arguments, "--input-format", "json-array")
    replay.account(array_replay)
    assert array_replay["exact_replay"] and array_replay["import_id"] == array_import["import_id"]
    replay.call(*arguments, "--input-format", "ndjson", "--redact-field", "message", status=2)
    line_import = replay.call(*arguments, "--input-format", "ndjson")
    replay.account(line_import)
    assert line_import["import_id"] != array_import["import_id"] and not line_import["exact_replay"]
    counts = line_import["accounting"]
    assert (counts["accepted"], counts["duplicates"], counts["rejected"]) == (1, 0, 2)
    assert counts["suspected_overlap"] == 1

    invalid_array = replay.root / "invalid-array.json"
    invalid_array.write_text("[" + json.dumps(event) + "]\f")
    replay.call("import", "--source", "json", "--source-id", "trailing-data", invalid_array, status=1)
    with sqlite3.connect(replay.db) as db:
        assert db.execute("SELECT count(*) FROM batches WHERE source='trailing-data'").fetchone() == (0,)
        assert db.execute("SELECT count(*) FROM events WHERE source='trailing-data'").fetchone() == (0,)

    report, _ = replay.load("\f\n \t\r\n" + json.dumps(event) + "\n", source="invalid-line")
    assert (report["records"], report["accounting"]["accepted"]) == (2, 1)
    assert report["accounting"]["rejection_examples"] == [
        [1, "malformed_or_ambiguous_json_or_depth_limit"]]

    leap = "2016-12-31T23:59:60Z"
    before = "2016-12-31T23:59:59.999999999Z"
    after = "2017-01-01T00:00:00Z"
    for adapter, message_key, leap_time, last_time in (
        ("json", "message", leap, before),
        ("macos", "eventMessage", "2017-01-01 00:59:60.125+0100",
         "2017-01-01 00:59:59.999999999+0100"),
    ):
        records = [
            {"timestamp": leap_time, message_key: "origin leap"},
            {"timestamp": last_time, "observed_timestamp": leap_time, message_key: "observed leap"},
            {"timestamp": last_time, "observed_timestamp": after, message_key: "boundary error",
             "severity": "error"},
        ]
        report, arguments = replay.load(records, 23, 24, source=adapter, adapter=adapter)
        counts = report["accounting"]
        assert (counts["accepted"], counts["duplicates"], counts["rejected"]) == (1, 0, 2), counts
        assert counts["rejection_examples"] == [
            [1, "unsupported_leap_second"], [2, "unsupported_observed_leap_second"]], counts
        manifest = arguments[-1]
        declaration = json.loads(manifest.read_text())
        manifest.write_text(json.dumps(dict(declaration, to=leap)))
        failed = replay.call(*arguments, status=2)
        assert not failed.stdout and b"unsupported leap second in window end" in failed.stderr
        assert leap.encode() not in failed.stderr
    analysis = replay.analyse("none", 23, 24)
    for adapter in ("json", "macos"):
        assert analysis["source_coverage"][adapter]["analysis"] == {"parse_loss": 1}
    findings = replay.findings(analysis)
    assert len(findings) == 2
    end_ns = int(dt.datetime(2017, 1, 1, tzinfo=UTC).timestamp()) * 10**9
    for finding in findings:
        evidence, = finding["representative_evidence"]
        assert evidence["origin_unix_ns"] == end_ns - 1
        assert evidence["observed_unix_ns"] == end_ns
    for command, start, end, endpoint in (
        (("baseline", "build"), "2016-12-31T23:00:00Z", leap, b"end"),
        (("analyse", "--baseline", "none"), leap, "2017-01-01T01:00:00Z", b"start"),
    ):
        failed = replay.call(*command, "--from", start, "--to", end, status=2)
        assert not failed.stdout and b"unsupported leap second in window " + endpoint in failed.stderr
        assert leap.encode() not in failed.stderr

    lower = "2017-01-01T00:00:00.123456789Z"
    upper = "2017-01-01T00:00:00.123456790Z"
    imprecise = "2017-01-01T00:00:00.1234567891Z"
    for adapter, message_key, extra_fraction in (
        ("json", "message", imprecise),
        ("macos", "eventMessage", "2017-01-01 01:00:00.1234567891+0100"),
    ):
        records = [
            {"timestamp": extra_fraction, message_key: "imprecise origin", "severity": "error"},
            {"timestamp": lower, "observed_timestamp": extra_fraction, message_key: "imprecise observation",
             "severity": "error"},
            {"timestamp": lower, "observed_timestamp": upper, message_key: "inclusive start", "severity": "error"},
            {"timestamp": upper, message_key: "exclusive end", "severity": "error"},
        ]
        report, arguments = replay.load(records, 24, 25, source=f"{adapter}-precision", adapter=adapter)
        counts = report["accounting"]
        assert (counts["accepted"], counts["duplicates"], counts["rejected"]) == (2, 0, 2), counts
        assert counts["rejection_examples"] == [
            [1, "unsupported_timestamp_precision"], [2, "unsupported_observed_timestamp_precision"]], counts
        manifest = arguments[-1]
        declaration = json.loads(manifest.read_text())
        for field, endpoint in (("from", b"start"), ("to", b"end")):
            manifest.write_text(json.dumps(dict(declaration, **{field: imprecise})))
            failed = replay.call(*arguments, status=2)
            assert not failed.stdout and b"unsupported timestamp precision in window " + endpoint in failed.stderr
            assert imprecise.encode() not in failed.stderr
    analysis = replay.analyse("none", 24, 25)
    for adapter in ("json", "macos"):
        assert analysis["source_coverage"][f"{adapter}-precision"]["analysis"] == {"parse_loss": 1}
    boundary = replay.call("analyse", "--baseline", "none", "--from", lower, "--to", upper)
    findings = replay.findings(boundary)
    assert len(findings) == 2
    for finding in findings:
        evidence, = finding["representative_evidence"]
        assert evidence["redacted_sample"] == "inclusive start"
        assert evidence["origin_unix_ns"] == end_ns + 123456789
        assert evidence["observed_unix_ns"] == end_ns + 123456790
    for command in (("baseline", "build"), ("analyse", "--baseline", "none")):
        for start, end, endpoint in ((imprecise, upper, b"start"), (lower, imprecise, b"end")):
            failed = replay.call(*command, "--from", start, "--to", end, status=2)
            assert not failed.stdout and b"unsupported timestamp precision in window " + endpoint in failed.stderr
            assert imprecise.encode() not in failed.stderr
    valid = {"timestamp": "2017-01-01 07:05:00.123456+0130",
             "observed_timestamp": "2017-01-01T02:06:00-0330",
             "eventMessage": "compact offset sample", "severity": "error"}
    malformed_times = ["2017-01-0105:35:00+0000", "2017-01-01T07:05:00+01::30",
                       "2017-01-01 07:05:00+01 30", "2017-01-01  07:05:00+0130"]
    for source, field, reason in (
        ("macos-origin-syntax", "timestamp", "missing_or_invalid_timestamp"),
        ("macos-observed-syntax", "observed_timestamp", "invalid_observed_timestamp"),
    ):
        records = [valid] + [dict(valid, **{field: value}) for value in malformed_times]
        report, _ = replay.load(records, 24, 30, source=source, adapter="macos")
        counts = report["accounting"]
        assert (counts["accepted"], counts["duplicates"], counts["rejected"]) == (1, 0, 4), counts
        assert counts["rejection_examples"] == [[position, reason] for position in range(2, 6)], counts
    control = dict(valid, timestamp="2017-01-01 07:05:00.123456+01:30",
                   observed_timestamp="2017-01-01T05:36:00Z")
    report, _ = replay.load([control], 24, 30, source="macos-valid-syntax", adapter="macos")
    assert report["accounting"]["accepted"] == 1
    analysis = replay.analyse("none", 24, 30)
    coverage = analysis["source_coverage"]
    assert coverage["macos-origin-syntax"]["analysis"] == {"parse_loss": 6}
    assert coverage["macos-observed-syntax"]["analysis"] == {"parse_loss": 6}
    assert coverage["macos-valid-syntax"]["analysis"] == {"complete": 6}
    sources = ("macos-origin-syntax", "macos-observed-syntax", "macos-valid-syntax")
    findings = [finding for finding in replay.findings(analysis) if finding["source_id"] in sources]
    assert len(findings) == 3
    for finding in findings:
        evidence, = finding["representative_evidence"]
        assert finding["evidence_count"] == 1 and evidence["input_position"] == 1
        assert evidence["origin_unix_ns"] == end_ns + 20_100_123_456_000
        assert evidence["observed_unix_ns"] == end_ns + 20_160_000_000_000
    check_timestamp_offset_signs(replay, end_ns)

    isolated = case(11)
    hosts = [{"host": "vm-a", "process": "worker", "process_instance": "boot-a"},
             {"host": "vm-b", "process": "worker", "process_instance": "boot-a"},
             {"host": "vm-a", "process": "worker", "process_instance": "boot-b"}]
    isolated.load(sum((series(isolated.base, **identity) for identity in hosts), []), 0, 5)
    baseline = isolated.baseline()
    isolated.load(sum((series(isolated.base, hours=[5], **identity) for identity in hosts), []) +
                  [record(isolated.base, 5, 7, "new operation", trace_id="same", **identity) for identity in hosts] +
                  [record(isolated.base, 5, minute, "unattributed fault", pid=100, severity="error")
                   for minute in [8, 9]], 5, 6)
    distinct = isolated.findings(isolated.analyse(baseline))
    assert len(distinct) == 5 and not any(finding["grouped"] for finding in distinct)
    assert sum("template_novelty" in finding["detectors"] for finding in distinct) == 3
    isolated.load([record(isolated.base, 6, minute, "unattributed fault", pid=pid,
                          severity="error", trace_id="same")
                   for minute, pid in [(8, 100), (9, 101)]], 6, 7, redact=["pid"])
    redacted = isolated.findings(isolated.analyse("none", 6, 7))
    assert detectors(redacted) == [{"provisional_high_severity"}] * 2
    for finding in redacted:
        example, = finding["representative_evidence"]
        assert finding["evidence_count"] == 1 and not finding["grouped"]
        assert example["facts"]["pid"] is None
        assert example["facts"]["unresolved_process"] is True
    isolated.load([record(isolated.base, 7, minute, "worker fault", severity="error",
                          trace_id="same", **identity)
                   for minute, identity in zip((8, 9), hosts[:2])],
                  7, 8, redact=["host"])
    redacted = isolated.findings(isolated.analyse("none", 7, 8))
    assert detectors(redacted) == [{"provisional_high_severity"}] * 2
    for finding in redacted:
        example, = finding["representative_evidence"]
        assert finding["evidence_count"] == 1 and not finding["grouped"]
        assert example["resource"]["host"] is None and example["facts"]["unresolved_process"] is True

    isolated.load([record(isolated.base, 9, minute, "worker fault", severity="error",
                          trace_id="same", **identity)
                   for minute, identity in zip((8, 9), (hosts[0], hosts[2]))],
                  9, 10, redact=["process_instance"])
    findings = isolated.findings(isolated.analyse("none", 9, 10))
    assert detectors(findings) == [{"provisional_high_severity"}] * 2, "redacted instances merged"
    for finding in findings:
        example, = finding["representative_evidence"]
        assert finding["evidence_count"] == 1 and not finding["grouped"]
        assert example["resource"]["process_instance"] is None
        assert example["facts"]["unresolved_process"] is True

    isolated.load([record(isolated.base, 10, minute, "worker fault", severity="error",
                          **{**hosts[0], "host": host})
                   for minute, host in [(8, "vm\u200ba"), (9, "vm\u200ca")]], 10, 11)
    findings = isolated.findings(isolated.analyse("none", 10, 11))
    assert detectors(findings) == [{"provisional_high_severity"}] * 2, "sanitized hosts merged"
    for finding in findings:
        example, = finding["representative_evidence"]
        assert finding["evidence_count"] == 1 and example["resource"]["host"] == "vm�a"

    isolated.load([record(isolated.base, 11, minute, "service fault", severity="error",
                          host="vm-a", service=service, trace_id="same")
                   for minute, service in [(8, "service-a"), (9, "service-b")]],
                  11, 12, redact=["service"])
    findings = isolated.findings(isolated.analyse("none", 11, 12))
    assert detectors(findings) == [{"provisional_high_severity"}] * 2, "redacted services merged"
    for finding in findings:
        example, = finding["representative_evidence"]
        assert finding["evidence_count"] == 1 and not finding["grouped"]
        assert example["resource"]["service"] is None

    for source, field, shared in [
        ("masked-hosts", "host", {"service": "worker"}),
        ("masked-services", "service", {"host": "vm-a"}),
    ]:
        isolated.load([record(isolated.base, 11, minute, "worker fault", severity="error",
                              trace_id="same", **shared, **{field: f"token=fake-{minute}"})
                       for minute in (8, 9)], 11, 12, source=source)
    findings = [f for f in isolated.findings(isolated.analyse("none", 11, 12))
                if f["source_id"].startswith("masked-")]
    for source, field in [("masked-hosts", "host"), ("masked-services", "service")]:
        separate = [f for f in findings if f["source_id"] == source]
        assert detectors(separate) == [{"provisional_high_severity"}] * 2, f"{source} merged"
        for finding in separate:
            example, = finding["representative_evidence"]
            assert finding["evidence_count"] == 1 and not finding["grouped"]
            assert example["resource"][field] is None
            assert "token=fake-" not in json.dumps(finding)

    identity = {**hosts[0], "pid": 100}
    isolated.load(series(isolated.base, count=1, **identity), 0, 5, source="heartbeat")
    baseline = isolated.baseline()
    unresolved = {key: value for key, value in identity.items() if key != "process_instance"}
    isolated.load([record(isolated.base, 5, 10, **unresolved)], 5, 6, source="heartbeat")
    analysis = isolated.analyse(baseline)
    assert analysis["detector_abstentions"]["heartbeat"]["missing_unresolved_attribution"] == 1
    assert all(f["source_id"] != "heartbeat" for f in isolated.findings(analysis))
    isolated.load([record(isolated.base, 6, 10, **{**unresolved, "host": "vm-other"})],
                  6, 7, source="heartbeat")
    finding, = [f for f in isolated.findings(isolated.analyse(baseline, 6, 7))
                if f["source_id"] == "heartbeat"]
    assert finding["detectors"] == ["missing_activity"]

    for source, historical_count, current_count in [
        ("uncertain-drop", 6, 1), ("uncertain-rise", 1, 6), ("clean-rise", 1, 6),
    ]:
        past = series(isolated.base, count=historical_count, **identity)
        if source == "uncertain-rise":
            past += [record(isolated.base, hour, minute, **unresolved)
                     for hour in range(5) for minute in range(10, 15)]
        if source == "clean-rise":
            past += series(isolated.base, hours=[5], count=6, **identity)
            past.append(record(isolated.base, 5, 10, **unresolved))
        isolated.load(past, 0, 6 if source == "clean-rise" else 5, source=source)
        later = series(isolated.base, hours=[6], count=current_count, **identity)
        if source == "uncertain-drop":
            later += [record(isolated.base, 6, minute, **unresolved) for minute in range(10, 15)]
        if source == "clean-rise":
            later.append(record(isolated.base, 6, 10, **{**unresolved, "host": "vm-other"}))
        isolated.load(later, 6, 7, source=source)
    analysis = isolated.analyse(isolated.baseline(0, 6), 6, 7)
    findings = [f for f in isolated.findings(analysis)
                if f["source_id"] in {"uncertain-drop", "uncertain-rise", "clean-rise"}]
    assert [f["source_id"] for f in findings] == ["clean-rise"], "unresolved events skewed counts"
    comparison = findings[0]["observations"][0]["comparison"]
    assert comparison["observed_count"] == 6 and comparison["baseline_median"] == 1
    assert comparison["comparable_hours"] == 5
    assert analysis["detector_abstentions"]["uncertain-drop"]["count_unresolved_analysis_attribution"] == 1
    assert analysis["detector_abstentions"]["uncertain-rise"]["count_unresolved_baseline_attribution"] == 1

    # The exact history qualifies, and the partial history may contain the same
    # signal. A conflicting host and a different port are positive controls.
    for source, partial, current_value in [
        ("uncertain-novelty", unresolved, 8443),
        ("other-host-novelty", {**unresolved, "host": "vm-other"}, 8443),
        ("unseen-value", unresolved, 9443),
    ]:
        isolated.load(series(isolated.base, **identity, attributes={"destination_port": 443}) + [
            record(isolated.base, 4, 10, "release pulse", **partial),
            record(isolated.base, 4, 11, **partial, attributes={"destination_port": 8443}),
        ], 0, 5, source=source)
        isolated.load([
            record(isolated.base, 12, 1, "release pulse", **identity, severity="error"),
            record(isolated.base, 12, 2, **identity, severity="error",
                   attributes={"destination_port": current_value}),
        ], 12, 13, source=source)
    analysis = isolated.analyse(isolated.baseline(), 12, 13)
    findings = {f["source_id"]: f for f in isolated.findings(analysis)}
    assert len(findings) == analysis["findings_count"] == 3
    assert set(findings["uncertain-novelty"]["detectors"]) == {"provisional_high_severity"}
    assert analysis["detector_abstentions"]["uncertain-novelty"]["novelty_unresolved_baseline_attribution"] == 2
    assert set(findings["other-host-novelty"]["detectors"]) == {
        "provisional_high_severity", "template_novelty", "parameter_novelty"}
    assert set(findings["unseen-value"]["detectors"]) == {
        "provisional_high_severity", "parameter_novelty"}

    for source, count, scope, redact in [
        ("seen-unattested", 4, None, ()),
        ("sparse-unattested", 3, None, ()),
        ("other-scope", 4, "filtered", ()),
        ("other-policy", 4, None, ("attributes",)),
    ]:
        isolated.load(series(isolated.base, count=count, **identity,
                             attributes={"destination_port": 443}), 0, 5, source=source)
        isolated.load([
            record(isolated.base, 5, 1, "release pulse", **identity),
            record(isolated.base, 5, 2, **identity, attributes={"destination_port": 8443}),
        ], 5 if scope else None, 6, source=source, scope=scope, redact=redact)
        isolated.load([
            record(isolated.base, 13, 1, "release pulse", **identity, severity="error"),
            record(isolated.base, 13, 2, **identity, severity="error",
                   attributes={"destination_port": 8443}),
        ], 13, 14, source=source)
    analysis = isolated.analyse(isolated.baseline(0, 6), 13, 14)
    findings = {f["source_id"]: f for f in isolated.findings(analysis)}
    assert len(findings) == analysis["findings_count"] == 4
    assert findings["seen-unattested"]["detectors"] == ["provisional_high_severity"]
    assert analysis["detector_abstentions"]["seen-unattested"][
        "novelty_previously_observed_outside_comparable_history"] == 2
    assert findings["sparse-unattested"]["detectors"] == ["provisional_high_severity"]
    assert analysis["detector_abstentions"]["sparse-unattested"][
        "novelty_fewer_than_20_comparable_events"] == 2
    for source in ("other-scope", "other-policy"):
        assert set(findings[source]["detectors"]) == {
            "provisional_high_severity", "template_novelty", "parameter_novelty"}

    source = "deduplicated-history"
    isolated.load(series(isolated.base, **identity, attributes={"destination_port": 443}),
                  0, 5, source=source)
    shared_history = [
        record(isolated.base, 5, 1, "release pulse", **identity, event_id="seen-template"),
        record(isolated.base, 5, 2, **identity, event_id="seen-port",
               attributes={"destination_port": 8443}),
    ]
    isolated.load(shared_history, 5, 6, source=source, scope="other")
    original_baseline = isolated.baseline(0, 6)
    duplicate_export, _ = isolated.load(shared_history, 5, 6, source=source)
    assert duplicate_export["accounting"]["duplicates"] == 2
    updated_baseline = isolated.baseline(0, 6)
    isolated.load([
        record(isolated.base, 14, 1, "release pulse", **identity, severity="error"),
        record(isolated.base, 14, 2, **identity, severity="error", attributes={"destination_port": 8443}),
    ], 14, 15, source=source)
    before, = isolated.findings(isolated.analyse(original_baseline, 14, 15))
    assert set(before["detectors"]) == {
        "provisional_high_severity", "template_novelty", "parameter_novelty"}
    analysis = isolated.analyse(updated_baseline, 14, 15)
    assert analysis["source_coverage"][source]["baseline"] == {
        "complete": 5, "conflicting_export_scope": 1}
    finding, = isolated.findings(analysis)
    assert finding["detectors"] == ["provisional_high_severity"], "duplicate memberships ignored"
    assert analysis["detector_abstentions"][source][
        "novelty_previously_observed_outside_comparable_history"] == 2

    isolated.load([record(isolated.base, 15, minute, "service fault", host=host,
                          service="worker", severity="error", trace_id="same")
                   for minute, host in [(1, "a" * 129), (2, "b" * 129)]], 15, 16)
    discarded = isolated.findings(isolated.analyse("none", 15, 16))
    assert detectors(discarded) == [{"provisional_high_severity"}] * 2, "discarded hosts merged"
    for finding in discarded:
        example, = finding["representative_evidence"]
        assert finding["evidence_count"] == 1 and not finding["grouped"]
        assert example["resource"]["host"] is None

    isolated.load("{\n", source="heartbeat")
    analysis = isolated.analyse(baseline, 8, 9)
    assert analysis["source_coverage"]["heartbeat"] == {
        "analysis": {"parse_loss": 1}, "baseline": {"complete": 5}}
    assert not isolated.findings(analysis)

    for adapter, pid_key in (("json", "pid"), ("macos", "processID")):
        malformed = [record(isolated.base, 16, minute, "worker fault", host="host",
                            process="worker", severity="error", **{pid_key: pid})
                     for minute, pid in enumerate(("101", "102", -1, 2**32), 1)]
        if adapter == "macos":
            for event in malformed:
                event["eventMessage"] = event.pop("message")
        report, _ = isolated.load(malformed, 16, 17, adapter=adapter, source=f"pid-{adapter}")
        assert report["accounting"]["accepted"] == 0
        assert report["accounting"]["rejection_reasons"] == {"invalid_pid": 4}
        assert report["accounting"]["rejection_examples"] == [[pos, "invalid_pid"] for pos in range(1, 5)]
    conflicting = [{"timestamp": stamp(isolated.base, 16, minute), "eventMessage": "worker fault",
                    "severity": "error", **identity, "processID": pid}
                   for minute, pid in enumerate((101, 102), 5)]
    report, _ = isolated.load(conflicting, 16, 17, adapter="macos",
                              source="pid-macos", redact=["processID"])
    assert report["accounting"]["rejection_reasons"] == {"conflicting_pid_aliases": 2}, report
    assert report["accounting"]["rejection_examples"] == [[1, "conflicting_pid_aliases"],
                                                          [2, "conflicting_pid_aliases"]]
    analysis = isolated.analyse("none", 16, 17)
    assert analysis["source_coverage"] == {
        source: {"analysis": {"parse_loss": 1}, "baseline": None}
        for source in ("pid-json", "pid-macos")
    }
    assert not isolated.findings(analysis)

    check_generic_pid_fields(isolated)

    count_cases = [
        ("pid-count", "json", "invalid_pid", {**unresolved, "pid": "100"}),
        ("pid-alias-count", "macos", "conflicting_pid_aliases",
         {**identity, "process_instance": "worker-other", "processID": 101}),
    ]
    for source, adapter, reason, rejected_identity in count_cases:
        history = series(isolated.base, count=1, **identity)
        history += [record(isolated.base, hour, minute, **rejected_identity)
                    for hour in range(5) for minute in range(2, 7)]
        if adapter == "macos":
            for event in history:
                event["eventMessage"] = event.pop("message")
                event.setdefault("processID", 100)
        report, _ = isolated.load(history, 0, 5, source=source, adapter=adapter)
        assert report["accounting"]["accepted"] == 5
        assert report["accounting"]["rejection_reasons"] == {reason: 25}
    baseline = isolated.baseline()
    for source, adapter, _, _ in count_cases:
        current = series(isolated.base, hours=[17], count=6, **identity, severity="error")
        if adapter == "macos":
            for event in current:
                event["eventMessage"] = event.pop("message")
        isolated.load(current, 17, 18, source=source, adapter=adapter)
    analysis = isolated.analyse(baseline, 17, 18)
    findings = isolated.findings(analysis)
    for source, _, _, _ in count_cases:
        assert analysis["source_coverage"][source] == {
            "analysis": {"complete": 1}, "baseline": {"parse_loss": 5}}
        finding, = [f for f in findings if f["source_id"] == source]
        assert finding["detectors"] == ["provisional_high_severity"] and finding["evidence_count"] == 6

    def macos_workers(hour, count, path, **fields):
        return [{"timestamp": stamp(isolated.base, hour, minute + 1),
                 "eventMessage": "worker fault", "host": "vm-a", "process": "worker",
                 "processImagePath": path, "process_instance": "reported-instance", **fields}
                for minute in range(count)]

    isolated.load(macos_workers(18, 1, "/test/a/worker", severity="error", trace_id="same")
                  + macos_workers(18, 1, "/test/b/worker", severity="error", trace_id="same"),
                  18, 19, source="executables", adapter="macos")
    separate = isolated.findings(isolated.analyse("none", 18, 19))
    assert detectors(separate) == [{"provisional_high_severity"}] * 2, "executables merged"
    assert {f["resource"]["process_image_path"] for f in separate} == {"/test/a/worker", "/test/b/worker"}
    assert all(f["resource"]["process"] == "worker" and f["evidence_count"] == 1 for f in separate)

    for source, path in (("different-executable", "/test/b/worker"),
                         ("same-executable", "/test/a/worker")):
        isolated.load([event for hour in range(5)
                       for event in macos_workers(hour, 1, "/test/a/worker")],
                      0, 5, source=source, adapter="macos")
        isolated.load(macos_workers(19, 6, path, severity="error"),
                      19, 20, source=source, adapter="macos")
    analysis = isolated.analyse(isolated.baseline(), 19, 20)
    findings = isolated.findings(analysis)
    different = [f for f in findings if f["source_id"] == "different-executable"]
    assert {"provisional_high_severity", "missing_activity"} == set().union(*detectors(different))
    severity, = [f for f in different if "provisional_high_severity" in f["detectors"]]
    assert severity["resource"]["process_image_path"] == "/test/b/worker"
    absence, = [f for f in different if "missing_activity" in f["detectors"]]
    assert absence["resource"]["process_image_path"] == "/test/a/worker"
    same, = [f for f in findings if f["source_id"] == "same-executable"]
    assert set(same["detectors"]) == {"provisional_high_severity", "count_change"}
    comparison = same["observations"][0]["comparison"]
    assert (comparison["baseline_median"], comparison["observed_count"]) == (1, 6)

    check_conflicting_process_identity(isolated)
    check_conflicting_process_history(isolated)
    check_redacted_process_identity(isolated)
    check_redacted_process_history(isolated)
    check_conflicting_severity(isolated)
    check_blank_trace_identity(isolated)
    check_blank_process_history(isolated)

    privacy = case(12)
    original, arguments = privacy.load([{"timestamp": "2025-02-01 05:05:00.123456+0000",
                   "observed_timestamp": "2025-02-01T05:06:00Z",
                   "eventMessage": "password=FAKE_PASSPHRASE Authorization: Bearer SYNTHETIC_TEST_BEARER\n"
                                   "Preserve synthetic instruction text",
                   "messageType": "Fault", "processImagePath": "/test/example",
                   "host": "SYNTHETIC_HOST", "attributes": {"token": "FAKE_RAW_FIELD", "status_code": 502}}],
                 5, 6, adapter="macos", as_array=True, redact=["host", "category"])
    assert privacy.call(*arguments[:6], "--redact-field", "category", "--redact-field", "host",
                        "--redact-field", "host", *arguments[-2:])["exact_replay"]
    for replay_args in (arguments, arguments[:-2]):
        rejected = privacy.call(*replay_args, "--redact-field", "eventMessage", status=2)
        assert not rejected.stdout and b"previous redaction policy" in rejected.stderr
    with sqlite3.connect(privacy.db) as db:
        assert db.execute("SELECT id FROM batches").fetchall() == [(original["import_id"],)]
    findings = privacy.findings(privacy.analyse("none"))
    evidence = findings[0]["representative_evidence"][0]
    assert evidence["origin_unix_ns"] < evidence["observed_unix_ns"] < evidence["imported_unix_ns"]
    assert evidence["resource"]["host"] is None and evidence["parameters"] == {"status_code": 502}
    assert evidence["redacted_sample"] == "[redacted] [redacted]�Preserve synthetic instruction text"
    outputs = (privacy.db.read_bytes(), json.dumps(findings).encode(),
               json.dumps(privacy.call("explain", findings[0]["id"])).encode())
    assert not any(fake in output for output in outputs for fake in
                   [b"FAKE_RAW_FIELD", b"FAKE_PASSPHRASE", b"SYNTHETIC_HOST", b"SYNTHETIC_TEST_BEARER"])
    privacy.load([
        record(privacy.base, 5, minute, f"Request\nCookie: sid={first}; session={second}\nWorker fault",
               severity="error", host="example", service="worker")
        for minute, first, second in [
            (6, "FAKE_FIRST_COOKIE_A", "FAKE_SECOND_COOKIE_A"),
            (7, "FAKE_FIRST_COOKIE_B", "FAKE_SECOND_COOKIE_B"),
        ]
    ], source="cookies")
    cookie_finding, = [f for f in privacy.findings(privacy.analyse("none")) if f["source_id"] == "cookies"]
    assert cookie_finding["evidence_count"] == 2
    explained = privacy.call("explain", cookie_finding["id"])
    assert all(item["record"]["redacted_sample"] == "Request�[redacted]�Worker fault"
               for item in explained["evidence"])
    for output in (privacy.db.read_bytes(), json.dumps(cookie_finding).encode(),
                   json.dumps(explained).encode()):
        assert b"FAKE_FIRST_COOKIE" not in output and b"FAKE_SECOND_COOKIE" not in output
    explicit = record(privacy.base, 6, 5, "retained first", event_id="explicit", severity="error")
    original, _ = privacy.load([explicit], source="explicit")
    rewritten = privacy.root / "rewritten"
    rewritten.write_text(json.dumps([record(privacy.base, 6, 2, "must roll back"), explicit]))
    rejected = privacy.call("import", "--source", "json", "--source-id", "explicit", rewritten,
                            "--redact-field", "message", status=2)
    assert not rejected.stdout and b"previous redaction policy" in rejected.stderr
    with sqlite3.connect(privacy.db) as db:
        assert db.execute("SELECT count(*) FROM events WHERE source='explicit'").fetchone() == (1,)
        assert db.execute("SELECT id FROM batches WHERE source='explicit'").fetchall() == [(original["import_id"],)]

    privacy.load(series(privacy.base), 0, 5, source="heartbeat")
    baseline = privacy.baseline()
    privacy.load(series(privacy.base, count=4, hours=[5], severity="error"),
                 5, 6, source="heartbeat", redact=["message"])
    analysis = privacy.analyse(baseline)
    assert analysis["detector_abstentions"]["heartbeat"] == {
        "novelty_incompatible_redaction_policy": 1, "count_incompatible_redaction_policy": 1,
        "missing_incompatible_redaction_policy": 1}
    finding, = [f for f in privacy.findings(analysis) if f["source_id"] == "heartbeat"]
    assert finding["detectors"] == ["provisional_high_severity"]
    assert finding["evidence_count"] == 4
    privacy.load([], 6, 6.5, source="heartbeat", as_array=True)
    privacy.load([], 6.5, 7, source="heartbeat", redact=["message"])
    analysis = privacy.analyse(baseline, 6, 7)
    assert analysis["source_coverage"]["heartbeat"]["analysis"] == {"conflicting_redaction_policy": 1}
    assert analysis["detector_abstentions"]["heartbeat"]["missing_incompatible_redaction_policy"] == 1
    assert all(f["source_id"] != "heartbeat" for f in privacy.findings(analysis))
    privacy.load([], 7, 8, source="heartbeat", as_array=True)
    finding, = privacy.findings(privacy.analyse(baseline, 7, 8))
    assert finding["detectors"] == ["missing_activity"]

    for source in ("legacy-cookie", "mixed-current", "mixed-history", "current-version"):
        privacy.load(series(privacy.base, attributes={"destination_port": 443}), 0, 5, source=source)
    unattested, _ = privacy.load([record(privacy.base, 5, 40, "unattested historical activity")],
                                 source="mixed-history")
    # Seed the persisted shape of legacy records without depending on an old binary.
    with sqlite3.connect(privacy.db) as db:
        db.execute("UPDATE events SET facts=json_set(facts,'$.template_version',2), template=?"
                   " WHERE source='legacy-cookie'", ("2" * 64,))
        db.execute("UPDATE events SET facts=json_remove(facts,'$.template_version')"
                   " WHERE batch=?", (unattested["import_id"],))
    baseline = privacy.baseline(end=6)
    for source in ("legacy-cookie", "mixed-current", "current-version"):
        report, _ = privacy.load(series(privacy.base, count=9, hours=[19], severity="error",
                                        attributes={"destination_port": 8443}), 19, 20, source=source)
        if source == "mixed-current":
            with sqlite3.connect(privacy.db) as db:
                db.execute("UPDATE events SET facts=json_set(facts,'$.template_version',2)"
                           " WHERE batch=? AND position=1", (report["import_id"],))
    privacy.load([], 19, 20, source="mixed-history")
    analysis = privacy.analyse(baseline, 19, 20)
    findings = privacy.findings(analysis)
    for source in ("legacy-cookie", "mixed-current"):
        relevant = [f for f in findings if f["source_id"] == source]
        assert detectors(relevant) == [{"provisional_high_severity"}], (source, detectors(relevant))
        assert relevant[0]["evidence_count"] == 9
        assert analysis["detector_abstentions"][source] == {
            f"{detector}_incompatible_normalization_version": 1 for detector in ("novelty", "count", "missing")}
    assert not any(f["source_id"] == "mixed-history" for f in findings)
    assert analysis["source_coverage"]["mixed-history"]["analysis"] == {"complete": 1}
    assert analysis["detector_abstentions"]["mixed-history"] == {"missing_incompatible_normalization_version": 1}
    assert detectors([f for f in findings if f["source_id"] == "current-version"]) == [
        {"provisional_high_severity", "count_change", "parameter_novelty"}]

    quoted_secrets = [
        r'password="FAKE_HEAD\"FAKE_SUFFIX_DOUBLE" Worker fault',
        r"password='FAKE_HEAD\'FAKE_SUFFIX_SINGLE' Worker fault",
        r'password="FAKE_HEAD\\" Worker fault',
    ]
    privacy.load([record(privacy.base, 8, minute, message, severity="error")
                  for minute, message in enumerate(quoted_secrets, 1)], source="quoted")
    findings = privacy.findings(privacy.analyse("none", 8, 9))
    for output in (privacy.db.read_bytes(), json.dumps(findings).encode(),
                   *(json.dumps(privacy.call("explain", f["id"])).encode() for f in findings)):
        assert b"FAKE_HEAD" not in output and b"FAKE_SUFFIX" not in output, "quoted credential leaked"
    finding, = findings
    assert finding["evidence_count"] == 3
    explained = privacy.call("explain", finding["id"])
    assert all(item["record"]["redacted_sample"] == "[redacted] Worker fault"
               for item in explained["evidence"])

    privacy.load([record(privacy.base, 9, 1, 'password="FAKE_HEAD PARTIAL' + "\\", severity="error")],
                 source="quoted")
    findings = privacy.findings(privacy.analyse("none", 9, 10))
    finding, = findings
    assert finding["representative_evidence"][0]["redacted_sample"] == "[redacted]"
    assert b"PARTIAL" not in privacy.db.read_bytes()

    credentials = [
        'Authorization: Digest username="FX12_USER_{tag}", realm="example", '
        'nonce="FX12_NONCE_{tag}", response="FX12_RESPONSE_{tag}"',
        "Authorization: Basic\r\n\tFX12_FOLDED_{tag}",
        "redis://:FX12_PASSWORD_ONLY_{tag}@cache.example.test:6379",
        "redis://worker:FX12_NAMED_{tag}@cache.example.test:6379",
        "Bearer https://user:FX12_BEARER_URL_{tag}@host.test",
        r'{"url":"https:\/\/worker:FX12_URL_USER_{tag}@host.test"}',
        r'{"url":"https:\/\/:FX12_URL_EMPTY_{tag}@host.test"}',
        "access_token=FX12_ACCESS_{tag}",
        "GET /login?password=abc,FX12_COMMA_{tag};FX12_SEMI_{tag}&mode=test",
        "GET /login?mode=test&access_token=abc;FX12_SEMI_{tag},FX12_COMMA_{tag}",
        "id_token=FX12_ID_{tag}",
        'refresh_token="FX12_REFRESH_{tag} with spaces"',
        'client_secret: FX12_CLIENT_{tag}',
        "token= Authorization: Basic FX12_OVERLAP_{tag}",
        "password= Cookie: first=FX12_COOKIE_{tag}; second=FX12_COOKIE_TAIL_{tag}",
        r'{\"password\":\"FX12_ESCAPED_{tag} with spaces and \\\"FX12_SUFFIX_{tag}\"}',
        'token=password="FX12_NESTED_{tag} with spaces and FX12_NESTED_TAIL_{tag}"',
        "token='nested passwd='FX12_NESTED_{tag} with spaces and FX12_NESTED_TAIL_{tag}'",
        r'\"password\":' + "\n\t" + r'\"FX12_MULTILINE_{tag} with spaces FX12_SUFFIX_{tag}\"',
        'password:\r\n  "FX12_PLAIN_{tag} with spaces FX12_SUFFIX_{tag}"',
        r"\'token\'" + "\n =\r\n " + r"\'FX12_SPLIT_{tag}\'",
        '{"Authorization":\n"Basic FX12_AUTH_{tag}"}',
        '{"Cookie"\n: "session=FX12_SESSION_{tag}"}',
        'Proxy-Authorization\r\n =\n Basic FX12_PROXY_{tag}',
        'Cookie: a=b Set-Cookie:\nFX12_INNER_{tag}',
    ]
    for index, credential in enumerate(credentials, 1):
        privacy.load([
            record(privacy.base, 10, index * 2 + offset,
                   f"Request\n{credential.replace('{tag}', tag)}\nWorker fault",
                   severity="error", host="example", service="worker")
            for offset, tag in enumerate(("A", "B"))
        ], source=f"credential-{index}")
    analysis = privacy.analyse("none", 10, 11)
    findings = privacy.findings(analysis)
    explanations = {f["id"]: privacy.call("explain", f["id"]) for f in findings}
    outputs = [privacy.db.read_bytes(), json.dumps(findings).encode()]
    outputs.extend(json.dumps(explanation).encode() for explanation in explanations.values())
    for field in ("BEARER_URL", "URL_USER", "URL_EMPTY",
                  "PASSWORD_ONLY", "NAMED", "USER", "NONCE", "RESPONSE", "FOLDED", "ESCAPED", "SUFFIX",
                  "MULTILINE", "PLAIN", "SPLIT", "OVERLAP", "COOKIE", "COOKIE_TAIL", "NESTED", "NESTED_TAIL",
                  "AUTH", "SESSION", "PROXY", "INNER", "ACCESS", "ID", "REFRESH", "CLIENT", "COMMA", "SEMI"):
        marker = f"FX12_{field}_".encode()
        assert all(marker not in output for output in outputs), f"credential fragment leaked: {field}"
    assert len(findings) == len(credentials)
    for finding in findings:
        assert finding["evidence_count"] == 2 and len(finding["observations"]) == 1
        credential = credentials[int(finding["source_id"].removeprefix("credential-")) - 1]
        prefix = '{"' if credential.startswith('{"') else "{" if credential.startswith("{") else ""
        expected = f"{prefix}[redacted]"
        if credential.startswith("redis://"):
            expected = "[redacted]cache.example.test:6379"
        elif credential.startswith("Bearer https:"):
            expected = "[redacted]host.test"
        elif credential.startswith('{"url":'):
            expected = '{"url":"[redacted]host.test"}'
        elif credential.startswith("GET /login?password="):
            expected = "GET /login?[redacted]&mode=test"
        elif credential.startswith("GET /login?mode="):
            expected = "GET /login?mode=test&[redacted]"
        for item in explanations[finding["id"]]["evidence"]:
            assert item["record"]["redacted_sample"] == f"Request�{expected}�Worker fault"

    # Prerelease event samples can be resolved by both normal read commands.
    old_finding = findings[0]["id"]
    with sqlite3.connect(privacy.db) as db:
        db.execute("UPDATE events SET sample='FX12_LEGACY_VALUE' WHERE source=?",
                   (findings[0]["source_id"],))
    for version in (19, 21, 22):
        with sqlite3.connect(privacy.db) as db:
            db.execute(f"PRAGMA user_version={version}")
        original_bytes = privacy.db.read_bytes()
        assert b"FX12_LEGACY_VALUE" in original_bytes
        for arguments in (("findings", "--analysis", analysis["analysis_id"], "--format", "json"),
                          ("explain", old_finding)):
            rejected = privacy.call(*arguments, status=1)
            assert not rejected.stdout and b"use a fresh database" in rejected.stderr
            assert b"FX12_LEGACY_VALUE" not in rejected.stderr
        assert privacy.db.read_bytes() == original_bytes

    fallback = case(13)
    fallback.load(series(fallback.base, count=1), 0, 5)
    baseline = fallback.baseline()
    fallback.load(series(fallback.base, count=2, hours=[5]), 5, 6)
    assert not fallback.findings(fallback.analyse(baseline))
    fallback.load(series(fallback.base, count=7, hours=[6]), 6, 7)
    findings = fallback.findings(fallback.analyse(baseline, 6, 7))
    assert detectors(findings) == [{"count_change"}]
    comparison = findings[0]["observations"][0]["comparison"]
    assert comparison["median_absolute_deviation"] == 0 and comparison["baseline_median"] == 1

    immutable = case(14)
    immutable.load(series(immutable.base), 0, 5)
    baseline = immutable.baseline()
    _, arguments = immutable.load(series(immutable.base, hours=[5]) +
                                 [record(immutable.base, 5, 33, "late alert")], 5, 6)
    old = immutable.analyse(baseline)
    old_findings = immutable.findings(old)
    immutable.account(immutable.call(*arguments))
    immutable.load([record(immutable.base, 4, 50, "late alert", event_id="late-backfill")])
    fresh = immutable.findings(immutable.analyse(baseline))
    assert immutable.findings(old) == old_findings
    assert detectors(fresh) == detectors(old_findings) == [{"template_novelty"}]
    assert fresh[0]["investigation_priority"] == old_findings[0]["investigation_priority"]
    return results


def score_holdout(labels, observed):
    k = 5
    matched = set()
    matched_at_k = set()
    false_positives = 0
    for rank, (source, triggers, _) in enumerate(observed, 1):
        if source in matched or source not in labels or triggers != [labels[source]]:
            false_positives += 1
            continue
        matched.add(source)
        if rank <= k:
            matched_at_k.add(source)
    return {"k": k, "labels": labels, "observed": observed,
            "precision_at_5": len(matched_at_k) / k,
            "recall_at_5": len(matched_at_k) / len(labels),
            "false_positives": false_positives,
            "failures": sorted(set(labels) - matched_at_k)}


def score_release_grouping(db, findings, detector, expected_signals):
    releases = [finding for finding in findings
                if finding["source_id"] == "release" and finding["detectors"] == [detector]]
    expected = set(expected_signals)
    retained_by_finding = {}
    complete = False
    for finding in releases:
        evidence = list(db.execute(
            "SELECT e.sample, e.template FROM events e JOIN evidence r ON r.event=e.id"
            " WHERE r.finding=? AND r.kind='analysis'", (finding["id"],)))
        observations = [item["template_id"] for item in finding["observations"]]
        retained = {sample for sample, template in evidence
                    if sample in expected and template in observations}
        retained_by_finding[finding["id"]] = sorted(retained)
        complete = (finding["grouped"] and retained == expected
                    and len(evidence) == len(observations) == len(expected)
                    and len(set(observations)) == len(expected)
                    and set(observations) == {template for _, template in evidence})

    # Measure against the authored signals, including those missing entirely.
    loss = len(expected) - max(map(len, retained_by_finding.values()), default=0)
    if len(releases) == 1 and complete:
        return loss, []
    if not releases:
        reason = "missing_release_finding"
    elif len(releases) > 1:
        reason = "split_or_duplicate_release_findings"
    else:
        reason = "incomplete_release_group"
    return loss, [{"source": "release", "reason": reason, "expected_signals": sorted(expected),
                   "retained_by_finding": retained_by_finding}]


def check_holdout_explanations(fixture, findings, labels, history_imports, analysis_imports,
                               release_signals):
    # Identify authored evidence by batch and input position. Event IDs and
    # destination pseudonyms are assigned by the real CLI.
    failures = []
    hour_ns = 3_600_000_000_000
    history_start = int(fixture.base.timestamp()) * 1_000_000_000
    analysis_start = history_start + 6 * hour_ns
    analysis_end = analysis_start + hour_ns
    for finding in findings:
        source = finding["source_id"]
        if source not in labels or finding["detectors"] != [labels[source]]:
            continue

        def check(condition, reason):
            if not condition:
                failures.append({"source": source, "reason": reason})

        explanation = fixture.call("explain", finding["id"])
        check(explanation["finding"] == {
            key: value for key, value in finding.items() if key != "representative_evidence"
        }, "explanation_disagrees_with_finding")
        check(explanation["representative_evidence"] == finding["representative_evidence"],
              "explanation_disagrees_with_representative_evidence")
        current = [ref["record"] for ref in explanation["evidence"] if ref["kind"] == "analysis"]
        historical = [ref["record"] for ref in explanation["evidence"] if ref["kind"] == "historical"]
        observations = finding["observations"]
        if source == "release":
            # The two release signals follow five routine heartbeats in this export.
            expected = [(analysis_imports[source], position, message)
                        for position, message in enumerate(release_signals, 6)]
            check(sorted((record["import_id"], record["input_position"], record["redacted_sample"])
                         for record in current) == expected, "wrong_release_evidence")
            templates = {record["template_id"] for record in current}
            check(len(templates) == len(expected)
                  and sorted(item["template_id"] for item in observations) == sorted(templates)
                  and all(item.get("observed_count") == 1 for item in observations),
                  "wrong_release_observed_counts")
            samples = explanation["representative_evidence"]
            check(len(samples) == len(expected) and all(record in samples for record in current),
                  "wrong_release_representative_evidence")
            continue

        check(len(observations) == 1, "expected_one_observation")
        if len(observations) != 1:
            continue
        observation = observations[0]
        current_import = analysis_imports[source]
        historical_import = history_imports[source]
        expected_count = {"exporter": 18, "router": 5, "critical-feed": 5, "scheduler": 0}[source]
        check(observation["observed_count"] == expected_count, "wrong_observed_count")
        check(sorted((record["import_id"], record["input_position"]) for record in current)
              == [(current_import, index) for index in range(1, expected_count + 1)],
              "wrong_analysis_evidence")

        if source in ("exporter", "scheduler"):
            # The exporter history is 1, 2, 3, 1, 2, 3. The scheduler has five
            # heartbeats in each of the six covered hours.
            median, mad = (2, 1) if source == "exporter" else (5, 0)
            check(observation["comparison"] == {
                "observed_count": expected_count, "baseline_median": median,
                "median_absolute_deviation": mad, "comparable_hours": 6,
                "historically_active_hours": 6,
            }, "wrong_baseline_comparison")
        if source == "critical-feed":
            check(observation["high_severity_count"] == 5
                  and all(record["severity"] == "critical" for record in current)
                  and finding["score_components"]["severity"] > 0,
                  "wrong_critical_severity")
        if source == "router":
            # Only analysis position one has the reviewed destination. Compare
            # its pseudonym with evidence for the four carryover records.
            changed = next((record for record in current if record["input_position"] == 1), {})
            value = changed.get("parameters", {}).get("destination")
            carryovers = [record for record in current if record["input_position"] != 1]
            old_values = {record["parameters"].get("destination")
                          for record in historical + carryovers}
            check(observation["new_parameter_names"] == ["destination"]
                  and observation["parameter_novelty_examples"] == {
                      "destination": {"event_id": changed.get("event_id"), "value": value}
                  }
                  and isinstance(value, str) and bool(value)
                  and len(old_values) == 1 and None not in old_values and value not in old_values
                  and any(record["event_id"] == changed.get("event_id")
                          and record["parameters"].get("destination") == value
                          for record in explanation["representative_evidence"]),
                  "wrong_changed_destination")
        if source == "scheduler":
            check(observation["coverage_status"] == "complete"
                  and observation["coverage_scope"] == "full"
                  and observation["coverage_import_ids"] == [current_import],
                  "wrong_missing_activity_coverage")
            declarations = {item["import_id"]: item for item in explanation["coverage_declarations"]}
            for batch, start, end, reason in (
                (current_import, analysis_start, analysis_end, "wrong_analysis_declaration"),
                (historical_import, history_start, analysis_start, "wrong_historical_declaration"),
            ):
                check(declarations.get(batch) == {
                    "import_id": batch, "source_id": source, "scope": "full",
                    "from_unix_ns": start, "to_unix_ns": end, "rejected_records": 0,
                    "origin": "operator_declaration",
                }, reason)

            authored_heartbeats = {
                hour * 5 + index + 1: (
                    history_start + hour * hour_ns + (10 + index) * 60_000_000_000,
                    f"heartbeat request_id=hist-{index}",
                )
                for hour in range(6) for index in range(5)
            }
            check(bool(historical)
                  and len(historical) == len({record["event_id"] for record in historical})
                  and all(record["import_id"] == historical_import
                          and record["template_id"] == observation["template_id"]
                          and (record["origin_unix_ns"], record["redacted_sample"])
                          == authored_heartbeats.get(record["input_position"])
                          for record in historical)
                  and dict(observation["historical_coverage_by_example"])
                  == {record["event_id"]: [historical_import] for record in historical},
                  "wrong_missing_activity_historical_evidence")
    return failures


def run_holdout(binary, root):
    # Labels for the six-hour history and one later held-out window:
    # critical feed, exporter burst, new destination, missing scheduler pulse,
    # new release activity. Routine probes and the unobserved source are negative.
    labels = {"critical-feed": "provisional_high_severity", "exporter": "count_change",
              "router": "parameter_novelty", "scheduler": "missing_activity",
              "release": "template_novelty"}
    release_signals = ["package rotated", "release activated"]
    fixture = Scenario(binary, root, "holdout", "2025-09-19")
    history_imports = {}
    analysis_imports = {}
    for source in [*labels, "routine", "unobserved"]:
        history = []
        for hour in range(6):
            count = 1 + (hour % 3) if source == "exporter" else 5
            for index in range(count):
                details = {"event_id": f"h-{hour}-{index}", "host": "example-host", "service": source}
                if source == "router":
                    details["attributes"] = {"destination": "previous.example.test"}
                if source == "critical-feed":
                    details["severity"] = "critical"
                history.append(record(fixture.base, hour, 10 + index,
                                      f"heartbeat request_id=hist-{index}", **details))
        report, _ = fixture.load(history, 0, 6, source=source)
        history_imports[source] = report["import_id"]
    baseline = fixture.baseline(0, 6)
    for source in [*labels, "routine"]:
        current = []
        if source != "scheduler":
            count = 18 if source == "exporter" else 5
            for index in range(count):
                details = {"event_id": f"a-{index}", "host": "example-host", "service": source}
                if source == "router":
                    details["attributes"] = {"destination": "review.example.test" if index == 0 else "previous.example.test"}
                if source == "critical-feed":
                    details["severity"] = "critical"
                current.append(record(fixture.base, 6, 11 + index, f"heartbeat request_id=new-{index}", **details))
            if source == "release":
                current += [record(fixture.base, 6, minute, message, host="example-host", service=source)
                            for minute, message in enumerate(release_signals, 20)]
        report, _ = fixture.load(current, 6, 7, source=source)
        analysis_imports[source] = report["import_id"]
    analysis = fixture.analyse(baseline, 6, 7)
    findings = fixture.findings(analysis)
    observed = [(f["source_id"], sorted(f["detectors"]), f["investigation_priority"]) for f in findings]
    metrics = score_holdout(labels, observed)
    metrics["explanation_failures"] = check_holdout_explanations(
        fixture, findings, labels, history_imports, analysis_imports, release_signals)
    with sqlite3.connect(fixture.db) as db:
        fixture.grouping_loss, metrics["grouping_failures"] = score_release_grouping(
            db, findings, labels["release"], release_signals)
    metrics["grouping_loss"] = fixture.grouping_loss
    return fixture, metrics


def check_network_denial():
    """Require explicit policy denial. A closed port alone proves nothing."""
    results = {}
    for family, address in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            name = f"{family.name}/{kind.name}"
            with socket.socket(family, kind) as probe:
                probe.settimeout(1)
                try:
                    if kind == socket.SOCK_STREAM:
                        probe.connect((address, 9))
                    else:
                        probe.sendto(b"", (address, 9))
                except OSError as error:
                    if error.errno == errno.EPERM:
                        results[name] = "EPERM"
                        continue
                    raise SystemExit(f"{name} expected EPERM, got {error}") from error
                raise SystemExit(f"{name} loopback allowed, stopping before fixture execution")
    return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, default=Path("target/debug/specula"))
    parser.add_argument("--suite", choices=["development", "holdout", "all"], default="all")
    parser.add_argument("--require-network-denial", action="store_true",
                        help="require EPERM on IPv4 and IPv6 TCP and UDP loopback before running")
    options = parser.parse_args()
    if not __debug__:
        parser.error("fixture assertions require Python without optimization")
    output = {}
    if options.require_network_denial:
        output["loopback_checks"] = check_network_denial()
    binary = options.binary.resolve()
    start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="specula-evaluation-") as directory:
        root = Path(directory)
        results = []
        if options.suite in ("development", "all"):
            results += run_development(binary, root)
            output["fixtures_passed"] = [scenario.name for scenario in results]
        if options.suite in ("holdout", "all"):
            fixture, metrics = run_holdout(binary, root)
            results.append(fixture)
            output["holdout"] = metrics
        output["cases"] = {
            scenario.name: {"input_counts": scenario.input_counts, "evidence_resolved": scenario.evidence,
                            "grouping_loss": scenario.grouping_loss, "store_bytes": scenario.db.stat().st_size}
            for scenario in results
        }
    output["wall_seconds"] = round(time.monotonic() - start, 3)
    output["child_peak_rss_native_units"] = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    print(json.dumps(output, indent=2))
    holdout = output.get("holdout", {})
    return int(any(holdout.get(key) for key in
                   ("failures", "false_positives", "grouping_failures", "explanation_failures")))


if __name__ == "__main__":
    raise SystemExit(main())
