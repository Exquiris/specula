"""Offline evaluation lab for Specula. No downloads or model calls."""
import argparse
import collections
import csv
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import resource
import sqlite3
import subprocess
import tempfile
import time

UTC = dt.timezone.utc
HOUR = 3_600_000_000_000
MAX_BYTES = 64 * 1024 * 1024
LEVEL = {"critical": 5, "error": 4, "warning": 3, "info": 2, "debug": 1, "unknown": 0}
LABELS = {"useful", "routine", "insufficient"}


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_private(path, value, raw=False):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        out.write(value if raw else json.dumps(value, indent=2, sort_keys=True) + "\n")


def open_store(path):
    db = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    if db.execute("PRAGMA user_version").fetchone()[0] != 25:
        db.close()
        raise ValueError("expected Specula schema version 25")
    return db


def cli(binary, db, *args):
    result = subprocess.run([str(binary), "--db", str(db), "--output", "json", *map(str, args)],
                            capture_output=True, text=True)
    if result.returncode:
        raise ValueError(f"Specula {args[0]} failed (exit {result.returncode})")
    return json.loads(result.stdout)


def pair_metrics(truth, predicted):
    if not truth or len(truth) != len(predicted):
        raise ValueError("nonempty matching label arrays required")
    cells = collections.Counter(zip(truth, predicted))
    actual, inferred = collections.Counter(truth), collections.Counter(predicted)
    pairs = lambda n: n * (n - 1) // 2
    correct = sum(map(pairs, cells.values()))
    pp, ap = sum(map(pairs, inferred.values())), sum(map(pairs, actual.values()))
    precision, recall = correct / pp if pp else None, correct / ap if ap else None
    f1 = (2 * precision * recall / (precision + recall)
          if precision is not None and recall is not None and precision + recall else None)
    if precision == recall == 0:
        f1 = 0
    exact = sum(n for (a, b), n in cells.items() if n == actual[a] == inferred[b])
    return {"records": len(truth), "reference_templates": len(actual),
            "predicted_templates": len(inferred), "pairwise_precision": precision,
            "pairwise_recall": recall, "pairwise_f1": f1,
            "exact_group_record_fraction": exact / len(truth)}


def benchmark(args):
    path = Path(args.csv)
    if path.stat().st_size > MAX_BYTES:
        raise ValueError("CSV exceeds 64 MiB; select a smaller labelled subset")
    truth, messages = [], []
    with path.open(newline="", encoding="utf-8-sig") as source:
        reader = csv.DictReader(source)
        if not {args.message_column, args.label_column} <= set(reader.fieldnames or []):
            raise ValueError("CSV lacks requested message or template label column")
        for row in reader:
            if len(truth) >= args.limit:
                break
            message, label = row[args.message_column], row[args.label_column]
            if not message or not label:
                raise ValueError("every selected row needs a message and template label")
            messages.append(message)
            truth.append(label)
    if not truth:
        raise ValueError("empty benchmark")
    start = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="specula-benchmark-") as tmp:
        root = Path(tmp)
        export, store = root / "events.jsonl", root / "store.db"
        with export.open("w", encoding="utf-8") as out:
            for i, message in enumerate(messages):
                stamp = (dt.datetime(2025, 1, 1, tzinfo=UTC) + dt.timedelta(seconds=i)).isoformat()
                out.write(json.dumps({"timestamp": stamp, "message": message, "event_id": str(i)}) + "\n")
        if export.stat().st_size > MAX_BYTES:
            raise ValueError("generated import exceeds Specula's 64 MiB limit")
        imported = cli(args.binary, store, "import", "--source", "json", "--source-id", "benchmark", export)
        if imported["accounting"]["accepted"] != len(truth):
            raise ValueError("benchmark import rejected or deduplicated records")
        with open_store(store) as db:
            rows = db.execute("SELECT position,template FROM events ORDER BY position").fetchall()
        if [r["position"] for r in rows] != list(range(1, len(truth) + 1)):
            raise ValueError("benchmark event positions do not reconcile")
        metrics = pair_metrics(truth, [r["template"] for r in rows])
        size = store.stat().st_size
    drain = None
    if args.drain3:
        from importlib.metadata import version, PackageNotFoundError
        try:
            installed = version("drain3")
        except PackageNotFoundError as error:
            raise ValueError("optional drain3==0.9.11 is not installed") from error
        if installed != "0.9.11":
            raise ValueError("optional comparison requires drain3==0.9.11")
        from drain3 import TemplateMiner
        miner = TemplateMiner()
        before = time.perf_counter()
        predicted = [miner.add_log_message(message)["cluster_id"] for message in messages]
        drain = {"version": installed, "mode": "online default configuration",
                 "metrics": pair_metrics(truth, predicted), "wall_seconds": time.perf_counter() - before}
    return {"schema_version": 1, "stage": "template_benchmark", "drain3": drain,
            "dataset_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "provenance": args.provenance, "selection": "first N CSV records",
            "limit": args.limit, "metrics": metrics, "wall_seconds": time.perf_counter() - start,
            "store_bytes": size, "child_peak_rss_native_units": resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
            "limitations": ["Template labels measure grouping, not anomaly detection accuracy.",
                            "Timestamps are synthetic and preserve row order only.",
                            "Peak RSS units depend on the operating system."]}



def detection_benchmark(args):
    path = Path(args.csv)
    if path.stat().st_size > MAX_BYTES:
        raise ValueError("CSV exceeds 64 MiB")
    boundaries = [ns(v) for v in (args.baseline_from, args.baseline_to, args.start, args.end)]
    a, b, c, d = boundaries
    if not a < b <= c < d:
        raise ValueError("baseline must precede the analysis window")
    records, labels = [], {}
    with path.open(newline="", encoding="utf-8-sig") as source:
        reader = csv.DictReader(source)
        if not {args.message_column, args.label_column, args.timestamp_column} <= set(reader.fieldnames or []):
            raise ValueError("CSV lacks required columns")
        for row in reader:
            if len(records) >= args.limit:
                raise ValueError("CSV exceeds row limit; select a bounded chronological subset")
            stamp = ns(row[args.timestamp_column])
            label = row[args.label_column].strip().lower()
            if label not in {"0", "1", "normal", "anomaly"}:
                raise ValueError("anomaly labels must be 0/1 or normal/anomaly")
            records.append({"timestamp": row[args.timestamp_column], "message": row[args.message_column],
                            "event_id": str(len(records))})
            if c <= stamp < d:
                labels[len(records)] = label in {"1", "anomaly"}
    if not labels:
        raise ValueError("no labelled events in the analysis window")
    with tempfile.TemporaryDirectory(prefix="specula-detection-") as tmp:
        root = Path(tmp)
        export, store = root / "events.jsonl", root / "store.db"
        with export.open("w", encoding="utf-8") as out:
            for record in records:
                out.write(json.dumps(record) + "\n")
        if export.stat().st_size > MAX_BYTES:
            raise ValueError("generated import exceeds Specula's limit")
        command = ["import", "--source", "json", "--source-id", "benchmark", export]
        if args.coverage:
            command += ["--coverage", args.coverage]
        imported = cli(args.binary, store, *command)
        if imported["accounting"]["accepted"] != len(records):
            raise ValueError("benchmark import rejected or deduplicated records")
        baseline = cli(args.binary, store, "baseline", "build", "--from", args.baseline_from,
                       "--to", args.baseline_to)["baseline_id"]
        analysis = cli(args.binary, store, "analyse", "--baseline", baseline,
                       "--from", args.start, "--to", args.end)
        flagged = set()
        with open_store(store) as db:
            for row in db.execute("SELECT id,report FROM findings WHERE analysis=?", (analysis["analysis_id"],)):
                detectors = set(json.loads(row["report"])["detectors"])
                if not detectors & {"template_novelty", "parameter_novelty", "count_change", "missing_activity"}:
                    continue
                flagged.update(r[0] for r in db.execute("""SELECT e.position FROM evidence v
                    JOIN events e ON e.id=v.event WHERE v.finding=? AND v.kind='analysis'""", (row["id"],)))
        predicted = flagged & labels.keys()
        tp = sum(labels[p] for p in predicted)
        fp = len(predicted) - tp
        fn = sum(labels.values()) - tp
        tn = len(labels) - tp - fp - fn
    return {"schema_version": 1, "stage": "event_detection_benchmark",
            "dataset_sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "provenance": args.provenance,
            "analysis_events": len(labels), "true_positive": tp, "false_positive": fp,
            "false_negative": fn, "true_negative": tn,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
            "baseline_state": analysis["baseline_state"],
            "note": "Measures retrieval of labelled events in comparative evidence, not whether every "
                    "referenced event is anomalous. Group evidence may include routine events. "
                    "Missing activity has no current events and is not measured here."}


def ns(value):
    parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp requires an explicit timezone")
    delta = parsed.astimezone(UTC) - dt.datetime(1970, 1, 1, tzinfo=UTC)
    return (delta.days * 86400 + delta.seconds) * 1_000_000_000 + delta.microseconds * 1000


def iso(value):
    return dt.datetime.fromtimestamp(value // 1_000_000_000, UTC).isoformat().replace("+00:00", "Z")


def analysis_info(db, analysis):
    row = db.execute("SELECT start_ns,end_ns,cutoff,baseline,report FROM analyses WHERE id=?", (analysis,)).fetchone()
    if row is None:
        raise ValueError("unknown analysis ID")
    return dict(row), json.loads(row["report"]).get("source_filter")


def covered(db, source, start, end, cutoff):
    # Require a clean, source-scoped declaration covering the entire hour.
    good = db.execute("""SELECT EXISTS(SELECT 1 FROM batches WHERE source=? AND id<=?
        AND scope=? AND coverage_from<=? AND coverage_to>=? AND rejected=0
        AND unlocated_rejection=0 AND uncertain_overlaps=0)""",
        (source, cutoff, source, start, end)).fetchone()[0]
    bad = db.execute("""SELECT EXISTS(SELECT 1 FROM batches WHERE source=? AND id<=? AND
        (unlocated_rejection=1 OR (scope IS NULL AND rejected>0) OR
         ((rejected>0 OR uncertain_overlaps>0 OR (scope IS NOT NULL AND scope<>source)) AND
          (coverage_from IS NULL OR (coverage_from<? AND coverage_to>?)))))""",
        (source, cutoff, end, start)).fetchone()[0]
    return bool(good and not bad)


def coverage(args):
    start, end = ns(args.start), ns(args.end)
    if start % HOUR or end % HOUR or not 0 < end - start <= 366 * 24 * HOUR:
        raise ValueError("coverage needs aligned UTC hours within 366 days")
    with open_store(args.db) as db:
        cutoff = db.execute("SELECT coalesce(max(id),0) FROM batches").fetchone()[0]
        hours = []
        for hour in range(start, end, HOUR):
            count = db.execute("SELECT count(*) FROM events WHERE source=? AND origin_ns>=? AND origin_ns<? AND batch<=?",
                               (args.source, hour, hour + HOUR, cutoff)).fetchone()[0]
            hours.append({"hour": iso(hour), "events": count,
                          "declared_complete": covered(db, args.source, hour, hour + HOUR, cutoff)})
    return {"schema_version": 1, "source": args.source, "cutoff_import": cutoff, "hours": hours,
            "eligible_hours": sum(h["declared_complete"] for h in hours),
            "note": "Declarations are operator assertions. This check cannot establish exporter completeness."}


def pilot_prepare(args):
    with open_store(args.db) as db:
        info, source = analysis_info(db, args.analysis)
        rows = db.execute("SELECT id,priority,report FROM findings WHERE analysis=? ORDER BY priority DESC,sort_key,id LIMIT 8193",
                          (args.analysis,))
        items = []
        for index, row in enumerate(rows):
            if index >= 8192:
                raise ValueError("analysis exceeds pilot review limit")
            report = json.loads(row["report"])
            comparative = bool(set(report["detectors"]) & {
                "template_novelty", "parameter_novelty", "count_change", "missing_activity"})
            if not comparative and not args.include_observations:
                continue
            items.append({"finding_id": row["id"], "source": report["source_id"],
                          "priority": row["priority"], "detectors": report["detectors"],
                          "assessment_class": "finding" if comparative else "observation",
                          "label": None, "note": ""})
            if len(items) == args.top:
                break
    packet = {"schema_version": 1, "kind": "specula_pilot_labels", "analysis_id": args.analysis,
              "window": {"from": iso(info["start_ns"]), "to": iso(info["end_ns"])},
              "source_filter": source, "requested_top": args.top, "items": items}
    write_private(args.out, packet)
    return {"written": str(args.out), "items": len(items),
            "next": "Inspect each finding with specula packet, then label useful, routine or insufficient."}


def label_metrics(items, top):
    chosen = items[:top]
    counts = collections.Counter(item.get("label") or "unlabelled" for item in chosen)
    if set(counts) - LABELS - {"unlabelled"}:
        raise ValueError("labels must be useful, routine, insufficient or null")
    reviewed = counts["useful"] + counts["routine"]
    return {"returned": len(chosen), "useful": counts["useful"], "routine": counts["routine"],
            "insufficient": counts["insufficient"], "unlabelled": counts["unlabelled"],
            "useful_fraction_decidable": counts["useful"] / reviewed if reviewed else None,
            "reviewed_fraction": (len(chosen) - counts["unlabelled"]) / len(chosen) if chosen else None}


def pilot_score(args):
    packet = read_json(args.labels)
    if packet.get("kind") != "specula_pilot_labels" or packet.get("schema_version") != 1:
        raise ValueError("invalid pilot label file")
    ids = [item["finding_id"] for item in packet["items"]]
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate finding IDs")
    return {"schema_version": 1, "analysis_id": packet["analysis_id"],
            "top": {str(k): label_metrics(packet["items"], k) for k in sorted({10, 20, args.top})},
            "note": "Human usefulness judgements are not incident ground truth. Insufficient and "
                    "unlabelled items are excluded from the decidable fraction."}


def export_fingerprint(data):
    digest = hashlib.sha256()
    for part in (b"export-v1", data):
        digest.update(len(part).to_bytes(8, "big"))
        digest.update(part)
    return digest.hexdigest()


def inject(args):
    path = Path(args.input)
    if path.stat().st_size > MAX_BYTES:
        raise ValueError("input exceeds 64 MiB")
    raw = path.read_text(encoding="utf-8")
    records = []
    for line in raw.splitlines():
        if line.strip():
            obj = json.loads(line)
            if not isinstance(obj, dict) or "timestamp" not in obj:
                raise ValueError("input must be generic Specula NDJSON with timestamps")
            records.append((line, obj, ns(obj["timestamp"])))
    if not records:
        raise ValueError("empty input")
    start = ns(args.at)
    omit = (args.omit_message, args.omit_from, args.omit_to)
    if any(omit) and not all(omit):
        raise ValueError("missing-activity scenario requires all three --omit options")
    if all(omit) and ns(args.omit_from) >= ns(args.omit_to):
        raise ValueError("invalid omission window")
    if all(omit) and not any(obj.get("message") == args.omit_message
                             and ns(args.omit_from) <= stamp < ns(args.omit_to)
                             for _, obj, stamp in records):
        raise ValueError("omission matched no records")
    out = Path(args.out_dir)
    out.mkdir(mode=0o700, exist_ok=False)
    scenarios = {
        "process": [("Unexpected process start", "warning", {"process": "fixture-unexpected"})],
        "auth": [("Authentication failed", "warning", {})] * 12,
        "burst": [("Worker queue retry", "info", {})] * 40,
        "destination": [("Outbound connection", "info", {"attributes": {"destination": "new.example.test"}})],
        "update": [("Software update completed", "info", {})] * 8,
    }
    digest = hashlib.sha256(raw.encode()).hexdigest()
    manifest = {"schema_version": 1, "input_sha256": digest,
                "note": "Variants contain original log data. Keep them private.", "scenarios": {}}
    original_lines = len(raw.rstrip("\n").splitlines())
    for name, events in scenarios.items():
        additions, ids = [], []
        for i, (message, severity, fields) in enumerate(events):
            ident = f"lab-{digest[:16]}-{name}-{i}"
            if any(obj.get("event_id") == ident for _, obj, _ in records):
                raise ValueError("synthetic event ID collides with input")
            ids.append(ident)
            additions.append(json.dumps({"timestamp": iso(start + i * 1_000_000_000),
                                         "event_id": ident, "message": message,
                                         "severity": severity, **fields}))
        variant = raw.rstrip("\n") + "\n" + "\n".join(additions) + "\n"
        if len(variant.encode()) > MAX_BYTES:
            raise ValueError("generated variant exceeds Specula's import limit")
        write_private(out / f"{name}.jsonl", variant, raw=True)
        manifest["scenarios"][name] = {"event_ids": ids, "fingerprint": export_fingerprint(variant.encode()),
            "input_positions": list(range(original_lines + 1, original_lines + 1 + len(ids))),
            "benign_control": name == "update"}
    if all(omit):
        begin, end = ns(args.omit_from), ns(args.omit_to)
        kept = [line for line, obj, stamp in records
                if not (obj.get("message") == args.omit_message and begin <= stamp < end)]
        removed = len(records) - len(kept)
        if not removed:
            raise ValueError("omission matched no records; omit variant was not produced")
        write_private(out / "missing.jsonl", "\n".join(kept) + "\n", raw=True)
        manifest["scenarios"]["missing"] = {"removed_records": removed,
                                            "from": args.omit_from, "to": args.omit_to}
    write_private(out / "manifest.json", manifest)
    return {"written": str(out), "scenarios": list(manifest["scenarios"])}


def ranks_report(universe, scores, labels, top):
    rows = sorted(((score, key) for key, score in scores.items() if score is not None),
                  key=lambda row: (-row[0], row[1]))
    chosen = rows[:top]
    items = [{"source": key[0], "template": key[1], "score": score,
              "label": labels.get(key)} for score, key in chosen]
    metrics = label_metrics(items, top)
    positives = sum(label == "useful" for label in labels.values())
    metrics["recall_of_labelled_useful"] = metrics["useful"] / positives if positives else None
    return {"scored": len(rows), "abstained": len(universe) - len(rows), "top": items, "metrics": metrics}


def compare(args):
    from statistics import median
    if args.top < 1 or args.top > 100:
        raise ValueError("top must be between 1 and 100")
    labels = {}
    if args.labels:
        data = read_json(args.labels)
        for item in data:
            key = (item["source"], item["template"])
            if key in labels or item["label"] not in LABELS:
                raise ValueError("duplicate or invalid comparison label")
            labels[key] = item["label"]
    with open_store(args.db) as db:
        info, source_filter = analysis_info(db, args.analysis)
        start, end, cutoff = info["start_ns"], info["end_ns"], info["cutoff"]
        if start % HOUR or end % HOUR or not 0 < end - start <= 168 * HOUR:
            raise ValueError("compare requires an hour-aligned analysis of at most seven days")
        if info["baseline"] is None:
            raise ValueError("comparison requires an approved historical baseline")
        base = db.execute("SELECT start_ns,end_ns,cutoff FROM baselines WHERE id=?", (info["baseline"],)).fetchone()
        if base["end_ns"] > start or base["end_ns"] - base["start_ns"] > 26 * 7 * 24 * HOUR:
            raise ValueError("baseline must precede analysis and span at most 26 weeks")
        current = {}
        for row in db.execute("""SELECT source,template,severity,count(*) AS n FROM events
            WHERE origin_ns>=? AND origin_ns<? AND batch<=? AND (? IS NULL OR source=?)
            GROUP BY source,template,severity""", (start, end, cutoff, source_filter, source_filter)):
            key = (row["source"], row["template"])
            level, count = current.get(key, (0, 0))
            current[key] = (max(level, LEVEL.get(row["severity"], 0)), count + row["n"])
        spec = {}
        for row in db.execute("SELECT priority,report FROM findings WHERE analysis=?", (args.analysis,)):
            finding = json.loads(row["report"])
            if not set(finding.get("detectors", [])) & {
                    "template_novelty", "parameter_novelty", "count_change", "missing_activity"}:
                continue
            for obs in finding.get("observations", []):
                key = (finding["source_id"], obs["template_id"])
                spec[key] = max(spec.get(key, 0), row["priority"])
        historical = {}
        for row in db.execute("""SELECT source,template,origin_ns - ((origin_ns % ? + ?) % ?) AS hour,
            count(*) AS n FROM events
            WHERE origin_ns>=? AND origin_ns<? AND batch<=? AND (? IS NULL OR source=?)
            GROUP BY source,template,hour""",
            (HOUR, HOUR, HOUR, base["start_ns"], base["end_ns"], base["cutoff"], source_filter, source_filter)):
            if len(historical) >= 1_000_000:
                raise ValueError("historical comparison exceeds one million hourly groups")
            historical[(row["source"], row["template"], row["hour"])] = row["n"]
        current_hours = {(r["source"], r["template"], r["hour"]): r["n"] for r in db.execute(
            """SELECT source,template,origin_ns - ((origin_ns % ? + ?) % ?) AS hour,count(*) AS n
            FROM events WHERE origin_ns>=? AND origin_ns<? AND batch<=? AND (? IS NULL OR source=?)
            GROUP BY source,template,hour""",
            (HOUR, HOUR, HOUR, start, end, cutoff, source_filter, source_filter))}
        universe = set(current) | set(spec) | {(s, t) for s, t, _ in historical}
        if len(universe) > 10000:
            raise ValueError("comparison exceeds 10,000 source/template units; narrow the analysis")
        if len({s for s, _ in universe}) > 32:
            raise ValueError("comparison exceeds 32 sources; narrow the analysis")
        if set(labels) - universe:
            raise ValueError("labels contain source/template units outside this snapshot")
        # Epoch weeks align to the same UTC weekday and hour.
        weeks = 168 * HOUR
        histories, current_coverage = {}, {}
        for source in {s for s, _ in universe}:
            for hour in range(start, end, HOUR):
                matched = []
                current_coverage[(source, hour)] = covered(db, source, hour, hour + HOUR, cutoff)
                candidate = hour - weeks
                while candidate >= base["start_ns"]:
                    if candidate + HOUR <= base["end_ns"] and covered(
                            db, source, candidate, candidate + HOUR, base["cutoff"]):
                        matched.append(candidate)
                    candidate -= weeks
                histories[(source, hour)] = matched
        severity, seasonal = {}, {}
        for key in universe:
            source, template = key
            level, count = current.get(key, (0, 0))
            severity[key] = level * 1_000_000 + count if level >= 4 else None
            deviation = 0.0
            eligible = True
            for hour in range(start, end, HOUR):
                past = histories[(source, hour)]
                if len(past) < 3 or not current_coverage[(source, hour)]:
                    eligible = False
                    break
                values = [historical.get((source, template, h), 0) for h in past]
                expected = median(values)
                mad = median(abs(v - expected) for v in values)
                observed = current_hours.get((source, template, hour), 0)
                deviation += abs(observed - expected) / max(1.0, 1.4826 * mad)
            seasonal[key] = deviation if eligible and deviation > 0 else None
        spec_scores = {key: spec.get(key) for key in universe}
        methods = {name: ranks_report(universe, scores, labels, args.top)
                   for name, scores in [("severity_only", severity), ("specula", spec_scores),
                                        ("seasonal_median_mad", seasonal)]}
    return {"schema_version": 1, "analysis_id": args.analysis, "unit": "source/template",
            "top_k": args.top, "universe": len(universe), "labelled_units": len(labels),
            "methods": methods, "note": "Seasonal scores require three clean, same-weekday UTC hours "
            "and declared current coverage. Labels measure usefulness at template level. "
            "Recall is relative only to supplied useful labels; unlabelled units remain unknown."}



def score_injection(args):
    manifest = read_json(args.manifest)
    scenario = manifest["scenarios"].get(args.scenario)
    if not scenario or "input_positions" not in scenario:
        raise ValueError("select an injected scenario with recorded positions; missing activity requires manual review")
    positions = set(scenario["input_positions"])
    with open_store(args.db) as db:
        info, _ = analysis_info(db, args.analysis)
        batch = db.execute("SELECT fingerprint FROM batches WHERE id=? AND id<=?", (args.import_id, info["cutoff"])).fetchone()
        if not batch or batch["fingerprint"] != scenario["fingerprint"]:
            raise ValueError("import does not match the generated variant in this snapshot")
        present = {r[0] for r in db.execute("SELECT position FROM events WHERE batch=?", (args.import_id,))}
        if not positions <= present:
            raise ValueError("injected positions missing from selected import")
        hits = {}
        for row in db.execute("""SELECT e.position,f.id,f.report FROM evidence v
            JOIN events e ON e.id=v.event JOIN findings f ON f.id=v.finding
            WHERE f.analysis=? AND v.kind='analysis' AND e.batch=?""", (args.analysis, args.import_id)):
            if row["position"] in positions:
                report = json.loads(row["report"])
                hits[row["id"]] = report["detectors"]
        hit_positions = {r[0] for r in db.execute("""SELECT DISTINCT e.position FROM evidence v
            JOIN events e ON e.id=v.event JOIN findings f ON f.id=v.finding
            WHERE f.analysis=? AND v.kind='analysis' AND e.batch=?""", (args.analysis, args.import_id))}
    return {"schema_version": 1, "scenario": args.scenario, "injected_records": len(positions),
            "referenced_records": len(positions & hit_positions), "finding_detectors": hits,
            "benign_control": scenario["benign_control"],
            "note": "Counts evidence references, including severity observations. Verify the selected import "
                    "is the exact generated variant. Unreferenced records may be outside the analysis window."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("benchmark", help="Evaluate template grouping on a labelled CSV")
    p.add_argument("--csv", required=True)
    p.add_argument("--message-column", default="Content")
    p.add_argument("--label-column", default="EventId")
    p.add_argument("--limit", type=int, default=2000)
    p.add_argument("--provenance", required=True, help="Dataset revision and terms/citation note")
    p.add_argument("--binary", default="target/debug/specula")
    p.add_argument("--drain3", action="store_true", help="Compare optional installed drain3==0.9.11")
    p = sub.add_parser("detect", help="Evaluate comparative detection on independently labelled events")
    p.add_argument("--csv", required=True)
    p.add_argument("--message-column", default="Content")
    p.add_argument("--label-column", default="Label")
    p.add_argument("--timestamp-column", default="Timestamp")
    p.add_argument("--baseline-from", required=True)
    p.add_argument("--baseline-to", required=True)
    p.add_argument("--from", dest="start", required=True)
    p.add_argument("--to", dest="end", required=True)
    p.add_argument("--coverage", help="Optional verified coverage declaration scoped to benchmark")
    p.add_argument("--provenance", required=True)
    p.add_argument("--limit", type=int, default=50000)
    p.add_argument("--binary", default="target/debug/specula")
    p = sub.add_parser("coverage", help="Inspect declared hourly source coverage")
    p.add_argument("--db", required=True)
    p.add_argument("--source", required=True)
    p.add_argument("--from", dest="start", required=True)
    p.add_argument("--to", dest="end", required=True)
    p = sub.add_parser("pilot-prepare", help="Create a private human review sheet")
    p.add_argument("--db", required=True)
    p.add_argument("--analysis", type=int, required=True)
    p.add_argument("--top", type=int, default=20)
    p.add_argument("--out", required=True)
    p.add_argument("--include-observations", action="store_true", help="Also review severity-only observations")
    p = sub.add_parser("pilot-score", help="Summarise human usefulness labels")
    p.add_argument("--labels", required=True)
    p.add_argument("--top", type=int, default=20)
    p = sub.add_parser("inject", help="Create private copies with controlled synthetic records")
    p.add_argument("--input", required=True)
    p.add_argument("--at", required=True)
    p.add_argument("--out-dir", required=True)
    p.add_argument("--omit-message")
    p.add_argument("--omit-from")
    p.add_argument("--omit-to")
    p = sub.add_parser("score-injection", help="Check evidence references for an imported variant")
    p.add_argument("--db", required=True)
    p.add_argument("--analysis", type=int, required=True)
    p.add_argument("--import-id", type=int, required=True)
    p.add_argument("--manifest", required=True)
    p.add_argument("--scenario", required=True)
    p = sub.add_parser("compare", help="Compare ranked methods on the same source/template units")
    p.add_argument("--db", required=True)
    p.add_argument("--analysis", type=int, required=True)
    p.add_argument("--top", type=int, default=10)
    p.add_argument("--labels", help="JSON array of source, template and label objects")
    args = parser.parse_args()
    if hasattr(args, "top") and not 1 <= args.top <= 100:
        parser.error("--top must be between 1 and 100")
    if hasattr(args, "limit") and not 1 <= args.limit <= 50000:
        parser.error("--limit must be between 1 and 50000")
    try:
        result = {"benchmark": benchmark, "detect": detection_benchmark, "coverage": coverage, "pilot-prepare": pilot_prepare,
                  "pilot-score": pilot_score, "inject": inject, "compare": compare,
                  "score-injection": score_injection}[args.command](args)
    except (ValueError, KeyError, OSError, sqlite3.Error, OverflowError, TypeError) as error:
        # Avoid echoing log payloads in errors.
        parser.exit(1, f"lab: {type(error).__name__}: check input, options and store compatibility\n")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
