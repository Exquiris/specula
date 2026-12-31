import argparse
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest

from evaluation import lab

BINARY = os.environ.get("SPECULA_BINARY")


class MetricsTests(unittest.TestCase):
    def test_grouping(self):
        self.assertEqual(lab.pair_metrics(["a", "a", "b"], [1, 1, 2])["pairwise_f1"], 1)
        split = lab.pair_metrics(["a", "a", "b"], [1, 2, 3])
        self.assertIsNone(split["pairwise_precision"])
        self.assertEqual(split["pairwise_recall"], 0)
        merged = lab.pair_metrics(["a", "a", "b"], [1, 1, 1])
        self.assertAlmostEqual(merged["pairwise_precision"], 1 / 3)
        self.assertEqual(merged["exact_group_record_fraction"], 0)

    def test_labels_do_not_treat_unknown_as_routine(self):
        report = lab.label_metrics([{"label": "useful"}, {"label": "insufficient"}, {"label": None}], 10)
        self.assertEqual(report["useful_fraction_decidable"], 1)
        self.assertEqual(report["unlabelled"], 1)
        self.assertEqual(report["insufficient"], 1)
        with self.assertRaises(ValueError):
            lab.label_metrics([{"label": "bad"}], 1)

    def test_private_output_never_overwrites(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "labels.json"
            lab.write_private(path, {"a": 1})
            self.assertEqual(path.stat().st_mode & 0o077, 0)
            with self.assertRaises(FileExistsError):
                lab.write_private(path, {})

    def test_timestamp_requires_zone(self):
        with self.assertRaises(ValueError):
            lab.ns("2025-01-01T00:00:00")
        self.assertEqual(lab.ns("2025-01-01T01:00:00+01:00"), lab.ns("2025-01-01T00:00:00Z"))

    def test_injection_keeps_original_and_marks_positions(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            source = root / "source.jsonl"
            original = '{"timestamp":"2025-01-01T00:00:00Z","message":"heartbeat"}\n'
            source.write_text(original)
            args = argparse.Namespace(input=source, at="2025-01-01T01:00:00Z", out_dir=root / "variants",
                                      omit_message="heartbeat", omit_from="2025-01-01T00:00:00Z",
                                      omit_to="2025-01-01T01:00:00Z")
            lab.inject(args)
            manifest = lab.read_json(root / "variants/manifest.json")
            self.assertEqual(manifest["scenarios"]["auth"]["input_positions"][0], 2)
            self.assertEqual(manifest["scenarios"]["missing"]["removed_records"], 1)
            self.assertEqual(source.read_text(), original)
            self.assertEqual((root / "variants/missing.jsonl").read_text(), "\n")


@unittest.skipUnless(BINARY, "set SPECULA_BINARY to a built CLI for integration tests")
class IntegrationTests(unittest.TestCase):
    def test_benchmark_and_pilot(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            csv = root / "labelled.csv"
            csv.write_text("Content,EventId\nworker started,A\nworker started,A\nworker failed,B\n")
            args = argparse.Namespace(csv=csv, message_column="Content", label_column="EventId",
                                      limit=100, binary=BINARY, provenance="synthetic test", drain3=False)
            self.assertEqual(lab.benchmark(args)["metrics"]["exact_group_record_fraction"], 1)
            db = root / "store.db"
            log = root / "events.jsonl"
            log.write_text(json.dumps({"timestamp": "2025-01-01T00:01:00Z",
                                       "message": "worker failed", "severity": "error"}) + "\n")
            lab.cli(BINARY, db, "import", "--source", "json", "--source-id", "sample", log)
            analysis = lab.cli(BINARY, db, "analyse", "--baseline", "none",
                               "--from", "2025-01-01T00:00:00Z", "--to", "2025-01-01T01:00:00Z")
            sheet = root / "review.json"
            lab.pilot_prepare(argparse.Namespace(db=db, analysis=analysis["analysis_id"], top=20, out=sheet, include_observations=True))
            labels = lab.read_json(sheet)
            self.assertTrue(labels["items"])
            labels["items"][0]["label"] = "useful"
            sheet.write_text(json.dumps(labels))
            report = lab.pilot_score(argparse.Namespace(labels=sheet, top=10))
            self.assertEqual(report["top"]["10"]["useful"], 1)
            coverage = lab.coverage(argparse.Namespace(db=db, source="sample",
                                    start="2025-01-01T00:00:00Z", end="2025-01-01T01:00:00Z"))
            self.assertEqual(coverage["eligible_hours"], 0)

    def test_detection_uses_chronological_labels(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "labelled.csv"
            rows = ["Timestamp,Content,Label"]
            for day in range(1, 7):
                for minute in range(5):
                    rows.append(f"2025-01-{day:02}T00:{minute:02}:00Z,worker heartbeat,0")
            rows.append("2025-01-06T00:10:00Z,unexpected failure,1")
            path.write_text("\n".join(rows) + "\n")
            coverage = Path(root) / "coverage.json"
            coverage.write_text(json.dumps({"from": "2025-01-01T00:00:00Z", "to": "2025-01-07T00:00:00Z",
                                             "scope": "benchmark", "complete": True}))
            args = argparse.Namespace(csv=path, message_column="Content", label_column="Label",
                timestamp_column="Timestamp", baseline_from="2025-01-01T00:00:00Z",
                baseline_to="2025-01-06T00:00:00Z", start="2025-01-06T00:00:00Z",
                end="2025-01-07T00:00:00Z", coverage=coverage, provenance="synthetic test",
                limit=100, binary=BINARY)
            result = lab.detection_benchmark(args)
            self.assertEqual(result["true_positive"], 1)
            # Count-change evidence also includes routine records from the changed group.
            self.assertEqual(result["false_positive"], 5)
            self.assertEqual(result["recall"], 1)

    def test_seasonal_comparison_and_injection(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            db = root / "store.db"
            source = root / "history.jsonl"
            source.write_text("".join(json.dumps({"timestamp": f"2025-01-{day:02}T00:{minute:02}:00Z",
                 "message": "worker heartbeat", "event_id": f"h-{day}-{minute}"}) + "\n"
                 for day in (1, 8, 15, 22) for minute in range(6)))
            coverage = root / "coverage.json"
            coverage.write_text(json.dumps({"from": "2025-01-01T00:00:00Z", "to": "2025-01-29T00:00:00Z",
                                            "scope": "sample", "complete": True}))
            lab.cli(BINARY, db, "import", "--source", "json", "--source-id", "sample", "--coverage", coverage, source)
            baseline = lab.cli(BINARY, db, "baseline", "build", "--from", "2025-01-01T00:00:00Z",
                               "--to", "2025-01-29T00:00:00Z")["baseline_id"]
            current = root / "current.jsonl"
            current.write_text(json.dumps({"timestamp": "2025-01-29T00:05:00Z",
                                           "message": "worker heartbeat", "event_id": "current"}) + "\n")
            lab.inject(argparse.Namespace(input=current, at="2025-01-29T00:10:00Z", out_dir=root / "variants",
                                          omit_message=None, omit_from=None, omit_to=None))
            coverage.write_text(json.dumps({"from": "2025-01-29T00:00:00Z", "to": "2025-01-29T01:00:00Z",
                                            "scope": "sample", "complete": True}))
            imported = lab.cli(BINARY, db, "import", "--source", "json", "--source-id", "sample",
                               "--coverage", coverage, root / "variants/auth.jsonl")
            analysis = lab.cli(BINARY, db, "analyse", "--baseline", baseline,
                               "--from", "2025-01-29T00:00:00Z", "--to", "2025-01-29T01:00:00Z")
            report = lab.compare(argparse.Namespace(db=db, analysis=analysis["analysis_id"], top=10, labels=None))
            self.assertGreater(report["methods"]["seasonal_median_mad"]["scored"], 0)
            score = lab.score_injection(argparse.Namespace(db=db, analysis=analysis["analysis_id"],
                import_id=imported["import_id"], manifest=root / "variants/manifest.json", scenario="auth"))
            self.assertEqual(score["injected_records"], 12)
            self.assertGreater(score["referenced_records"], 0)


if __name__ == "__main__":
    unittest.main()
