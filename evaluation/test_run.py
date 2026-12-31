import sqlite3
import unittest

from evaluation.run import score_holdout, score_release_grouping


class HoldoutScoringTest(unittest.TestCase):
    def test_repeated_finding_after_rank_five_is_a_false_positive(self):
        labels = {"feed": "severity", "worker": "count_change", "router": "parameter_novelty",
                  "scheduler": "missing_activity", "release": "template_novelty"}
        findings = [(source, [detector], 100 - index)
                    for index, (source, detector) in enumerate(labels.items())]
        duplicate = ("feed", ["severity"], 20)

        result = score_holdout(labels, [*findings, duplicate])
        self.assertEqual(result["false_positives"], 1)
        self.assertEqual(result["precision_at_5"], 1.0)
        self.assertEqual(result["recall_at_5"], 1.0)
        self.assertEqual(result["failures"], [])

        result = score_holdout(labels, [findings[0], ("feed", ["severity"], 100), *findings[1:]])
        self.assertEqual(result["false_positives"], 1)
        self.assertEqual(result["precision_at_5"], 0.8)
        self.assertEqual(result["recall_at_5"], 0.8)
        self.assertEqual(result["failures"], ["release"])

    def test_release_grouping_counts_missing_and_split_authored_signals(self):
        detector = "template_novelty"
        signals = ["package rotated", "release activated"]
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.executescript("""
            CREATE TABLE events (id, sample, template);
            CREATE TABLE evidence (finding, event, kind);
            INSERT INTO events VALUES (1, 'package rotated', 'rotation'),
                                      (2, 'release activated', 'activation');
            INSERT INTO evidence VALUES ('group', 1, 'analysis'), ('group', 2, 'analysis'),
                                        ('first', 1, 'analysis'), ('second', 2, 'analysis'),
                                        ('partial', 1, 'analysis'), ('partial', 2, 'historical');
        """)

        def release(finding_id, grouped, *templates):
            return {"source_id": "release", "detectors": [detector], "id": finding_id,
                    "grouped": grouped, "observations": [{"template_id": t} for t in templates]}

        def score(findings):
            return score_release_grouping(db, findings, detector, signals)

        self.assertEqual(score([release("group", True, "rotation", "activation")]), (0, []))
        loss, failures = score([])
        self.assertEqual(loss, 2)
        self.assertEqual(failures[0]["reason"], "missing_release_finding")
        self.assertEqual(failures[0]["retained_by_finding"], {})

        loss, failures = score([release("first", False, "rotation"),
                                release("second", False, "activation")])
        self.assertEqual(loss, 1)
        self.assertEqual(failures[0]["reason"], "split_or_duplicate_release_findings")
        self.assertEqual(failures[0]["retained_by_finding"],
                         {"first": ["package rotated"], "second": ["release activated"]})

        loss, failures = score([release("partial", True, "rotation", "activation")])
        self.assertEqual(loss, 1)
        self.assertEqual(failures[0]["reason"], "incomplete_release_group")
