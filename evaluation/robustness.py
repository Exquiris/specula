#!/usr/bin/env python3
"""Check source isolation and input-order invariance on authored synthetic data."""
import argparse
import json
import random
import tempfile
from pathlib import Path

from evaluation.run import Scenario, record


def dataset(base):
    """Stable explicit IDs make record order irrelevant to event identity."""
    history, current = {}, {}
    for source in ("routine", "burst", "destination", "severity"):
        def event(hour, minute, identity, destination="usual.example.test", severity="info"):
            return record(base, hour, minute, "worker heartbeat", event_id=identity,
                          host="fixture-host", service=source, severity=severity,
                          attributes={"destination": destination})
        history[source] = [event(hour, index + 1, f"h-{hour}-{index}")
                           for hour in range(6) for index in range(4)]
        count = 18 if source == "burst" else 4
        current[source] = [
            event(6, index + 1, f"a-{index}",
                  "new.example.test" if source == "destination" and index == 0 else "usual.example.test",
                  "error" if source == "severity" else "info")
            for index in range(count)
        ]
    return history, current


def signature(scenario, findings):
    """Exclude per-analysis IDs while retaining scores, comparisons and evidence identity."""
    rows = []
    for finding in findings:
        evidence = []
        offset = 0
        while True:
            page = scenario.call("explain", finding["id"], "--evidence-offset", offset)
            evidence.extend((item["kind"], item["record"]["event_id"]) for item in page["evidence"])
            offset = page["next_evidence_offset"]
            if offset is None:
                break
        observations = sorted(json.dumps({
            key: obs.get(key) for key in (
                "template_id", "observed_count", "high_severity_count", "comparison",
                "new_parameter_names", "coverage_status",
            )
        }, sort_keys=True) for obs in finding["observations"])
        rows.append(json.dumps({
            "source": finding["source_id"], "detectors": sorted(finding["detectors"]),
            "priority": finding["investigation_priority"], "scores": finding["score_components"],
            "observations": observations, "evidence": sorted(evidence),
        }, sort_keys=True))
    return sorted(rows)


def execute(binary, root, name, seed=None, only_source=None):
    scenario = Scenario(binary, root, name, "2025-09-19")
    history, current = dataset(scenario.base)
    rng = random.Random(seed)
    sources = [only_source] if only_source else list(history)
    if seed is not None:
        rng.shuffle(sources)
    for source in sources:
        rows = list(history[source])
        if seed is not None:
            rng.shuffle(rows)
        scenario.load(rows, 0, 6, source=source)
    baseline = scenario.baseline(0, 6)
    for source in sources:
        rows = list(current[source])
        if seed is not None:
            rng.shuffle(rows)
        scenario.load(rows, 6, 7, source=source)
    analysis = scenario.analyse(baseline, 6, 7)
    findings, offset = [], 0
    while offset is not None:
        page = scenario.call("findings", "--analysis", analysis["analysis_id"],
                             "--format", "json", "--offset", offset)
        assert page["analysis"]["analysis_id"] == analysis["analysis_id"]
        findings.extend(page["findings"])
        offset = page["next_offset"]
    assert len(findings) == analysis["findings_count"]
    return signature(scenario, findings), scenario.input_counts


def run(binary):
    with tempfile.TemporaryDirectory(prefix="specula-robustness-") as directory:
        root = Path(directory)
        reference, counts = execute(binary, root, "reference")
        decoded = [json.loads(row) for row in reference]
        signals = {(row["source"], detector) for row in decoded for detector in row["detectors"]}
        expected = {("burst", "count_change"), ("destination", "parameter_novelty"),
                    ("severity", "provisional_high_severity")}
        if not expected <= signals or any(source == "routine" for source, _ in signals):
            raise AssertionError(f"authored positive/negative controls failed: {sorted(signals)}")
        for seed in (17, 43):
            actual, actual_counts = execute(binary, root, f"shuffle-{seed}", seed=seed)
            if actual != reference or actual_counts != counts:
                raise AssertionError(f"input-order invariance failed for seed {seed}")
        for source in ("routine", "burst", "destination", "severity"):
            actual, _ = execute(binary, root, f"isolated-{source}", only_source=source)
            expected_rows = [row for row in reference if json.loads(row)["source"] == source]
            if actual != expected_rows:
                raise AssertionError(f"source isolation failed for {source}")
        return {"status": "passed", "shuffle_seeds": [17, 43], "isolated_sources": 4,
                "input_counts": counts, "signals": sorted(signals)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/debug/specula"))
    args = parser.parse_args()
    if not __debug__:
        parser.error("fixture assertions require Python without optimization")
    print(json.dumps(run(args.binary.resolve()), indent=2))


if __name__ == "__main__":
    main()
