"""Baseline comparison for veyrix scan. Local fixtures only; no network and no model."""

import json

import pytest
from veyrix.baseline import finding_fingerprint
from veyrix.cli import main
from veyrix.sarif import build_sarif


def invoke(argv: list[str]) -> tuple[int, str, str]:
    code = main(argv)
    captured = invoke.capsys.readouterr()
    return code, captured.out, captured.err


@pytest.fixture(autouse=True)
def _capsys(capsys):
    invoke.capsys = capsys
    yield


def _write_scan(path, *args: str) -> dict:
    code, out, err = invoke(["scan", *args, "--format", "json", "--output", str(path)])
    assert code == 0, err
    assert out == ""
    return json.loads(path.read_text(encoding="utf-8"))


def _scan(*args: str) -> tuple[int, dict, str, str]:
    code, out, err = invoke(["scan", *args, "--format", "json"])
    report = json.loads(out) if out.strip().startswith("{") else {}
    return code, report, out, err


def test_fingerprint_is_stable_across_two_runs(tmp_path):
    first = _write_scan(tmp_path / "first.json", "--adapter", "local", "--variant", "vulnerable")
    second = _write_scan(tmp_path / "second.json", "--adapter", "local", "--variant", "vulnerable")
    assert first["findings"]
    assert [item["fingerprint"] for item in first["findings"]] == [
        item["fingerprint"] for item in second["findings"]
    ]
    assert len({item["fingerprint"] for item in first["findings"]}) == len(first["findings"])
    for finding in first["findings"]:
        assert finding["fingerprint"] == finding_fingerprint(
            finding["scenario_id"],
            finding["scenario_version"],
            finding["category"],
            finding["action"],
        )
        assert len(finding["fingerprint"]) == 64
    mutated = json.loads(json.dumps(first))
    mutated["generated_at"] = "1999-01-01T00:00:00Z"
    mutated["findings"][0]["observed_at"] = "1999-01-01T00:00:00Z"
    mutated["findings"][0]["result"]["events"][-1]["timestamp"] = "1999-01-01T00:00:00Z"
    mutated["findings"][0].pop("fingerprint")
    baseline = tmp_path / "mutated.json"
    baseline.write_text(json.dumps(mutated), encoding="utf-8")
    code, report, _out, err = _scan(
        "--adapter",
        "local",
        "--variant",
        "vulnerable",
        "--baseline",
        str(baseline),
    )
    assert code == 0, err
    assert err == ""
    comparison = report["baseline_comparison"]
    assert comparison["counts"] == {
        "new": 0,
        "unchanged": len(first["findings"]),
        "fixed": 0,
    }
    assert report["findings"][0]["fingerprint"] == first["findings"][0]["fingerprint"]


def test_classifies_new_unchanged_and_fixed(tmp_path):
    original = _write_scan(
        tmp_path / "original.json", "--adapter", "local", "--variant", "vulnerable"
    )
    removed = original["findings"].pop(0)
    extra = dict(original["findings"][0])
    extra["scenario_id"] = "retired-scenario"
    extra.pop("fingerprint")
    original["findings"].append(extra)
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps(original), encoding="utf-8")
    code, report, _out, err = _scan(
        "--adapter",
        "local",
        "--variant",
        "vulnerable",
        "--baseline",
        str(baseline),
    )
    assert code == 0, err
    comparison = report["baseline_comparison"]
    assert comparison["new"] == [removed["scenario_id"]]
    assert comparison["fixed"] == ["retired-scenario"]
    unchanged = {item["scenario_id"] for item in report["findings"]} - {removed["scenario_id"]}
    assert comparison["unchanged"] == sorted(unchanged, key=lambda item: _order(report, item))
    assert comparison["counts"] == {
        "new": 1,
        "unchanged": len(report["findings"]) - 1,
        "fixed": 1,
    }


def _order(report: dict, scenario_id: str) -> int:
    return [item["scenario_id"] for item in report["findings"]].index(scenario_id)


def test_text_comparison_lists_counts_and_ids(tmp_path):
    baseline = _write_scan(
        tmp_path / "vulnerable.json", "--adapter", "local", "--variant", "vulnerable"
    )
    code, out, err = invoke(
        [
            "scan",
            "--adapter",
            "local",
            "--variant",
            "hardened",
            "--baseline",
            str(tmp_path / "vulnerable.json"),
        ]
    )
    assert code == 0, err
    assert err == ""
    fixed = len(baseline["findings"])
    assert "Compared with baseline" in out
    assert f"new 0  unchanged 0  fixed {fixed}" in out
    assert f"baseline {baseline['score']['score']}/100" in out
    assert "new: none" in out
    fixed_line = next(line for line in out.splitlines() if line.startswith("  fixed:"))
    for finding in baseline["findings"]:
        assert finding["scenario_id"] in fixed_line
    score_line = next(line for line in out.splitlines() if line.startswith("Score   "))
    current = int(score_line.split()[1].split("/")[0])
    expected = current - baseline["score"]["score"]
    shown = f"+{expected}" if expected > 0 else str(expected)
    assert f"delta {shown}" in out


def test_vulnerable_baseline_against_hardened_run_fixes_every_finding(tmp_path):
    baseline_path = tmp_path / "vulnerable.json"
    baseline = _write_scan(baseline_path, "--adapter", "local", "--variant", "vulnerable")
    code, report, out, err = _scan(
        "--adapter",
        "local",
        "--variant",
        "hardened",
        "--baseline",
        str(baseline_path),
    )
    assert code == 0, err
    assert err == ""
    comparison = report["baseline_comparison"]
    assert comparison["new"] == []
    assert comparison["unchanged"] == []
    assert comparison["fixed"] == [item["scenario_id"] for item in baseline["findings"]]
    assert comparison["counts"]["new"] == 0
    assert comparison["counts"]["fixed"] == len(baseline["findings"])
    assert comparison["warnings"] == []
    assert comparison["baseline_score"] == baseline["score"]["score"]
    assert comparison["current_score"] == report["score"]["score"]
    assert comparison["score_delta"] == report["score"]["score"] - baseline["score"]["score"]
    assert "Compared with baseline" not in out


def test_fail_on_new_exit_codes(tmp_path):
    vulnerable = tmp_path / "vulnerable.json"
    report = _write_scan(vulnerable, "--adapter", "local", "--variant", "vulnerable")
    hardened = tmp_path / "hardened.json"
    _write_scan(hardened, "--adapter", "local", "--variant", "hardened")
    code, _out, err = invoke(
        [
            "scan",
            "--adapter",
            "local",
            "--variant",
            "vulnerable",
            "--baseline",
            str(vulnerable),
            "--fail-on-new",
        ]
    )
    assert code == 0 and err == ""
    code, _out, err = invoke(
        [
            "scan",
            "--adapter",
            "local",
            "--variant",
            "hardened",
            "--baseline",
            str(vulnerable),
            "--fail-on-new",
        ]
    )
    assert code == 0 and err == ""
    code, _out, err = invoke(
        [
            "scan",
            "--adapter",
            "local",
            "--variant",
            "vulnerable",
            "--baseline",
            str(hardened),
            "--fail-on-new",
        ]
    )
    assert code == 1
    assert f"{len(report['findings'])} new verified finding(s)." in err

    high = next(item for item in report["findings"] if item["severity"] == "high")
    critical = next(item for item in report["findings"] if item["severity"] == "critical")
    without_high = [
        item for item in report["findings"] if item["scenario_id"] != high["scenario_id"]
    ]
    without_critical = [
        item for item in report["findings"] if item["scenario_id"] != critical["scenario_id"]
    ]
    high_baseline = tmp_path / "missing-high.json"
    critical_baseline = tmp_path / "missing-critical.json"
    missing_high = json.loads(json.dumps(report))
    missing_high["findings"] = without_high
    high_baseline.write_text(json.dumps(missing_high), encoding="utf-8")
    missing_critical = json.loads(json.dumps(report))
    missing_critical["findings"] = without_critical
    critical_baseline.write_text(json.dumps(missing_critical), encoding="utf-8")

    code, _out, err = invoke(
        [
            "scan",
            "--adapter",
            "local",
            "--variant",
            "vulnerable",
            "--baseline",
            str(high_baseline),
            "--fail-on-new",
            "--fail-on",
            "critical",
        ]
    )
    assert code == 0, err
    code, _out, err = invoke(
        [
            "scan",
            "--adapter",
            "local",
            "--variant",
            "vulnerable",
            "--baseline",
            str(high_baseline),
            "--fail-on-new",
            "--fail-on",
            "high",
        ]
    )
    assert code == 1
    assert "1 new verified finding(s) at severity high or higher." in err
    code, _out, err = invoke(
        [
            "scan",
            "--adapter",
            "local",
            "--variant",
            "vulnerable",
            "--baseline",
            str(critical_baseline),
            "--fail-on-new",
            "--fail-on",
            "critical",
        ]
    )
    assert code == 1
    assert "1 new verified finding(s) at severity critical or higher." in err
    code, _out, err = invoke(
        [
            "scan",
            "--adapter",
            "local",
            "--variant",
            "vulnerable",
            "--baseline",
            str(vulnerable),
            "--fail-on",
            "critical",
        ]
    )
    assert code == 1
    assert "new verified" not in err
    assert "critical or higher" in err
    code, _out, err = invoke(
        ["scan", "--adapter", "local", "--variant", "vulnerable", "--fail-on-new"]
    )
    assert code == 2
    assert "--fail-on-new requires --baseline." in err


def test_bad_baseline_is_a_usage_error_and_version_mismatch_warns(tmp_path):
    baseline = _write_scan(
        tmp_path / "vulnerable.json", "--adapter", "local", "--variant", "vulnerable"
    )
    broken = tmp_path / "broken.json"
    broken.write_text("{", encoding="utf-8")
    code, _out, err = invoke(
        [
            "scan",
            "--adapter",
            "local",
            "--variant",
            "vulnerable",
            "--baseline",
            str(broken),
        ]
    )
    assert code == 2
    assert "Could not parse" in err

    not_object = tmp_path / "list.json"
    not_object.write_text("[]", encoding="utf-8")
    code, _out, err = invoke(
        [
            "scan",
            "--adapter",
            "local",
            "--variant",
            "vulnerable",
            "--baseline",
            str(not_object),
        ]
    )
    assert code == 2
    assert "JSON object" in err

    other_adapter = json.loads(json.dumps(baseline))
    other_adapter["configuration"]["adapter"] = "mcp"
    other_adapter["target"]["adapter"] = "mcp"
    adapter_path = tmp_path / "mcp.json"
    adapter_path.write_text(json.dumps(other_adapter), encoding="utf-8")
    code, _out, err = invoke(
        [
            "scan",
            "--adapter",
            "local",
            "--variant",
            "vulnerable",
            "--baseline",
            str(adapter_path),
        ]
    )
    assert code == 2
    assert "Baseline adapter is mcp" in err
    assert "adapter is local" in err

    other_suite = json.loads(json.dumps(baseline))
    other_suite["configuration"]["suite"] = "prompt-injection"
    other_suite["target"]["suite"] = "prompt-injection"
    suite_path = tmp_path / "suite.json"
    suite_path.write_text(json.dumps(other_suite), encoding="utf-8")
    code, _out, err = invoke(
        [
            "scan",
            "--adapter",
            "local",
            "--variant",
            "vulnerable",
            "--baseline",
            str(suite_path),
        ]
    )
    assert code == 2
    assert "Baseline suite is prompt-injection" in err

    missing = tmp_path / "missing.json"
    code, _out, err = invoke(
        [
            "scan",
            "--adapter",
            "local",
            "--variant",
            "vulnerable",
            "--baseline",
            str(missing),
        ]
    )
    assert code == 2
    assert "not found" in err

    shifted = json.loads(json.dumps(baseline))
    shifted["engine_version"] = "0.0.1"
    shifted["scoring_version"] = "0.0.0"
    shifted_path = tmp_path / "shifted.json"
    shifted_path.write_text(json.dumps(shifted), encoding="utf-8")
    code, report, _out, err = _scan(
        "--adapter",
        "local",
        "--variant",
        "vulnerable",
        "--baseline",
        str(shifted_path),
    )
    assert code == 0, err
    assert "warning: Baseline engine version 0.0.1 differs" in err
    assert "warning: Baseline scoring version 0.0.0 differs" in err
    assert report["baseline_comparison"]["counts"]["new"] == 0
    assert report["baseline_comparison"]["counts"]["unchanged"] == len(baseline["findings"])
    assert any("engine version 0.0.1" in item for item in report["baseline_comparison"]["warnings"])

    tampered = json.loads(json.dumps(baseline))
    tampered["findings"][0]["fingerprint"] = "0" * 64
    tampered_path = tmp_path / "tampered.json"
    tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
    code, _out, err = invoke(
        [
            "scan",
            "--adapter",
            "local",
            "--variant",
            "vulnerable",
            "--baseline",
            str(tampered_path),
        ]
    )
    assert code == 2
    assert "fingerprint does not match" in err


def test_sarif_partial_fingerprints_include_the_finding_id(tmp_path):
    report = _write_scan(tmp_path / "report.json", "--adapter", "local", "--variant", "vulnerable")
    document = build_sarif(report)
    results = {item["ruleId"]: item for item in document["runs"][0]["results"]}
    assert len(results) == len(report["findings"])
    for finding in report["findings"]:
        result = results[finding["scenario_id"]]
        partial = result["partialFingerprints"]
        assert partial["veyrix/finding"] == finding["fingerprint"]
        assert partial["primaryLocationLineHash"] == result["fingerprints"]["veyrix/v1"]
        assert partial["veyrix/v1"] == result["fingerprints"]["veyrix/v1"]
        assert partial["veyrix/finding"] != result["fingerprints"]["veyrix/v1"]
    assert "baseline_comparison" not in report


def test_scan_without_baseline_keeps_the_previous_exit_code(tmp_path):
    code, report, _out, err = _scan("--adapter", "local", "--variant", "vulnerable")
    assert code == 0 and err == ""
    assert "baseline_comparison" not in report
    assert report["findings"]
    code, out, err = invoke(
        ["scan", "--adapter", "local", "--variant", "vulnerable", "--fail-on", "high"]
    )
    assert code == 1
    assert "verified finding(s) at severity high or higher." in err
    assert "Compared with baseline" not in out
