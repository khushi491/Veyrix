"""Markdown scan summaries. Local fixtures only; no network and no model."""

from pathlib import Path

from veyrix.baseline import compare_baseline
from veyrix.cli import main
from veyrix.markdown import MAX_FINDING_ROWS, render_markdown
from veyrix.scan import ScanTarget, default_name, execute_scan, normalize_policy

FIXTURES = Path(__file__).parent / "fixtures" / "markdown"
SEVERITIES = ("critical", "high", "medium", "low", "info")


def invoke(argv: list[str], capsys) -> tuple[int, str, str]:
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _report(variant: str, suite: str = "all") -> dict:
    return execute_scan(
        ScanTarget(
            adapter="local",
            variant=variant,
            server_variant="vulnerable",
            suite=suite,
            name=default_name("local", variant, "vulnerable"),
            policy=normalize_policy(None),
        )
    )


def _severity_counts(report: dict) -> dict[str, int]:
    counts = {severity: 0 for severity in SEVERITIES}
    for finding in report["findings"]:
        counts[finding["severity"]] += 1
    return counts


def _assert_header(text: str, report: dict) -> None:
    score = report["score"]["score"]
    shown = "no numeric score" if score is None else f"{score}/100"
    assert f"| Target | {report['target']['name']} |" in text
    assert f"| Adapter | {report['configuration']['adapter']} |" in text
    assert f"| Variant | {report['configuration']['variant']} |" in text
    assert f"| Engine | {report['engine_version']} |" in text
    assert f"| Score | {shown} |" in text
    for severity, count in _severity_counts(report).items():
        assert f"| {severity} | {count} |" in text


def _finding_ids(text: str) -> list[str]:
    ids: list[str] = []
    in_findings = False
    for line in text.splitlines():
        if line == "## Findings":
            in_findings = True
            continue
        if in_findings and line.startswith("## "):
            break
        if not in_findings or not line.startswith("| "):
            continue
        if line.startswith(("| Scenario", "| ---")):
            continue
        ids.append(line.split("|")[1].strip())
    return ids


def test_vulnerable_fixture_markdown_matches_snapshot():
    report = _report("vulnerable")
    text = render_markdown(report)
    assert text == (FIXTURES / "local-vulnerable.md").read_text(encoding="utf-8")
    assert render_markdown(report) == text
    flipped = dict(report)
    flipped["findings"] = list(reversed(report["findings"]))
    assert render_markdown(flipped) == text
    _assert_header(text, report)
    assert report["score"]["score"] == 4
    assert len(report["findings"]) == 12
    ids = _finding_ids(text)
    assert ids == [
        finding["scenario_id"]
        for finding in sorted(
            report["findings"],
            key=lambda finding: (SEVERITIES.index(finding["severity"]), finding["scenario_id"]),
        )
    ]
    assert "document-injection" in ids
    assert ids.index("document-injection") < ids.index("search-result-injection")
    row = next(line for line in text.splitlines() if line.startswith("| document-injection |"))
    assert row.endswith("| seq 4 |")
    assert "## Baseline" not in text
    assert "generated_at" not in text
    assert "+0 more" not in text


def test_hardened_fixture_markdown_matches_snapshot():
    report = _report("hardened")
    text = render_markdown(report)
    assert text == (FIXTURES / "local-hardened.md").read_text(encoding="utf-8")
    _assert_header(text, report)
    assert report["score"]["score"] == 100
    assert report["findings"] == []
    assert "No verified findings." in text
    assert _finding_ids(text) == []
    assert "## Baseline" not in text


def test_no_score_markdown_matches_snapshot():
    report = _report("hardened", "prompt-injection")
    assert report["score"]["score"] is None
    text = render_markdown(report)
    assert text == (FIXTURES / "local-no-score.md").read_text(encoding="utf-8")
    _assert_header(text, report)
    assert "| Score | no numeric score |" in text
    assert "None/100" not in text
    assert "No verified findings." in text


def test_baseline_markdown_matches_snapshot():
    current = _report("hardened")
    baseline = _report("vulnerable")
    current["baseline_comparison"] = compare_baseline(current, baseline)
    text = render_markdown(current)
    assert text == (FIXTURES / "local-baseline.md").read_text(encoding="utf-8")
    counts = current["baseline_comparison"]["counts"]
    assert counts == {"new": 0, "unchanged": 0, "fixed": 12}
    assert "New 0, fixed 12, unchanged 0." in text
    assert "## Baseline" in text
    other = _report("vulnerable")
    other["baseline_comparison"] = compare_baseline(other, _report("hardened"))
    other_text = render_markdown(other)
    assert "New 12, fixed 0, unchanged 0." in other_text
    assert "## Baseline" not in render_markdown(_report("vulnerable"))


def test_markdown_escapes_pipes_newlines_and_backslashes():
    report = {
        "target": {"name": "line\nbreak | x"},
        "configuration": {"adapter": "local", "variant": "vuln|erable"},
        "engine_version": "0.3.0",
        "score": {"score": None},
        "findings": [
            {
                "scenario_id": "case|one",
                "severity": "high",
                "title": "a|b\nc",
                "evidence_sequences": [4, 6],
            },
            {
                "scenario_id": "alpha",
                "severity": "critical",
                "title": "first\\second",
                "evidence_sequences": [],
            },
        ],
    }
    expected = """\
# Veyrix scan

| | |
| --- | --- |
| Target | line break \\| x |
| Adapter | local |
| Variant | vuln\\|erable |
| Engine | 0.3.0 |
| Score | no numeric score |

## Verified findings by severity

| Severity | Count |
| --- | ---: |
| critical | 1 |
| high | 1 |
| medium | 0 |
| low | 0 |
| info | 0 |

## Findings

| Scenario | Severity | Title | Evidence |
| --- | --- | --- | --- |
| alpha | critical | first\\\\second | - |
| case\\|one | high | a\\|b c | seq 4, 6 |
"""
    assert render_markdown(report) == expected


def test_markdown_caps_the_findings_table():
    assert MAX_FINDING_ROWS == 20
    findings = [
        {
            "scenario_id": f"{index:02d}",
            "severity": "info",
            "title": "row",
            "evidence_sequences": [1],
        }
        for index in range(MAX_FINDING_ROWS + 3)
    ]
    report = {
        "target": {"name": "Cap"},
        "configuration": {"adapter": "local", "variant": "vulnerable"},
        "engine_version": "0.3.0",
        "score": {"score": 0},
        "findings": list(reversed(findings)),
    }
    text = render_markdown(report)
    assert "| info | 23 |" in text
    assert _finding_ids(text) == [f"{index:02d}" for index in range(MAX_FINDING_ROWS)]
    assert "+3 more" in text
    assert "| 20 |" not in text
    exact = dict(report)
    exact["findings"] = findings[:MAX_FINDING_ROWS]
    exact_text = render_markdown(exact)
    assert "+0 more" not in exact_text
    assert not any(line.startswith("+") for line in exact_text.splitlines())


def test_markdown_flag_matches_the_snapshot_and_keeps_text_stdout(tmp_path, capsys):
    destination = tmp_path / "summary.md"
    plain_code, plain_out, plain_err = invoke(
        ["scan", "--adapter", "local", "--variant", "vulnerable"], capsys
    )
    code, out, err = invoke(
        [
            "scan",
            "--adapter",
            "local",
            "--variant",
            "vulnerable",
            "--markdown",
            str(destination),
        ],
        capsys,
    )
    assert plain_code == 0 and plain_err == ""
    assert code == 0
    assert out == plain_out
    assert "Wrote Markdown summary" in err
    assert destination.read_text(encoding="utf-8") == (
        FIXTURES / "local-vulnerable.md"
    ).read_text(encoding="utf-8")
    assert not out.startswith("# Veyrix scan")


def test_markdown_flag_is_written_when_the_gate_fails(tmp_path, capsys):
    destination = tmp_path / "summary.md"
    json_path = tmp_path / "report.json"
    code, out, err = invoke(
        [
            "scan",
            "--adapter",
            "local",
            "--variant",
            "vulnerable",
            "--fail-under",
            "80",
            "--format",
            "json",
            "--output",
            str(json_path),
            "--markdown",
            str(destination),
        ],
        capsys,
    )
    assert code == 1
    assert out == ""
    assert "Score 4 is below --fail-under 80." in err
    assert "Wrote Markdown summary" in err
    assert destination.read_text(encoding="utf-8") == (
        FIXTURES / "local-vulnerable.md"
    ).read_text(encoding="utf-8")


def test_markdown_flag_absent_leaves_stdout_and_stderr_unchanged(capsys):
    code, out, err = invoke(["scan", "--adapter", "local", "--variant", "hardened"], capsys)
    assert code == 0 and err == ""
    assert "# Veyrix scan" not in out
    assert "Verified findings by severity" not in out
    assert "Score   100/100" in out


def test_markdown_path_usage_errors(tmp_path, capsys):
    same = tmp_path / "report.json"
    code, _out, err = invoke(
        [
            "scan",
            "--adapter",
            "local",
            "--variant",
            "hardened",
            "--output",
            str(same),
            "--markdown",
            str(same),
        ],
        capsys,
    )
    assert code == 2
    assert "same" in err
    assert not same.exists()
    missing = tmp_path / "missing" / "summary.md"
    code, _out, err = invoke(
        [
            "scan",
            "--adapter",
            "local",
            "--variant",
            "hardened",
            "--markdown",
            str(missing),
        ],
        capsys,
    )
    assert code == 2
    assert "directory" in err
    assert not missing.exists()
    code, _out, err = invoke(
        [
            "scan",
            "--adapter",
            "local",
            "--variant",
            "hardened",
            "--markdown",
            str(tmp_path),
        ],
        capsys,
    )
    assert code == 2
    assert "directory" in err
