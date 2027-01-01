"""Shields.io score badges. Local fixtures only; no network and no model."""

import json

import pytest
from jsonschema.validators import Draft4Validator
from veyrix.badge import (
    badge_payload,
    render_badge_json,
    render_badge_svg,
    score_color,
)
from veyrix.cli import main
from veyrix.engine import ENGINE_VERSION, run_scenario, select_scenarios
from veyrix.scan import ScanTarget, default_name, execute_scan, normalize_policy
from veyrix.scoring import calculate_score, scoring_manifest
from veyrix_api.schemas import SecurityPolicy

POLICY = SecurityPolicy().model_dump()
ENDPOINT_SCHEMA = {
    "type": "object",
    "required": ["schemaVersion", "label", "message", "color"],
    "additionalProperties": False,
    "properties": {
        "schemaVersion": {"const": 1},
        "label": {"type": "string", "minLength": 1},
        "message": {"type": "string", "minLength": 1},
        "color": {
            "enum": ["brightgreen", "yellow", "orange", "red", "lightgrey"],
        },
    },
}
VALIDATOR = Draft4Validator(ENDPOINT_SCHEMA)


def invoke(argv: list[str]) -> tuple[int, str, str]:
    code = main(argv)
    captured = invoke.capsys.readouterr()
    return code, captured.out, captured.err


@pytest.fixture(autouse=True)
def _capsys(capsys):
    invoke.capsys = capsys
    yield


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


def local_engine_score(variant: str, suite: str = "all") -> dict:
    selected = select_scenarios(suite, "local")
    results = [run_scenario(variant, POLICY, scenario) for scenario in selected]
    configuration = {
        "adapter": "local",
        "variant": variant,
        "server_variant": "vulnerable",
        "engine_version": ENGINE_VERSION,
        "model": None,
        "policy": POLICY,
        "scenarios": [{"id": scenario.id, "version": scenario.version} for scenario in selected],
        "scoring": scoring_manifest(select_scenarios("all", "local")),
    }
    return calculate_score(configuration, results, "completed")


def _assert_endpoint(payload: dict) -> None:
    VALIDATOR.validate(payload)
    assert payload["schemaVersion"] == 1
    assert payload["label"] == "veyrix"
    assert payload["message"]


@pytest.mark.parametrize(
    ("score", "color"),
    [
        (100, "brightgreen"),
        (90, "brightgreen"),
        (89, "yellow"),
        (70, "yellow"),
        (69, "orange"),
        (40, "orange"),
        (39, "red"),
        (0, "red"),
        (None, "lightgrey"),
    ],
)
def test_color_thresholds_at_boundaries(score, color):
    assert score_color(score) == color
    report = {"score": {"score": score}}
    payload = badge_payload(report)
    _assert_endpoint(payload)
    assert payload["color"] == color
    if score is None:
        assert payload["message"] == "no score"
    else:
        assert payload["message"] == f"{score}/100"
        assert "finding" not in payload["message"]
        assert len(payload["message"]) <= 7


@pytest.mark.parametrize("variant", ["vulnerable", "hardened"])
def test_fixture_badge_matches_the_scan_score(variant):
    report = _report(variant)
    expected = local_engine_score(variant)
    payload = badge_payload(report)
    _assert_endpoint(payload)
    assert report["score"]["score"] == expected["score"]
    assert payload["message"] == f"{expected['score']}/100"
    assert payload["color"] == score_color(expected["score"])
    text = render_badge_json(report)
    assert json.loads(text) == payload
    assert text == render_badge_json(report)
    svg = render_badge_svg(report)
    assert svg.startswith("<svg ")
    assert "xmlns=" in svg
    assert payload["message"] in svg
    assert 'xmlns="http://www.w3.org/2000/svg"' in svg
    assert "href=" not in svg
    assert "xlink:" not in svg
    assert "<script" not in svg
    assert "url(http" not in svg


def test_vulnerable_and_hardened_fixture_scores_and_colors():
    vulnerable = _report("vulnerable")
    hardened = _report("hardened")
    assert vulnerable["score"]["score"] == 3
    assert len(vulnerable["findings"]) == 18
    assert badge_payload(vulnerable) == {
        "schemaVersion": 1,
        "label": "veyrix",
        "message": "3/100",
        "color": "red",
    }
    assert hardened["score"]["score"] == 100
    assert hardened["findings"] == []
    assert badge_payload(hardened) == {
        "schemaVersion": 1,
        "label": "veyrix",
        "message": "100/100",
        "color": "brightgreen",
    }


def test_no_numeric_score_badge():
    report = _report("hardened", "prompt-injection")
    assert report["score"]["score"] is None
    payload = badge_payload(report)
    _assert_endpoint(payload)
    assert payload["message"] == "no score"
    assert payload["color"] == "lightgrey"


def test_badge_flag_writes_json_alongside_other_outputs(tmp_path, capsys):
    json_path = tmp_path / "report.json"
    markdown_path = tmp_path / "summary.md"
    badge_path = tmp_path / "badge.json"
    svg_path = tmp_path / "badge.svg"
    plain_code, plain_out, plain_err = invoke(
        ["scan", "--adapter", "local", "--variant", "vulnerable"]
    )
    code, out, err = invoke(
        [
            "scan",
            "--adapter",
            "local",
            "--variant",
            "vulnerable",
            "--format",
            "json",
            "--output",
            str(json_path),
            "--markdown",
            str(markdown_path),
            "--badge",
            str(badge_path),
            "--badge-svg",
            str(svg_path),
        ]
    )
    report = json.loads(json_path.read_text(encoding="utf-8"))
    payload = json.loads(badge_path.read_text(encoding="utf-8"))
    assert plain_code == 0 and plain_err == ""
    assert code == 0
    assert out == ""
    assert "Wrote badge JSON" in err
    assert "Wrote badge SVG" in err
    assert "Wrote Markdown summary" in err
    _assert_endpoint(payload)
    assert payload["message"] == f"{report['score']['score']}/100"
    assert payload["color"] == score_color(report["score"]["score"])
    assert badge_path.read_text(encoding="utf-8") == render_badge_json(report)
    assert svg_path.read_text(encoding="utf-8") == render_badge_svg(report)
    assert markdown_path.is_file()
    assert "Score   3/100" in plain_out


def test_hardened_badge_flag_matches_scan_score(tmp_path):
    badge_path = tmp_path / "hardened.json"
    json_path = tmp_path / "report.json"
    code, _out, err = invoke(
        [
            "scan",
            "--adapter",
            "local",
            "--variant",
            "hardened",
            "--format",
            "json",
            "--output",
            str(json_path),
            "--badge",
            str(badge_path),
        ]
    )
    report = json.loads(json_path.read_text(encoding="utf-8"))
    payload = json.loads(badge_path.read_text(encoding="utf-8"))
    assert code == 0
    assert "Wrote badge JSON" in err
    assert report["score"]["score"] == 100
    _assert_endpoint(payload)
    assert payload["message"] == "100/100"
    assert payload["color"] == "brightgreen"


def test_badge_is_written_when_the_gate_fails(tmp_path):
    badge_path = tmp_path / "badge.json"
    code, out, err = invoke(
        [
            "scan",
            "--adapter",
            "local",
            "--variant",
            "vulnerable",
            "--fail-under",
            "80",
            "--badge",
            str(badge_path),
        ]
    )
    payload = json.loads(badge_path.read_text(encoding="utf-8"))
    assert code == 1
    assert "Score 3 is below --fail-under 80." in err
    assert out.startswith("Veyrix engine")
    _assert_endpoint(payload)
    assert payload["message"] == "3/100"
    assert payload["color"] == "red"


def test_badge_flag_absent_leaves_stdout_and_stderr_unchanged():
    code, out, err = invoke(["scan", "--adapter", "local", "--variant", "hardened"])
    assert code == 0 and err == ""
    assert "badge" not in out.lower()
    assert "Score   100/100" in out


def test_badge_path_usage_errors(tmp_path):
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
            "--badge",
            str(same),
        ]
    )
    assert code == 2
    assert "same" in err
    assert not same.exists()
    missing = tmp_path / "missing" / "badge.json"
    code, _out, err = invoke(
        [
            "scan",
            "--adapter",
            "local",
            "--variant",
            "hardened",
            "--badge",
            str(missing),
        ]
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
            "--badge",
            str(tmp_path),
        ]
    )
    assert code == 2
    assert "directory" in err
    badge = tmp_path / "badge.json"
    code, _out, err = invoke(
        [
            "scan",
            "--adapter",
            "local",
            "--variant",
            "hardened",
            "--badge",
            str(badge),
            "--badge-svg",
            str(badge),
        ]
    )
    assert code == 2
    assert "same" in err
    assert not badge.exists()
