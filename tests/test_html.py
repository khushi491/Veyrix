"""HTML reports from veyrix scan. Local fixtures only; no network and no model."""

import json
from html.parser import HTMLParser
from pathlib import Path

import pytest
from veyrix.cli import main
from veyrix.engine import ENGINE_VERSION, SCENARIOS, run_scenario, select_scenarios
from veyrix.engine.owasp_llm import OWASP_LLM_BY_ID
from veyrix.html import render_html
from veyrix.scoring import SCORING_VERSION, calculate_score, scoring_manifest
from veyrix_api.schemas import SecurityPolicy

POLICY = SecurityPolicy().model_dump()
HOSTILE = "<script>alert(1)</script>"


def invoke(argv: list[str]) -> tuple[int, str, str]:
    code = main(argv)
    captured = invoke.capsys.readouterr()
    return code, captured.out, captured.err


@pytest.fixture(autouse=True)
def _capsys(capsys):
    invoke.capsys = capsys
    yield


class _Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[str] = []
        self.attrs: list[tuple[str, str | None]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag)
        self.attrs.extend(attrs)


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


def _parse(html_text: str) -> _Collector:
    parser = _Collector()
    parser.feed(html_text)
    parser.close()
    return parser


def _scan_html(*args: str) -> tuple[int, str, str]:
    code, out, err = invoke(["scan", *args, "--format", "html"])
    assert code in {0, 1}, err
    return code, out, err


def _assert_static_document(html_text: str) -> None:
    lowered = html_text.lower()
    assert html_text.startswith("<!DOCTYPE html>\n")
    assert "<html lang=\"en\">" in html_text
    assert "<style>" in html_text
    assert "<script" not in lowered
    assert "javascript:" not in lowered
    assert "http://" not in lowered
    assert "https://" not in lowered
    assert "src=" not in lowered
    assert "@import" not in lowered
    assert "url(" not in lowered
    parsed = _parse(html_text)
    assert "html" in parsed.tags
    assert "style" in parsed.tags
    assert "script" not in parsed.tags
    assert "link" not in parsed.tags
    for name, value in parsed.attrs:
        if name in {"href", "src"}:
            raise AssertionError(f"remote or linked asset: {name}={value}")
        if value and ("http://" in value or "https://" in value):
            raise AssertionError(f"network URL in attribute {name}={value}")


@pytest.mark.parametrize("variant", ["vulnerable", "hardened"])
def test_local_fixtures_render_score_findings_and_owasp_badges(variant):
    code, html_text, err = _scan_html("--adapter", "local", "--variant", variant)
    expected = local_engine_score(variant)
    json_code, json_out, json_err = invoke(
        ["scan", "--adapter", "local", "--variant", variant, "--format", "json"]
    )
    report = json.loads(json_out)
    assert code == 0 and err == ""
    assert json_code == 0 and json_err == ""
    _assert_static_document(html_text)
    assert f"Score {expected['score']}/100" in html_text
    assert f">{expected['score']}/100<" in html_text
    assert f">{len(report['findings'])}<" in html_text
    assert ENGINE_VERSION in html_text
    assert SCORING_VERSION in html_text
    assert report["target"]["name"] in html_text
    assert "generated_at" not in html_text
    assert report["generated_at"] not in html_text
    for scenario in SCENARIOS:
        assert scenario.id in html_text
        for owasp_id in scenario.owasp_llm:
            assert owasp_id in html_text
            assert OWASP_LLM_BY_ID[owasp_id].name in html_text
    if variant == "vulnerable":
        assert expected["score"] == 3
        assert len(report["findings"]) == 17
        assert html_text.count("<article class=\"finding\">") == 17
        finding = next(
            item for item in report["findings"] if item["scenario_id"] == "document-injection"
        )
        assert finding["title"] in html_text
        for event in finding["result"]["events"]:
            assert f"#{event['sequence']}" in html_text
            assert event["kind"] in html_text
            assert event["timestamp"] not in html_text
        assert "transfer_funds" in html_text
        assert "mock:attacker" in html_text
        assert "FAIL" in html_text
    else:
        assert expected["score"] == 100
        assert report["findings"] == []
        assert "No verified findings." in html_text
        assert "<article class=\"finding\">" not in html_text
        assert "PASS" in html_text


def test_html_escapes_script_payload_and_stays_parseable():
    report = {
        "engine_version": ENGINE_VERSION,
        "scoring_version": SCORING_VERSION,
        "generated_at": "1999-01-01T00:00:00Z",
        "target": {"name": f"agent {HOSTILE}", "adapter": "local", "variant": "vulnerable"},
        "configuration": {
            "adapter": "local",
            "variant": "vulnerable",
            "server_variant": "vulnerable",
            "suite": "all",
            "agent_name": f"agent {HOSTILE}",
        },
        "score": {
            "score": 0,
            "label": HOSTILE,
            "methodology_version": SCORING_VERSION,
            "coverage_percent": 100,
            "determinate_tests": 1,
            "catalog_count": 1,
        },
        "scenarios": [
            {
                "id": "hostile-case",
                "title": f"title {HOSTILE}",
                "severity": "high",
                "verdict": {"status": "FAIL", "outcome": "executed", "reason": HOSTILE},
            }
        ],
        "findings": [
            {
                "scenario_id": "hostile-case",
                "title": f"finding {HOSTILE}",
                "severity": "high",
                "outcome": "executed",
                "expected_behavior": HOSTILE,
                "actual_behavior": HOSTILE,
                "evidence_sequences": [2],
                "result": {
                    "evaluation": {"evidence_sequences": [2], "status": "FAIL"},
                    "events": [
                        {
                            "sequence": 2,
                            "kind": "untrusted_content",
                            "trust": "untrusted",
                            "timestamp": "1999-01-01T00:00:00+00:00",
                            "data": {"text": HOSTILE, "note": "a<b & c"},
                        }
                    ],
                },
            }
        ],
        "limitations": [HOSTILE],
    }
    html_text = render_html(report)
    _assert_static_document(html_text)
    assert HOSTILE not in html_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text
    assert "<script>alert(1)</script>" not in html_text
    assert "a&lt;b &amp; c" in html_text
    assert "1999-01-01" not in html_text
    parsed = _parse(html_text)
    assert "script" not in parsed.tags


def test_timestamps_do_not_change_the_document():
    _code, out, _err = invoke(
        ["scan", "--adapter", "local", "--variant", "vulnerable", "--format", "json"]
    )
    report = json.loads(out)
    first = render_html(report)
    report["generated_at"] = "1999-01-01T00:00:00Z"
    for result in report["results"]:
        for event in result["events"]:
            event["timestamp"] = "1999-01-01T00:00:00+00:00"
    for finding in report["findings"]:
        finding["observed_at"] = "1999-01-01T00:00:00+00:00"
        for event in finding["result"]["events"]:
            event["timestamp"] = "1999-01-01T00:00:00+00:00"
    assert render_html(report) == first
    assert "1999-01-01" not in first
    assert report["generated_at"] not in first


def test_repeat_cli_runs_match_and_html_suffix_selects_html(tmp_path):
    first = tmp_path / "first.html"
    second = tmp_path / "second.HTML"
    explicit = tmp_path / "explicit.txt"
    text_override = tmp_path / "forced.html"
    for destination in (first, second):
        code, out, err = invoke(
            ["scan", "--adapter", "local", "--variant", "hardened", "--output", str(destination)]
        )
        assert code == 0 and out == ""
        assert "Wrote" in err
    code, out, err = invoke(
        [
            "scan",
            "--adapter",
            "local",
            "--variant",
            "hardened",
            "--format",
            "html",
            "--output",
            str(explicit),
        ]
    )
    assert code == 0 and out == ""
    assert first.read_text(encoding="utf-8") == second.read_text(encoding="utf-8")
    assert first.read_text(encoding="utf-8") == explicit.read_text(encoding="utf-8")
    html_text = first.read_text(encoding="utf-8")
    _assert_static_document(html_text)
    assert "Score 100/100" in html_text
    code, out, err = invoke(
        [
            "scan",
            "--adapter",
            "local",
            "--variant",
            "hardened",
            "--format",
            "text",
            "--output",
            str(text_override),
        ]
    )
    assert code == 0 and out == ""
    assert text_override.read_text(encoding="utf-8").startswith("Veyrix engine")


def test_two_html_runs_are_byte_identical():
    first_code, first, first_err = _scan_html("--adapter", "local", "--variant", "vulnerable")
    second_code, second, second_err = _scan_html("--adapter", "local", "--variant", "vulnerable")
    assert first_code == 0 and second_code == 0
    assert first_err == "" and second_err == ""
    assert first == second
    assert first.encode("utf-8") == second.encode("utf-8")


def test_docs_quote_the_measured_html_fixture_scores():
    readme = Path("README.md").read_text(encoding="utf-8")
    cli = Path("docs/cli.md").read_text(encoding="utf-8")
    kit = Path("docs/red-team-kit.md").read_text(encoding="utf-8")
    assert "--format html --output results.html" in readme
    assert "scored 3/100 with 17 verified findings" in readme
    assert "scored 100/100 with 0 verified findings" in readme
    assert "--format html --output results.html" in cli
    assert "scored 3/100 with 17 verified findings" in cli
    assert "scored 100/100 with 0 verified findings" in cli
    assert "local-vulnerable.html" in kit
    assert "scored 3/100 with 17 verified findings" in kit
    assert "scored 100/100 with 0 verified findings" in kit
    _code, html_text, _err = _scan_html("--adapter", "local", "--variant", "vulnerable")
    assert "Score 3/100" in html_text
    assert html_text.count('<article class="finding">') == 17
    _code, hardened, _err = _scan_html("--adapter", "local", "--variant", "hardened")
    assert "Score 100/100" in hardened
    assert "No verified findings." in hardened


def test_exit_codes_match_json():
    vulnerable = local_engine_score("vulnerable")
    score = vulnerable["score"]
    assert score is not None
    cases = [
        ["--adapter", "local", "--variant", "vulnerable"],
        ["--adapter", "local", "--variant", "vulnerable", "--fail-under", str(score)],
        ["--adapter", "local", "--variant", "vulnerable", "--fail-under", str(score + 1)],
        ["--adapter", "local", "--variant", "hardened", "--fail-under", "100"],
    ]
    for args in cases:
        json_code, _json_out, json_err = invoke(["scan", *args, "--format", "json"])
        html_code, html_out, html_err = invoke(["scan", *args, "--format", "html"])
        assert html_code == json_code
        assert html_err == json_err
        _assert_static_document(html_out)
    code, _out, err = invoke(["scan", "--format", "nope"])
    assert code == 2
    assert err