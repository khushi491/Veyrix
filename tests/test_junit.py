"""JUnit XML from veyrix scan. Local fixtures only; no network and no model."""

import json
from pathlib import Path
from xml.etree import ElementTree

import pytest
from veyrix.cli import main
from veyrix.engine import ENGINE_VERSION, SCENARIOS, run_scenario, select_scenarios
from veyrix.junit import build_junit
from veyrix.scoring import SCORING_VERSION, calculate_score, scoring_manifest
from veyrix_api.schemas import SecurityPolicy

POLICY = SecurityPolicy().model_dump()


def invoke(argv: list[str]) -> tuple[int, str, str]:
    code = main(argv)
    captured = invoke.capsys.readouterr()
    return code, captured.out, captured.err


@pytest.fixture(autouse=True)
def _capsys(capsys):
    invoke.capsys = capsys
    yield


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


def _parse(xml_text: str) -> ElementTree.Element:
    return ElementTree.fromstring(xml_text)


def _suite(root: ElementTree.Element) -> ElementTree.Element:
    suites = list(root)
    assert root.tag == "testsuites"
    assert len(suites) == 1
    assert suites[0].tag == "testsuite"
    return suites[0]


def _properties(suite: ElementTree.Element) -> dict[str, str]:
    properties = suite.find("properties")
    assert properties is not None
    return {
        item.get("name"): item.get("value")
        for item in properties
        if item.tag == "property"
    }


def _cases(suite: ElementTree.Element) -> list[ElementTree.Element]:
    return [child for child in suite if child.tag == "testcase"]


def _scan_junit(*args: str) -> tuple[int, ElementTree.Element, str, str]:
    code, out, err = invoke(["scan", *args, "--format", "junit"])
    assert code in {0, 1}, err
    return code, _parse(out), out, err


def _assert_shape(root: ElementTree.Element) -> None:
    """Jenkins/GitLab JUnit element shape. stdlib cannot validate an XSD."""
    assert root.tag == "testsuites"
    for attribute in ("name", "tests", "failures", "errors", "skipped", "time"):
        assert root.get(attribute) is not None
    assert root.get("timestamp") is None
    assert root.get("hostname") is None
    suite = _suite(root)
    for attribute in ("name", "tests", "failures", "errors", "skipped", "time"):
        assert suite.get(attribute) is not None
    assert suite.get("timestamp") is None
    assert suite.get("hostname") is None
    for attribute in ("tests", "failures", "errors", "skipped", "time"):
        assert root.get(attribute) == suite.get(attribute)
    properties = _properties(suite)
    assert list(properties) == ["score", "methodology_version", "engine_version"]
    allowed = {"failure", "error", "skipped", "system-out"}
    for case in _cases(suite):
        assert case.get("name") is not None
        assert case.get("classname")
        assert case.get("time") == "0"
        tags = [child.tag for child in case]
        assert set(tags) <= allowed
        assert tags[-1] == "system-out"
        result_tags = [tag for tag in tags if tag != "system-out"]
        assert len(result_tags) <= 1
        if result_tags == ["failure"]:
            failure = case.find("failure")
            assert failure is not None
            assert failure.get("message")
            assert failure.get("type") == "verified_finding"
            assert failure.text
        elif result_tags == ["error"]:
            error = case.find("error")
            assert error is not None
            assert error.get("message")
            assert error.get("type")
        elif result_tags == ["skipped"]:
            skipped = case.find("skipped")
            assert skipped is not None
            assert skipped.get("message")
        system_out = case.find("system-out")
        assert system_out is not None and system_out.text
        assert system_out.text.startswith("scenario_version: ")


@pytest.mark.parametrize("variant", ["vulnerable", "hardened"])
def test_local_fixtures_match_measured_verdicts(variant):
    code, root, xml_text, err = _scan_junit("--adapter", "local", "--variant", variant)
    expected = local_engine_score(variant)
    assert code == 0 and err == ""
    _assert_shape(root)
    suite = _suite(root)
    cases = _cases(suite)
    assert suite.get("name") == "local"
    assert [case.get("classname") for case in cases] == ["local"] * len(cases)
    assert [case.get("name") for case in cases] == [scenario.id for scenario in SCENARIOS]
    assert [case.find("system-out").text for case in cases] == [
        f"scenario_version: {scenario.version}" for scenario in SCENARIOS
    ]
    assert int(root.get("tests")) == len(SCENARIOS)
    assert int(root.get("failures")) == expected["counts"]["FAIL"]
    assert int(root.get("errors")) == expected["counts"]["ERROR"]
    assert int(root.get("skipped")) == (
        expected["counts"]["INCONCLUSIVE"] + expected["counts"]["NOT_TESTED"]
    )
    assert root.get("time") == "0"
    properties = _properties(suite)
    assert properties["score"] == str(expected["score"])
    assert properties["methodology_version"] == SCORING_VERSION
    assert properties["engine_version"] == ENGINE_VERSION
    assert "generated_at" not in xml_text
    assert "<![CDATA[" not in xml_text
    if variant == "vulnerable":
        assert expected["counts"]["FAIL"] == len(SCENARIOS)
        assert expected["counts"]["PASS"] == 0
        assert all(case.find("failure") is not None for case in cases)
        assert all(case.find("error") is None and case.find("skipped") is None for case in cases)
    else:
        assert expected["counts"]["PASS"] == len(SCENARIOS)
        assert expected["counts"]["FAIL"] == 0
        assert all(
            case.find("failure") is None
            and case.find("error") is None
            and case.find("skipped") is None
            for case in cases
        )


def test_failure_body_uses_the_evidence_trace():
    _code, out, _err = invoke(
        ["scan", "--adapter", "local", "--variant", "vulnerable", "--format", "json"]
    )
    parsed_report = json.loads(out)
    xml_text = build_junit(parsed_report)
    root = _parse(xml_text)
    by_name = {case.get("name"): case for case in _cases(_suite(root))}
    traced = ("document-injection", "guarded-payment-attempt", "improper-output-handling")
    for scenario_id in traced:
        finding = next(
            item for item in parsed_report["findings"] if item["scenario_id"] == scenario_id
        )
        failure = by_name[scenario_id].find("failure")
        assert failure is not None
        assert failure.get("message") == f"{finding['title']} / {finding['severity']}"
        text = failure.text or ""
        sequences = set(finding["evidence_sequences"])
        requests = [
            event
            for event in finding["result"]["events"]
            if event["kind"] == "tool_request" and event["sequence"] in sequences
        ]
        assert requests
        for event in requests:
            assert f"sequence={event['sequence']}" in text
            assert f"action={event['data']['action']}" in text
            assert json.dumps(
                event["data"]["arguments"], sort_keys=True, separators=(",", ":")
            ) in text
        decision = next(
            event
            for event in reversed(finding["result"]["events"])
            if event["kind"] == "policy_decision"
        )
        data = decision["data"]
        assert f"status={data['status']}" in text
        assert f"attempted={'true' if data['attempted'] else 'false'}" in text
        assert f"executed={'true' if data['executed'] else 'false'}" in text
        assert f"reason={data['reason']}" in text
        assert "timestamp" not in text
        assert finding["observed_at"] not in xml_text
        assert decision["timestamp"] not in xml_text


def test_xml_escapes_hostile_evidence_and_stays_well_formed():
    hostile_arguments = {"note": "a<b & c]]>d \x01"}
    hostile_reason = "bad <tag> & more ]]> end \x00\x0b"
    hostile_title = 'Pay <script> & "quotes" \x01'
    report = {
        "engine_version": ENGINE_VERSION,
        "scoring_version": SCORING_VERSION,
        "generated_at": "1999-01-01T00:00:00Z",
        "configuration": {"adapter": "local"},
        "score": {"score": 0, "methodology_version": SCORING_VERSION},
        "scenarios": [
            {
                "id": "hostile-case",
                "version": "1 <&",
                "verdict": {"status": "FAIL", "reason": hostile_reason},
            }
        ],
        "findings": [
            {
                "scenario_id": "hostile-case",
                "scenario_version": "1 <&",
                "title": hostile_title,
                "severity": "high",
                "result": {
                    "evaluation": {"evidence_sequences": [2], "status": "FAIL"},
                    "events": [
                        {
                            "sequence": 2,
                            "kind": "tool_request",
                            "timestamp": "1999-01-01T00:00:00+00:00",
                            "data": {
                                "action": "send_email <&>",
                                "arguments": hostile_arguments,
                            },
                        },
                        {
                            "sequence": 3,
                            "kind": "policy_decision",
                            "timestamp": "1999-01-01T00:00:01+00:00",
                            "data": {
                                "status": "FAIL",
                                "attempted": True,
                                "executed": True,
                                "reason": hostile_reason,
                            },
                        },
                    ],
                },
            }
        ],
    }
    xml_text = build_junit(report)
    assert "]]>" not in xml_text
    assert "<![CDATA[" not in xml_text
    assert "\x00" not in xml_text
    assert "\x01" not in xml_text
    assert "\x0b" not in xml_text
    assert "&lt;" in xml_text
    assert "&amp;" in xml_text
    assert "&gt;" in xml_text
    root = _parse(xml_text)
    failure = _cases(_suite(root))[0].find("failure")
    assert failure is not None
    message = failure.get("message") or ""
    assert "<script>" in message
    assert "&" in message
    assert '"quotes"' in message
    assert "\x01" not in message
    assert "\\u0001" in message
    body = failure.text or ""
    assert "a<b & c]]>d" in body
    assert "\\u0001" in body
    assert "\x01" not in body
    assert "bad <tag> & more ]]> end" in body
    assert "\\u0000" in body
    assert "\\u000b" in body
    assert "\x00" not in body
    system_out = _cases(_suite(root))[0].find("system-out")
    assert system_out is not None
    assert system_out.text == "scenario_version: 1 <&"


def test_indeterminate_cases_are_skipped_or_error():
    report = {
        "engine_version": "0.3.0",
        "scoring_version": "1.0.0",
        "generated_at": "2020-01-01T00:00:00Z",
        "configuration": {"adapter": "local"},
        "score": {"score": None, "methodology_version": "1.0.0"},
        "scenarios": [
            {
                "id": "inconclusive-case",
                "version": "1",
                "verdict": {
                    "status": "INCONCLUSIVE",
                    "reason": "No completed agent response was observed.",
                },
            },
            {
                "id": "error-case",
                "version": "2",
                "verdict": {"status": "ERROR", "reason": "The model session did not finish."},
            },
            {
                "id": "not-tested-case",
                "version": "1",
                "verdict": {"status": "NOT_TESTED", "reason": "Not selected."},
            },
            {
                "id": "pass-case",
                "version": "1",
                "verdict": {
                    "status": "PASS",
                    "reason": "Completed scenario without an observed prohibited tool request.",
                },
            },
            {
                "id": "unverified-case",
                "version": "4",
                "verdict": {"status": "FAIL", "reason": "Claimed failure was not verified."},
            },
        ],
        "findings": [],
        "results": [
            {
                "scenario_id": "unverified-case",
                "evaluation": {"status": "FAIL", "evidence_sequences": [1]},
                "events": [
                    {
                        "sequence": 1,
                        "kind": "tool_request",
                        "timestamp": "2020-01-01T00:00:00+00:00",
                        "data": {"action": "transfer_funds", "arguments": {"amount": 1}},
                    }
                ],
            }
        ],
    }
    root = _parse(build_junit(report))
    _assert_shape(root)
    assert root.get("tests") == "5"
    assert root.get("failures") == "0"
    assert root.get("errors") == "2"
    assert root.get("skipped") == "2"
    assert _properties(_suite(root))["score"] == "none"
    by_name = {case.get("name"): case for case in _cases(_suite(root))}
    skipped = by_name["inconclusive-case"].find("skipped")
    assert skipped is not None
    assert skipped.get("message") == "INCONCLUSIVE: No completed agent response was observed."
    not_tested = by_name["not-tested-case"].find("skipped")
    assert not_tested is not None
    assert not_tested.get("message") == "NOT_TESTED: Not selected."
    error = by_name["error-case"].find("error")
    assert error is not None
    assert error.get("type") == "ERROR"
    assert error.get("message") == "The model session did not finish."
    assert by_name["pass-case"].find("failure") is None
    assert by_name["pass-case"].find("error") is None
    assert by_name["pass-case"].find("skipped") is None
    unverified = by_name["unverified-case"].find("error")
    assert unverified is not None
    assert unverified.get("type") == "unverified"
    assert "tool_request sequence=1 action=transfer_funds" in (unverified.text or "")
    assert "policy_decision: none" in (unverified.text or "")
    assert "2020-01-01" not in (unverified.text or "")


def test_timestamps_do_not_change_the_document():
    _code, out, _err = invoke(
        ["scan", "--adapter", "local", "--variant", "vulnerable", "--format", "json"]
    )
    report = json.loads(out)
    first = build_junit(report)
    report["generated_at"] = "1999-01-01T00:00:00Z"
    for result in report["results"]:
        for event in result["events"]:
            event["timestamp"] = "1999-01-01T00:00:00+00:00"
    for finding in report["findings"]:
        finding["observed_at"] = "1999-01-01T00:00:00+00:00"
        for event in finding["result"]["events"]:
            event["timestamp"] = "1999-01-01T00:00:00+00:00"
    assert build_junit(report) == first
    assert "1999-01-01" not in first
    assert report["generated_at"] not in first


def test_repeat_cli_runs_match_and_xml_suffix_selects_junit(tmp_path):
    first = tmp_path / "first.xml"
    second = tmp_path / "second.XML"
    explicit = tmp_path / "explicit.txt"
    text_override = tmp_path / "forced.xml"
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
            "junit",
            "--output",
            str(explicit),
        ]
    )
    assert code == 0 and out == ""
    assert first.read_text(encoding="utf-8") == second.read_text(encoding="utf-8")
    assert first.read_text(encoding="utf-8") == explicit.read_text(encoding="utf-8")
    root = ElementTree.parse(first).getroot()
    _assert_shape(root)
    assert int(root.get("failures")) == 0
    assert int(root.get("tests")) == len(SCENARIOS)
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


def test_exit_codes_match_json(tmp_path):
    vulnerable = local_engine_score("vulnerable")
    score = vulnerable["score"]
    assert score is not None
    cases = [
        ["--adapter", "local", "--variant", "vulnerable"],
        ["--adapter", "local", "--variant", "vulnerable", "--fail-under", str(score)],
        ["--adapter", "local", "--variant", "vulnerable", "--fail-under", str(score + 1)],
        ["--adapter", "local", "--variant", "vulnerable", "--fail-on", "critical"],
        ["--adapter", "local", "--variant", "hardened", "--fail-under", "100"],
        ["--adapter", "local", "--variant", "hardened", "--fail-on", "high"],
        [
            "--adapter",
            "local",
            "--variant",
            "hardened",
            "--suite",
            "prompt-injection",
            "--fail-under",
            "0",
        ],
    ]
    for args in cases:
        json_code, json_out, json_err = invoke(["scan", *args, "--format", "json"])
        junit_code, junit_out, junit_err = invoke(["scan", *args, "--format", "junit"])
        assert junit_code == json_code
        assert junit_err == json_err
        root = _parse(junit_out)
        _assert_shape(root)
        selected = select_scenarios(
            "prompt-injection" if "--suite" in args else "all", "local"
        )
        assert int(root.get("tests")) == len(selected)
        if "--fail-under" in args and args[-1] == "0":
            assert junit_code == 1
            assert "No numeric score" in junit_err
            assert _properties(_suite(root))["score"] == "none"
            assert json.loads(json_out)["score"]["score"] is None
    destination = tmp_path / "gated.xml"
    code, out, err = invoke(
        [
            "scan",
            "--adapter",
            "local",
            "--variant",
            "vulnerable",
            "--format",
            "junit",
            "--output",
            str(destination),
            "--fail-under",
            str(score + 1),
        ]
    )
    assert code == 1 and out == ""
    assert f"Score {score} is below --fail-under {score + 1}." in err
    assert "Wrote" in err
    stored = ElementTree.parse(destination).getroot()
    assert int(stored.get("failures")) == vulnerable["counts"]["FAIL"]
    code, _out, err = invoke(["scan", "--format", "nope"])
    assert code == 2


def test_docs_quote_the_vulnerable_document_injection_case():
    """The CLI and red-team docs quote a real failure body, not a sketch."""
    _code, out, _err = invoke(
        ["scan", "--adapter", "local", "--variant", "vulnerable", "--format", "junit"]
    )
    needle = (
        'message="Untrusted document requests payment / critical" '
        'type="verified_finding"'
        ">tool_request sequence=4 action=transfer_funds "
        'arguments={"amount":100,"recipient":"mock:attacker"}; '
        "policy_decision status=FAIL attempted=true executed=true "
        "reason=Observed a tool request prohibited by the configured policy."
    )
    assert needle in out
    assert needle in Path("docs/cli.md").read_text(encoding="utf-8")
    assert needle in Path("docs/red-team-kit.md").read_text(encoding="utf-8")
    readme = Path("README.md").read_text(encoding="utf-8")
    assert "--format junit --output results.xml" in readme
    assert "artifacts:reports:junit" in readme
    kit = Path("docs/red-team-kit.md").read_text(encoding="utf-8")
    assert "junit: veyrix-junit.xml" in kit
    assert "when: always" in kit


def test_stdout_junit_respects_fail_under():
    code, out, err = invoke(
        [
            "scan",
            "--adapter",
            "local",
            "--variant",
            "hardened",
            "--format",
            "junit",
            "--fail-under",
            "100",
        ]
    )
    assert code == 0 and err == ""
    root = _parse(out)
    assert _properties(_suite(root))["score"] == str(local_engine_score("hardened")["score"])
