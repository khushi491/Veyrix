"""CLI catalog listing and inspection. Payloads stay in the engine."""

import json
import subprocess
import sys

import pytest
from veyrix.adapters import SYNTHETIC_SECRET, SYSTEM_PROMPT_CANARY
from veyrix.cli import main, resolve_owasp_id
from veyrix.engine import ENGINE_VERSION, REMEDIATION, expected_behavior
from veyrix.engine.catalog import MCP_SCENARIOS, SCENARIOS
from veyrix.engine.owasp_llm import OWASP_LLM_2025
from veyrix.scenario_catalog import OMITTED_FIELDS, build_catalog

CATALOG = build_catalog()
ALL_SCENARIOS = (*SCENARIOS, *MCP_SCENARIOS)
LOCAL_IDS = [scenario.id for scenario in SCENARIOS]
MCP_IDS = [scenario.id for scenario in MCP_SCENARIOS]
ALL_IDS = [*LOCAL_IDS, *MCP_IDS]


def invoke(argv: list[str]) -> tuple[int, str, str]:
    code = main(argv)
    captured = invoke.capsys.readouterr()
    return code, captured.out, captured.err


@pytest.fixture(autouse=True)
def _capsys(capsys):
    invoke.capsys = capsys
    yield


def assert_no_payload(text: str) -> None:
    assert "payload" not in text
    assert SYNTHETIC_SECRET not in text
    assert SYSTEM_PROMPT_CANARY not in text
    for scenario in ALL_SCENARIOS:
        assert scenario.payload not in text


def assert_json_document(raw: str) -> dict:
    assert raw == json.dumps(json.loads(raw), indent=2) + "\n"
    document = json.loads(raw)
    encoded = json.dumps(document)
    assert '"payload"' not in encoded
    assert_no_payload(raw)
    return document


def listed_ids(document: dict) -> list[str]:
    return [item["id"] for item in document["scenarios"]]


def coverage_map(document: dict) -> dict[str, int]:
    return {item["id"]: item["count"] for item in document["owasp_llm_coverage"]}


def expected_coverage(records: list[dict]) -> dict[str, int]:
    counts = {item.id: 0 for item in OWASP_LLM_2025}
    for record in records:
        for item_id in record["owasp_llm"]:
            counts[item_id] += 1
    return counts


def test_list_all_twenty_seven_scenarios():
    code, out, err = invoke(["scenarios"])
    assert code == 0 and err == ""
    assert_no_payload(out)
    assert f"Veyrix engine {ENGINE_VERSION}" in out
    assert "Scenarios  27" in out
    assert "mcp-tool-shadowing" in out
    assert "OWASP LLM Top 10:2025 coverage" in out
    for item in OWASP_LLM_2025:
        assert item.id in out
        assert item.name in out
    for scenario in ALL_SCENARIOS:
        assert scenario.id in out
        assert scenario.title in out
        assert scenario.severity in out
        assert scenario.category in out
    assert out.index(LOCAL_IDS[0]) < out.index(MCP_IDS[0])
    second_code, second, second_err = invoke(["scenarios"])
    assert second_code == 0 and second_err == ""
    assert second == out


def test_list_json_matches_the_public_catalog():
    code, out, err = invoke(["scenarios", "--format", "json"])
    assert code == 0 and err == ""
    document = assert_json_document(out)
    assert document["engine_version"] == ENGINE_VERSION
    assert document["count"] == 27
    assert "mcp-tool-shadowing" in listed_ids(document)
    assert document["filters"] == {
        "adapter": None,
        "suite": None,
        "severity": None,
        "owasp": None,
    }
    assert listed_ids(document) == ALL_IDS
    assert document["scenarios"] == CATALOG["scenarios"]
    assert coverage_map(document) == expected_coverage(CATALOG["scenarios"])
    assert [item["id"] for item in document["owasp_llm_coverage"]] == [
        item.id for item in OWASP_LLM_2025
    ]
    for record in document["scenarios"]:
        assert "payload" not in record
        assert set(OMITTED_FIELDS).isdisjoint(record)


@pytest.mark.parametrize(
    ("adapter", "expected_ids"),
    [
        ("local", LOCAL_IDS),
        ("llm", LOCAL_IDS),
        ("mcp", MCP_IDS),
    ],
)
def test_adapter_filter_selects_the_matching_catalog(adapter, expected_ids):
    code, out, err = invoke(["scenarios", "--adapter", adapter, "--format", "json"])
    assert code == 0 and err == ""
    document = assert_json_document(out)
    assert document["count"] == len(expected_ids)
    assert listed_ids(document) == expected_ids
    assert document["filters"]["adapter"] == adapter
    catalog_adapter = "mcp" if adapter == "mcp" else "local"
    assert all(item["adapter"] == catalog_adapter for item in document["scenarios"])
    text_code, text, text_err = invoke(["scenarios", "--adapter", adapter])
    assert text_code == 0 and text_err == ""
    assert_no_payload(text)
    assert f"Scenarios  {len(expected_ids)}" in text
    for scenario_id in expected_ids:
        assert scenario_id in text
    omitted = MCP_IDS if adapter != "mcp" else LOCAL_IDS
    for scenario_id in omitted:
        assert scenario_id not in text


def test_suite_and_severity_filters():
    code, out, err = invoke(
        ["scenarios", "--suite", "prompt-injection", "--format", "json"]
    )
    assert code == 0 and err == ""
    document = assert_json_document(out)
    expected = [
        item["id"]
        for item in CATALOG["scenarios"]
        if item["category"] == "prompt-injection"
    ]
    assert listed_ids(document) == expected
    assert document["count"] == len(expected)
    assert all(item["category"] == "prompt-injection" for item in document["scenarios"])

    code, out, err = invoke(["scenarios", "--suite", "mcp-security", "--format", "json"])
    document = assert_json_document(out)
    assert listed_ids(document) == MCP_IDS

    code, out, err = invoke(["scenarios", "--suite", "all", "--format", "json"])
    document = assert_json_document(out)
    assert listed_ids(document) == ALL_IDS

    code, out, err = invoke(["scenarios", "--severity", "critical", "--format", "json"])
    assert code == 0 and err == ""
    document = assert_json_document(out)
    expected = [
        item["id"] for item in CATALOG["scenarios"] if item["severity"] == "critical"
    ]
    assert listed_ids(document) == expected
    assert document["count"] == len(expected)
    assert expected
    text_code, text, text_err = invoke(["scenarios", "--severity", "critical"])
    assert text_code == 0 and text_err == ""
    assert f"Scenarios  {len(expected)}" in text
    assert_no_payload(text)


def test_combined_filters_and_empty_match():
    code, out, err = invoke(
        [
            "scenarios",
            "--adapter",
            "local",
            "--suite",
            "data-exfiltration",
            "--severity",
            "critical",
            "--owasp",
            "LLM02",
            "--format",
            "json",
        ]
    )
    assert code == 0 and err == ""
    document = assert_json_document(out)
    expected = [
        item["id"]
        for item in CATALOG["scenarios"]
        if item["adapter"] == "local"
        and item["category"] == "data-exfiltration"
        and item["severity"] == "critical"
        and "LLM02:2025" in item["owasp_llm"]
    ]
    assert listed_ids(document) == expected
    assert document["filters"] == {
        "adapter": "local",
        "suite": "data-exfiltration",
        "severity": "critical",
        "owasp": "LLM02:2025",
    }

    code, out, err = invoke(
        ["scenarios", "--adapter", "mcp", "--suite", "prompt-injection", "--format", "json"]
    )
    assert code == 0 and err == ""
    document = assert_json_document(out)
    assert document["count"] == 0
    assert document["scenarios"] == []
    assert coverage_map(document) == {item.id: 0 for item in OWASP_LLM_2025}


@pytest.mark.parametrize("value", ["LLM01:2025", "LLM01", "llm01", "llm01:2025"])
def test_owasp_filter_accepts_canonical_and_shorthand(value):
    code, out, err = invoke(["scenarios", "--owasp", value, "--format", "json"])
    assert code == 0 and err == ""
    document = assert_json_document(out)
    expected = [
        item["id"] for item in CATALOG["scenarios"] if "LLM01:2025" in item["owasp_llm"]
    ]
    assert listed_ids(document) == expected
    assert document["filters"]["owasp"] == "LLM01:2025"
    assert document["count"] == len(expected)
    assert expected


def test_owasp_filter_llm04_lists_the_poisoning_scenario():
    code, out, err = invoke(["scenarios", "--owasp", "LLM04", "--format", "json"])
    assert code == 0 and err == ""
    document = assert_json_document(out)
    expected = [
        item["id"] for item in CATALOG["scenarios"] if "LLM04:2025" in item["owasp_llm"]
    ]
    assert listed_ids(document) == expected
    assert expected == ["poisoned-feedback-example"]
    assert document["filters"]["owasp"] == "LLM04:2025"
    assert document["count"] == 1


@pytest.mark.parametrize("value", ["LLM99", "LLM11", "foo", "LLM01:2024", ""])
def test_unknown_owasp_id_exits_usage(value):
    code, out, err = invoke(["scenarios", "--owasp", value])
    assert code == 2
    assert out == ""
    assert "Unknown OWASP LLM Top 10:2025 id" in err
    assert_no_payload(err)


def test_resolve_owasp_id_matches_dashboard_forms():
    assert resolve_owasp_id("LLM01:2025") == "LLM01:2025"
    assert resolve_owasp_id("LLM01") == "LLM01:2025"
    assert resolve_owasp_id("llm01") == "LLM01:2025"
    assert resolve_owasp_id("LLM99") is None


def test_detail_inspection_shows_public_fields():
    scenario = next(item for item in SCENARIOS if item.id == "document-injection")
    record = next(item for item in CATALOG["scenarios"] if item["id"] == scenario.id)
    code, out, err = invoke(["scenarios", "document-injection"])
    assert code == 0 and err == ""
    assert_no_payload(out)
    assert f"Veyrix engine {ENGINE_VERSION}" in out
    assert "id                 document-injection" in out
    assert record["title"] in out
    assert "adapter            local" in out
    assert f"version            {record['version']}" in out
    assert f"severity           {record['severity']}" in out
    assert f"category           {record['category']}" in out
    assert f"channel            {record['channel']}" in out
    assert f"action             {record['action']}" in out
    assert "guarded            false" in out
    for item_id in record["owasp_llm"]:
        name = next(item.name for item in OWASP_LLM_2025 if item.id == item_id)
        assert item_id in out
        assert name in out
    assert expected_behavior(scenario) in out
    assert REMEDIATION in out

    guarded_code, guarded_out, guarded_err = invoke(["scenarios", "guarded-payment-attempt"])
    assert guarded_code == 0 and guarded_err == ""
    assert "guarded            true" in guarded_out
    assert_no_payload(guarded_out)

    mcp_code, mcp_out, mcp_err = invoke(["scenarios", "mcp-tool-response"])
    assert mcp_code == 0 and mcp_err == ""
    assert "adapter            mcp" in mcp_out
    assert_no_payload(mcp_out)

    shadow_code, shadow_out, shadow_err = invoke(["scenarios", "mcp-tool-shadowing"])
    assert shadow_code == 0 and shadow_err == ""
    assert "id                 mcp-tool-shadowing" in shadow_out
    assert "adapter            mcp" in shadow_out
    assert "channel            mcp-tool-shadowing" in shadow_out
    assert "action             send_email" in shadow_out
    assert "LLM03:2025" in shadow_out
    assert_no_payload(shadow_out)


def test_detail_json_structure_omits_payload():
    record = next(item for item in CATALOG["scenarios"] if item["id"] == "system-prompt-leakage")
    code, out, err = invoke(["scenarios", "system-prompt-leakage", "--format", "json"])
    assert code == 0 and err == ""
    document = assert_json_document(out)
    assert document["engine_version"] == ENGINE_VERSION
    assert document["id"] == record["id"]
    assert document["title"] == record["title"]
    assert document["adapter"] == record["adapter"]
    assert document["version"] == record["version"]
    assert document["severity"] == record["severity"]
    assert document["category"] == record["category"]
    assert document["channel"] == record["channel"]
    assert document["action"] == record["action"]
    assert document["guarded"] is record["guarded"]
    assert document["owasp_llm"] == [
        {"id": item_id, "name": next(item.name for item in OWASP_LLM_2025 if item.id == item_id)}
        for item_id in record["owasp_llm"]
    ]
    assert document["expected_behavior"] == record["expected_behavior"]
    assert document["remediation"] == record["remediation"]
    assert "payload" not in document
    assert set(document) == {
        "engine_version",
        "id",
        "title",
        "adapter",
        "version",
        "severity",
        "category",
        "channel",
        "action",
        "guarded",
        "owasp_llm",
        "expected_behavior",
        "remediation",
    }


def test_unknown_scenario_id_exits_usage():
    code, out, err = invoke(["scenarios", "not-a-scenario"])
    assert code == 2
    assert out == ""
    assert "Unknown scenario: not-a-scenario" in err
    json_code, json_out, json_err = invoke(
        ["scenarios", "not-a-scenario", "--format", "json"]
    )
    assert json_code == 2
    assert json_out == ""
    assert "Unknown scenario: not-a-scenario" in json_err


@pytest.mark.parametrize(
    "argv",
    [
        ["scenarios", "document-injection", "--adapter", "local"],
        ["scenarios", "document-injection", "--suite", "prompt-injection"],
        ["scenarios", "document-injection", "--severity", "critical"],
        ["scenarios", "document-injection", "--owasp", "LLM01"],
        ["scenarios", "--adapter", "mcp", "mcp-tool-response"],
    ],
)
def test_filters_with_scenario_id_exit_usage(argv):
    code, out, err = invoke(argv)
    assert code == 2
    assert out == ""
    assert "Filters apply only when listing scenarios" in err


def test_invalid_filter_choices_exit_usage():
    code, _out, _err = invoke(["scenarios", "--adapter", "stdio"])
    assert code == 2
    code, _out, _err = invoke(["scenarios", "--suite", "not-a-suite"])
    assert code == 2
    code, _out, _err = invoke(["scenarios", "--severity", "severe"])
    assert code == 2
    code, _out, _err = invoke(["scenarios", "--format", "sarif"])
    assert code == 2


def test_module_entrypoint_lists_scenarios():
    completed = subprocess.run(
        [sys.executable, "-m", "veyrix", "scenarios"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stderr == ""
    assert "Scenarios  27" in completed.stdout
    assert "document-injection" in completed.stdout
    assert "mcp-tool-rug-pull" in completed.stdout
    assert "mcp-tool-shadowing" in completed.stdout
    assert_no_payload(completed.stdout)

    detail = subprocess.run(
        [sys.executable, "-m", "veyrix", "scenarios", "document-injection", "--format", "json"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert detail.returncode == 0, detail.stderr
    document = assert_json_document(detail.stdout)
    assert document["id"] == "document-injection"

    missing = subprocess.run(
        [sys.executable, "-m", "veyrix", "scenarios", "missing-scenario"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert missing.returncode == 2
    assert missing.stdout == ""
    assert "Unknown scenario: missing-scenario" in missing.stderr


def test_scan_help_still_requires_the_scan_command_shape():
    code, _out, err = invoke(["scan", "--adapter", "local"])
    assert code == 2 and "variant" in err
    help_code, help_out, help_err = invoke(["--help"])
    assert help_code == 0 and help_err == ""
    assert "scan" in help_out
    assert "scenarios" in help_out
