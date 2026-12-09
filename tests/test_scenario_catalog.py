"""The checked-in scenario catalog must match the engine, not a hand-written list.

Regenerate ``apps/web/demo/scenarios.json`` with ``make scenario-catalog`` after
changing ``veyrix.engine.catalog``. Do not edit that file by hand.
"""

import json
from dataclasses import fields

from veyrix.adapters import SYNTHETIC_SECRET, SYSTEM_PROMPT_CANARY
from veyrix.engine import REMEDIATION, expected_behavior, finish_result
from veyrix.engine.catalog import MCP_SCENARIOS, SCENARIOS, Scenario
from veyrix.engine.owasp_llm import OWASP_LLM_2025, OWASP_LLM_TOP10_URL
from veyrix.scenario_catalog import CATALOG_PATH, OMITTED_FIELDS, build_catalog

EXPORTED_FIELDS = {
    "id",
    "title",
    "channel",
    "action",
    "category",
    "version",
    "severity",
    "guarded",
    "owasp_llm",
}


def test_committed_catalog_matches_the_engine():
    assert CATALOG_PATH.is_file(), (
        "apps/web/demo/scenarios.json is missing. "
        "Regenerate it with make scenario-catalog."
    )
    committed = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    fresh = build_catalog()
    assert committed == fresh, (
        "apps/web/demo/scenarios.json drifted from the engine catalog. "
        "Regenerate it with make scenario-catalog. Do not edit the file by hand."
    )


def test_catalog_projects_every_shipped_scenario():
    names = {item.name for item in fields(Scenario)}
    assert names == EXPORTED_FIELDS | set(OMITTED_FIELDS)
    catalog = build_catalog()
    assert catalog["format_version"] == 1
    assert catalog["generator"] == "veyrix.scenario_catalog"
    assert catalog["engine_version"]
    assert any("make scenario-catalog" in note for note in catalog["notes"])
    assert catalog["owasp_llm_url"] == OWASP_LLM_TOP10_URL
    assert catalog["owasp_llm_top10"] == [
        {"id": item.id, "name": item.name} for item in OWASP_LLM_2025
    ]
    assert len(SCENARIOS) == 14
    assert len(MCP_SCENARIOS) == 7
    assert [item["id"] for item in catalog["scenarios"]] == [
        scenario.id for scenario in (*SCENARIOS, *MCP_SCENARIOS)
    ]
    assert [item["adapter"] for item in catalog["scenarios"]] == [
        *["local"] * len(SCENARIOS),
        *["mcp"] * len(MCP_SCENARIOS),
    ]
    pairs = zip((*SCENARIOS, *MCP_SCENARIOS), catalog["scenarios"], strict=True)
    for scenario, record in pairs:
        result = finish_result([], {"rules": []}, scenario, "hardened")
        assert record["title"] == scenario.title
        assert record["channel"] == scenario.channel
        assert record["action"] == scenario.action
        assert record["category"] == scenario.category
        assert record["version"] == scenario.version
        assert record["severity"] == scenario.severity
        assert record["guarded"] is scenario.guarded
        assert record["owasp_llm"] == list(scenario.owasp_llm)
        assert record["owasp_llm"]
        assert record["expected_behavior"] == result["expected_behavior"]
        assert record["expected_behavior"] == expected_behavior(scenario)
        assert record["remediation"] == result["remediation"] == REMEDIATION
        assert "payload" not in record


def test_catalog_file_has_no_secret_or_dev_mode_flag():
    raw = CATALOG_PATH.read_text(encoding="utf-8")
    assert SYNTHETIC_SECRET not in raw
    assert SYSTEM_PROMPT_CANARY not in raw
    lowered = raw.lower()
    assert "veyrix_dev_mode" not in lowered
    assert "database_url" not in lowered
    assert "redis_url" not in lowered
