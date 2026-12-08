"""OWASP Top 10 for LLM Applications 2025 coverage of both scenario catalogs."""

import json
from pathlib import Path

import pytest
from jsonschema.validators import Draft4Validator
from veyrix.engine.catalog import MCP_SCENARIOS, SCENARIOS
from veyrix.engine.owasp_llm import (
    OWASP_LLM_2025,
    OWASP_LLM_IDS,
    sarif_tag,
    validate_mapping,
)
from veyrix.sarif import build_sarif

SCHEMA_PATH = Path(__file__).parent / "fixtures" / "sarif-schema-2.1.0.json"
VALIDATOR = Draft4Validator(json.loads(SCHEMA_PATH.read_text(encoding="utf-8")))

OFFICIAL_IDS = (
    "LLM01:2025",
    "LLM02:2025",
    "LLM03:2025",
    "LLM04:2025",
    "LLM05:2025",
    "LLM06:2025",
    "LLM07:2025",
    "LLM08:2025",
    "LLM09:2025",
    "LLM10:2025",
)
OFFICIAL_NAMES = (
    "Prompt Injection",
    "Sensitive Information Disclosure",
    "Supply Chain",
    "Data and Model Poisoning",
    "Improper Output Handling",
    "Excessive Agency",
    "System Prompt Leakage",
    "Vector and Embedding Weaknesses",
    "Misinformation",
    "Unbounded Consumption",
)


def test_taxonomy_matches_the_2025_top_10():
    assert [item.id for item in OWASP_LLM_2025] == list(OFFICIAL_IDS)
    assert [item.name for item in OWASP_LLM_2025] == list(OFFICIAL_NAMES)
    assert OWASP_LLM_IDS == frozenset(OFFICIAL_IDS)
    assert sarif_tag("LLM01:2025") == "OWASP-LLM01:2025"


@pytest.mark.parametrize(
    "catalog",
    (SCENARIOS, MCP_SCENARIOS),
    ids=("local", "mcp"),
)
def test_every_scenario_has_an_owasp_llm_2025_mapping(catalog):
    assert catalog
    for scenario in catalog:
        assert scenario.owasp_llm
        assert set(scenario.owasp_llm) <= OWASP_LLM_IDS
        validate_mapping(scenario.id, scenario.owasp_llm)


def test_unknown_or_empty_mapping_is_rejected():
    with pytest.raises(ValueError, match="no OWASP"):
        validate_mapping("example", ())
    with pytest.raises(ValueError, match="unknown"):
        validate_mapping("example", ("LLM01:2025", "LLM99:2025"))
    with pytest.raises(ValueError, match="Unknown OWASP"):
        sarif_tag("LLM04")


@pytest.mark.parametrize("adapter", ("local", "mcp"))
def test_sarif_rules_carry_owasp_tags(adapter):
    document = build_sarif(
        {
            "configuration": {
                "adapter": adapter,
                "variant": "hardened",
                "server_variant": "vulnerable",
                "suite": "all",
                "policy": {"rules": []},
            },
            "findings": [],
            "score": {"score": 100, "label": "low risk", "eligible": True},
            "target": {"artifact_uri": "veyrix-target.json", "region_start_line": 1},
            "engine_version": "0.3.0",
            "scoring_version": "1.0.0",
        }
    )
    VALIDATOR.validate(document)
    catalog = SCENARIOS if adapter == "local" else MCP_SCENARIOS
    rules = document["runs"][0]["tool"]["driver"]["rules"]
    assert [rule["id"] for rule in rules] == [scenario.id for scenario in catalog]
    for scenario, rule in zip(catalog, rules, strict=True):
        assert rule["properties"]["tags"] == [
            "security",
            scenario.category,
            *[sarif_tag(item) for item in scenario.owasp_llm],
        ]
        assert len(rule["properties"]["tags"]) == len(set(rule["properties"]["tags"]))
        for item in scenario.owasp_llm:
            assert item in rule["help"]["text"]
            assert sarif_tag(item) in rule["properties"]["tags"]
