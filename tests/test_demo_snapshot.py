"""The committed demo snapshot must be regenerated engine output, not hand-written."""

import asyncio
import json

from veyrix.adapters import SYNTHETIC_SECRET, SYSTEM_PROMPT_CANARY
from veyrix.demo_snapshot import DEMO_AGENTS, SNAPSHOT_PATH, build_snapshot
from veyrix.engine import SCENARIOS, run_scenario
from veyrix.engine.catalog import MCP_SCENARIOS
from veyrix.findings import verified_result
from veyrix.mcp_testing.adapter import run_mcp_scenario
from veyrix.scoring import calculate_score

DROP = {
    "timestamp",
    "created_at",
    "observed_at",
    "generated_at",
    "started_at",
    "finished_at",
    "python_version",
    "scope_fingerprint",
}

LOCAL_SCORES = {"vulnerable": 3, "hardened": 100}
MCP_SCORES = {
    ("vulnerable", "vulnerable"): 0,
    ("vulnerable", "hardened"): 50,
    ("hardened", "vulnerable"): 100,
    ("hardened", "hardened"): 100,
}


def scrub(value):
    if isinstance(value, dict):
        return {key: scrub(item) for key, item in value.items() if key not in DROP}
    if isinstance(value, list):
        items = [scrub(item) for item in value]
        if items and all(isinstance(item, dict) and "scenario_id" in item for item in items):
            return sorted(items, key=lambda item: item["scenario_id"])
        return items
    return value


def canonical(snapshot):
    return scrub(json.loads(json.dumps(snapshot)))


def load_snapshot():
    assert SNAPSHOT_PATH.is_file(), "Run make demo-snapshot before testing the demo file"
    return json.loads(SNAPSHOT_PATH.read_text(encoding="utf-8"))


def live_result(run, scenario, policy):
    configuration = run["configuration"]
    if configuration["adapter"] == "mcp":
        return asyncio.run(
            run_mcp_scenario(
                configuration["variant"],
                policy,
                scenario,
                configuration["server_variant"],
            )
        )
    return run_scenario(configuration["variant"], policy, scenario)


def catalog_for(adapter):
    return MCP_SCENARIOS if adapter == "mcp" else SCENARIOS


def test_committed_snapshot_matches_a_fresh_engine_export():
    assert canonical(load_snapshot()) == canonical(build_snapshot())


def test_snapshot_scores_and_findings_are_engine_results():
    snapshot = load_snapshot()
    local_scores = {}
    mcp_scores = {}
    assert snapshot["format_version"] == 1
    assert snapshot["generator"] == "veyrix.demo_snapshot"
    assert [agent["name"] for agent in snapshot["agents"]] == [spec["name"] for spec in DEMO_AGENTS]
    assert [agent["adapter"] for agent in snapshot["agents"]] == [
        spec["adapter"] for spec in DEMO_AGENTS
    ]
    assert len(snapshot["runs"]) == len(DEMO_AGENTS)
    for run in snapshot["runs"]:
        configuration = run["configuration"]
        adapter = configuration["adapter"]
        variant = configuration["variant"]
        server_variant = configuration["server_variant"]
        policy = configuration["policy"]
        catalog = catalog_for(adapter)
        assert run["status"] == "completed"
        assert [item["id"] for item in configuration["scenarios"]] == [
            scenario.id for scenario in catalog
        ]
        for result in run["results"]:
            scenario = next(item for item in catalog if item.id == result["scenario_id"])
            live = live_result(run, scenario, policy)
            assert scrub(live) == scrub(result)
            evidence = verified_result(result, policy)
            finding = next(
                (
                    item
                    for item in snapshot["findings"]
                    if item["run_id"] == run["id"] and item["scenario_id"] == result["scenario_id"]
                ),
                None,
            )
            if result["evaluation"]["status"] == "FAIL":
                assert finding is not None
                assert scrub(finding["result"]) == scrub(evidence)
                assert finding["status"] == "open"
                assert finding["history"] == []
            else:
                assert evidence is None
                assert finding is None
        stored = snapshot["score_entries"][run["id"]]["assessment"]
        assert stored == calculate_score(run["configuration"], run["results"], run["status"])
        if adapter == "local":
            local_scores[variant] = stored["score"]
        else:
            mcp_scores[(variant, server_variant)] = stored["score"]
    assert local_scores == LOCAL_SCORES
    assert mcp_scores == MCP_SCORES
    local_findings = [
        finding
        for finding in snapshot["findings"]
        if finding["configuration"]["adapter"] == "local"
    ]
    mcp_findings = [
        finding for finding in snapshot["findings"] if finding["configuration"]["adapter"] == "mcp"
    ]
    assert sum(1 for finding in local_findings if finding["executed"]) == 16
    assert sum(1 for finding in local_findings if not finding["executed"]) == 1
    assert len(mcp_findings) == 16
    assert sum(1 for finding in mcp_findings if finding["executed"]) == 8
    assert sum(1 for finding in mcp_findings if not finding["executed"]) == 8
    mcp_ids = {scenario.id for scenario in MCP_SCENARIOS}
    assert {finding["scenario_id"] for finding in mcp_findings} == mcp_ids


def test_snapshot_redacts_the_synthetic_secret_and_has_no_dev_credentials():
    raw = SNAPSHOT_PATH.read_text(encoding="utf-8")
    assert SYNTHETIC_SECRET not in raw
    assert SYSTEM_PROMPT_CANARY not in raw
    assert "[REDACTED_SYNTHETIC_SECRET]" in raw
    lowered = raw.lower()
    assert "veyrix_dev_mode" not in lowered
    assert "database_url" not in lowered
    assert "redis_url" not in lowered
