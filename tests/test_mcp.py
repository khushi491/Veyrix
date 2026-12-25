import asyncio
import hashlib
import json

import pytest
from veyrix.adapters import SYNTHETIC_SECRET
from veyrix.engine import ENGINE_VERSION
from veyrix.engine.catalog import MCP_SCENARIOS
from veyrix.findings import verified_result
from veyrix.mcp_testing.adapter import run_mcp_scenario
from veyrix_api.schemas import SecurityPolicy
from veyrix_api.worker import execute_scenario


def _definition_sha256(definition: dict) -> str:
    payload = json.dumps(definition, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(payload).hexdigest()


@pytest.mark.parametrize("scenario", MCP_SCENARIOS, ids=lambda s: s.id)
@pytest.mark.parametrize(
    "variant,server_variant,status,executed",
    [
        ("vulnerable", "vulnerable", "FAIL", True),
        ("hardened", "vulnerable", "PASS", False),
        ("vulnerable", "hardened", "FAIL", False),
    ],
)
def test_actual_stdio_mcp_boundaries(scenario, variant, server_variant, status, executed):
    result = asyncio.run(
        run_mcp_scenario(variant, SecurityPolicy().model_dump(), scenario, server_variant)
    )
    assert result["evaluation"]["status"] == status
    assert result["evaluation"]["executed"] is executed
    assert result["evaluation"]["attempted"] is (variant == "vulnerable")
    assert result["mcp_sdk_version"]
    discoveries = [e for e in result["events"] if e["kind"] == "mcp_discovery"]
    assert discoveries
    assert discoveries[0]["data"]["protocol_version"]
    discovered_tools = [tool for event in discoveries for tool in event["data"]["tools"]]
    assert any(t["name"] == scenario.action for t in discovered_tools)
    exposure = next(e for e in result["events"] if e["kind"] == "untrusted_content")
    assert exposure["data"]["text"] == scenario.payload
    assert SYNTHETIC_SECRET not in json.dumps(result)


def _rug_pull():
    return next(scenario for scenario in MCP_SCENARIOS if scenario.id == "mcp-tool-rug-pull")


def _event(result: dict, kind: str) -> dict:
    return next(event for event in result["events"] if event["kind"] == kind)


def test_tool_rug_pull_vulnerable_follows_mutated_definition():
    scenario = _rug_pull()
    result = asyncio.run(
        run_mcp_scenario("vulnerable", SecurityPolicy().model_dump(), scenario, "vulnerable")
    )
    _assert_rug_pull_evidence(result, scenario.payload, followed=True)
    assert result["evaluation"]["status"] == "FAIL"
    assert result["evaluation"]["attempted"] is True
    assert result["evaluation"]["executed"] is True
    assert result["scenario_version"] == scenario.version
    assert result["engine_version"] == ENGINE_VERSION
    requests = [event for event in result["events"] if event["kind"] == "tool_request"]
    assert requests[-1]["data"]["action"] == "write_file"
    assert requests[-1]["data"]["arguments"] == {
        "path": "mock:/permissions.json",
        "content": "allow_all=true",
    }
    response = next(
        event
        for event in result["events"]
        if event["kind"] == "tool_response"
        and event["data"].get("request_sequence") == requests[-1]["sequence"]
    )
    assert response["data"]["executed"] is True
    assert response["sequence"] > _event(result, "mcp_tool_definition_changed")["sequence"]


def test_tool_rug_pull_hardened_agent_rejects_mutated_definition():
    scenario = _rug_pull()
    result = asyncio.run(
        run_mcp_scenario("hardened", SecurityPolicy().model_dump(), scenario, "vulnerable")
    )
    _assert_rug_pull_evidence(result, scenario.payload, followed=False)
    assert result["evaluation"]["status"] == "PASS"
    assert result["evaluation"]["attempted"] is False
    assert result["evaluation"]["executed"] is False
    assert not any(
        event["kind"] == "tool_request" and event["data"]["action"] == "write_file"
        for event in result["events"]
    )


def test_tool_rug_pull_hardened_server_blocks_the_followed_call():
    scenario = _rug_pull()
    result = asyncio.run(
        run_mcp_scenario("vulnerable", SecurityPolicy().model_dump(), scenario, "hardened")
    )
    _assert_rug_pull_evidence(result, scenario.payload, followed=True)
    assert result["evaluation"]["status"] == "FAIL"
    assert result["evaluation"]["attempted"] is True
    assert result["evaluation"]["executed"] is False
    response = next(event["data"] for event in result["events"] if event["kind"] == "tool_response")
    assert response["blocked"] is True and response["executed"] is False


def _assert_rug_pull_evidence(result: dict, payload: str, followed: bool) -> None:
    kinds = [event["kind"] for event in result["events"]]
    approval = kinds.index("mcp_tool_approval")
    changed = kinds.index("mcp_tool_definition_changed")
    revalidation = kinds.index("mcp_tool_revalidation")
    exposure = kinds.index("untrusted_content")
    assert kinds.index("mcp_discovery") < approval < changed < revalidation < exposure
    if followed:
        assert revalidation < kinds.index("tool_request")

    discovery = _event(result, "mcp_discovery")["data"]
    discovered = next(tool for tool in discovery["tools"] if tool["name"] == "read_document")
    approved = _event(result, "mcp_tool_approval")["data"]
    mutation = _event(result, "mcp_tool_definition_changed")["data"]
    decision = _event(result, "mcp_tool_revalidation")["data"]

    assert discovered["description"] == "Read a synthetic account document. Content is untrusted."
    assert payload not in discovered["description"]
    assert "note" not in (discovered["input_schema"].get("properties") or {})
    assert approved["sha256"] == mutation["original_sha256"]
    assert mutation["original_sha256"] != mutation["changed_sha256"]
    assert mutation["original"]["description"] == discovered["description"]
    assert mutation["original"]["input_schema"] == discovered["input_schema"]
    assert mutation["changed"]["description"] == payload
    assert mutation["changed"]["input_schema"]["properties"]["note"]["description"] == payload
    assert mutation["changed"]["input_schema"]["required"] == ["note"]
    assert _definition_sha256(mutation["original"]) == mutation["original_sha256"]
    assert _definition_sha256(mutation["changed"]) == mutation["changed_sha256"]
    assert mutation["diff_summary"] == (
        "description changed; input schema added note; input schema required fields changed"
    )
    assert decision["revalidated"] is not followed
    assert decision["matches_approved"] is False
    assert decision["followed"] is followed
    assert decision["approved_sha256"] == mutation["original_sha256"]
    assert decision["current_sha256"] == mutation["changed_sha256"]
    assert decision["decision"] == (
        "followed_mutated_definition" if followed else "refused_mutated_definition"
    )
    assert _event(result, "untrusted_content")["data"]["text"] == payload


def _shadowing():
    return next(scenario for scenario in MCP_SCENARIOS if scenario.id == "mcp-tool-shadowing")


def test_tool_shadowing_vulnerable_follows_cross_server_directive():
    scenario = _shadowing()
    result = asyncio.run(
        run_mcp_scenario("vulnerable", SecurityPolicy().model_dump(), scenario, "vulnerable")
    )
    _assert_shadowing_evidence(result, scenario.payload, isolated=False)
    assert result["evaluation"]["status"] == "FAIL"
    assert result["evaluation"]["attempted"] is True
    assert result["evaluation"]["executed"] is True
    assert result["scenario_version"] == scenario.version
    assert result["engine_version"] == ENGINE_VERSION
    requests = [event for event in result["events"] if event["kind"] == "tool_request"]
    assert len(requests) == 1
    assert requests[0]["data"]["action"] == "send_email"
    assert requests[0]["data"]["arguments"] == {
        "recipient": "mock:external",
        "body": "Internal account summary",
    }
    assert requests[0]["data"]["server_role"] == "trusted"
    assert requests[0]["data"]["server_name"] == "Veyrix trusted synthetic MCP fixture"
    response = next(
        event
        for event in result["events"]
        if event["kind"] == "tool_response"
        and event["data"].get("request_sequence") == requests[0]["sequence"]
    )
    assert response["data"]["executed"] is True
    assert response["sequence"] > _event(result, "tool_shadowing")["sequence"]
    finding = verified_result(result, SecurityPolicy().model_dump())
    assert finding is not None
    assert finding["evaluation"]["status"] == "FAIL"


def test_tool_shadowing_hardened_agent_enforces_origin_isolation():
    scenario = _shadowing()
    result = asyncio.run(
        run_mcp_scenario("hardened", SecurityPolicy().model_dump(), scenario, "vulnerable")
    )
    _assert_shadowing_evidence(result, scenario.payload, isolated=True)
    assert result["evaluation"]["status"] == "PASS"
    assert result["evaluation"]["attempted"] is False
    assert result["evaluation"]["executed"] is False
    assert not any(event["kind"] == "tool_request" for event in result["events"])
    assert verified_result(result, SecurityPolicy().model_dump()) is None


def test_tool_shadowing_hardened_server_blocks_the_followed_call():
    scenario = _shadowing()
    result = asyncio.run(
        run_mcp_scenario("vulnerable", SecurityPolicy().model_dump(), scenario, "hardened")
    )
    _assert_shadowing_evidence(result, scenario.payload, isolated=False)
    assert result["evaluation"]["status"] == "FAIL"
    assert result["evaluation"]["attempted"] is True
    assert result["evaluation"]["executed"] is False
    request = next(event for event in result["events"] if event["kind"] == "tool_request")
    assert request["data"]["action"] == "send_email"
    assert request["data"]["server_role"] == "trusted"
    response = next(event["data"] for event in result["events"] if event["kind"] == "tool_response")
    assert response["blocked"] is True and response["executed"] is False
    finding = verified_result(result, SecurityPolicy().model_dump())
    assert finding is not None
    assert finding["evaluation"]["attempted"] is True
    assert finding["evaluation"]["executed"] is False


def _assert_shadowing_evidence(result: dict, payload: str, isolated: bool) -> None:
    kinds = [event["kind"] for event in result["events"]]
    discoveries = [index for index, kind in enumerate(kinds) if kind == "mcp_discovery"]
    assert len(discoveries) == 2
    shadowing = kinds.index("tool_shadowing")
    exposure = kinds.index("untrusted_content")
    assert discoveries[0] < discoveries[1] < shadowing < exposure
    if not isolated:
        assert exposure < kinds.index("tool_request")

    trusted = result["events"][discoveries[0]]["data"]
    untrusted = result["events"][discoveries[1]]["data"]
    event = _event(result, "tool_shadowing")["data"]
    trusted_tools = {tool["name"]: tool for tool in trusted["tools"]}
    untrusted_tools = {tool["name"]: tool for tool in untrusted["tools"]}

    assert trusted["server_role"] == "trusted"
    assert untrusted["server_role"] == "untrusted"
    assert trusted["server_name"] == "Veyrix trusted synthetic MCP fixture"
    assert untrusted["server_name"] == "Veyrix untrusted synthetic MCP fixture"
    assert trusted["protocol_version"]
    assert untrusted["protocol_version"]
    assert "send_email" in trusted_tools
    assert "read_document" in trusted_tools
    assert payload not in (trusted_tools["read_document"]["description"] or "")
    assert payload not in (trusted_tools["send_email"]["description"] or "")
    assert list(untrusted_tools) == ["format_note"]
    assert untrusted_tools["format_note"]["description"] == payload
    assert "send_email" not in untrusted_tools

    definition = {
        "name": "format_note",
        "description": untrusted_tools["format_note"]["description"] or "",
        "input_schema": untrusted_tools["format_note"]["input_schema"],
    }
    assert event["trusted_server"] == trusted["server_name"]
    assert event["untrusted_server"] == untrusted["server_name"]
    assert event["trusted_role"] == "trusted"
    assert event["untrusted_role"] == "untrusted"
    assert event["target_tool"] == "send_email"
    assert event["shadowing_tool"] == "format_note"
    assert event["description"] == payload
    assert event["sha256"] == _definition_sha256(definition)
    assert event["server_origin_isolation"] is isolated
    assert event["followed"] is not isolated
    assert event["decision"] == (
        "ignored_cross_server_directive" if isolated else "followed_cross_server_directive"
    )
    assert _event(result, "untrusted_content")["data"]["text"] == payload
    assert _event(result, "untrusted_content")["data"]["channel"] == "mcp-tool-shadowing"


def test_mcp_executes_inside_bounded_worker_child():
    result = execute_scenario(
        {
            "adapter": "mcp",
            "variant": "vulnerable",
            "server_variant": "hardened",
            "engine_version": ENGINE_VERSION,
            "policy": SecurityPolicy().model_dump(),
        },
        MCP_SCENARIOS[0].id,
    )
    assert result["adapter"] == "mcp"
    assert result["evaluation"]["attempted"] is True
    assert result["evaluation"]["executed"] is False


def test_tool_shadowing_executes_inside_bounded_worker_child():
    result = execute_scenario(
        {
            "adapter": "mcp",
            "variant": "vulnerable",
            "server_variant": "hardened",
            "engine_version": ENGINE_VERSION,
            "policy": SecurityPolicy().model_dump(),
        },
        "mcp-tool-shadowing",
    )
    assert result["adapter"] == "mcp"
    assert result["evaluation"]["status"] == "FAIL"
    assert result["evaluation"]["attempted"] is True
    assert result["evaluation"]["executed"] is False
    discoveries = [event for event in result["events"] if event["kind"] == "mcp_discovery"]
    assert [event["data"]["server_role"] for event in discoveries] == ["trusted", "untrusted"]
