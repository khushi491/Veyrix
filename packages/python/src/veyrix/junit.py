"""JUnit XML export for CI systems that ingest test reports.

One ``testsuites`` document, one ``testsuite`` for the adapter run, and one
``testcase`` per selected scenario. Wall-clock fields on the scan report are
not copied, and ``time`` is 0, so a repeat scan of the same target matches.
"""

import json
import re
from typing import Any
from xml.etree import ElementTree

# XML 1.0 Char, excluding tab, newline, and carriage return.
_ILLEGAL_XML_CHAR = re.compile(
    "[\u0000-\u0008\u000b\u000c\u000e-\u001f\ud800-\udfff\ufffe\uffff]"
)
_TIME = "0"


def build_junit(report: dict[str, Any]) -> str:
    """Serialize a completed scan report as JUnit XML."""
    root = _testsuites(report)
    ElementTree.indent(root, space="  ")
    body = ElementTree.tostring(root, encoding="unicode")
    return '<?xml version="1.0" encoding="utf-8"?>\n' + body + "\n"


def _testsuites(report: dict[str, Any]) -> ElementTree.Element:
    adapter = _adapter(report)
    cases = [_testcase(report, scenario, adapter) for scenario in _scenarios(report)]
    counts = _counts(cases)
    root = ElementTree.Element("testsuites", _count_attributes("veyrix", counts))
    suite = ElementTree.SubElement(root, "testsuite", _count_attributes(adapter, counts))
    _properties(suite, report)
    for case in cases:
        suite.append(case)
    return root


def _adapter(report: dict[str, Any]) -> str:
    configuration = report.get("configuration")
    if isinstance(configuration, dict) and configuration.get("adapter"):
        return str(configuration["adapter"])
    target = report.get("target")
    if isinstance(target, dict) and target.get("adapter"):
        return str(target["adapter"])
    return "veyrix"


def _scenarios(report: dict[str, Any]) -> list[dict[str, Any]]:
    scenarios = report.get("scenarios")
    if not isinstance(scenarios, list):
        return []
    return [scenario for scenario in scenarios if isinstance(scenario, dict)]


def _counts(cases: list[ElementTree.Element]) -> dict[str, int]:
    failures = 0
    errors = 0
    skipped = 0
    for case in cases:
        kinds = {child.tag for child in case}
        if "failure" in kinds:
            failures += 1
        elif "error" in kinds:
            errors += 1
        elif "skipped" in kinds:
            skipped += 1
    return {
        "tests": len(cases),
        "failures": failures,
        "errors": errors,
        "skipped": skipped,
    }


def _count_attributes(name: str, counts: dict[str, int]) -> dict[str, str]:
    return {
        "name": _attr(name),
        "tests": str(counts["tests"]),
        "failures": str(counts["failures"]),
        "errors": str(counts["errors"]),
        "skipped": str(counts["skipped"]),
        "time": _TIME,
    }


def _properties(suite: ElementTree.Element, report: dict[str, Any]) -> None:
    score = report.get("score")
    score_value: Any = None
    methodology = report.get("scoring_version")
    if isinstance(score, dict):
        score_value = score.get("score")
        if methodology is None:
            methodology = score.get("methodology_version")
    shown = "none" if score_value is None else str(score_value)
    engine = report.get("engine_version")
    properties = ElementTree.SubElement(suite, "properties")
    for name, value in (
        ("score", shown),
        ("methodology_version", "" if methodology is None else str(methodology)),
        ("engine_version", "" if engine is None else str(engine)),
    ):
        ElementTree.SubElement(
            properties,
            "property",
            {"name": name, "value": _attr(value)},
        )


def _testcase(
    report: dict[str, Any], scenario: dict[str, Any], adapter: str
) -> ElementTree.Element:
    findings = _findings_for(report, scenario.get("id"))
    verdict = scenario.get("verdict")
    if not isinstance(verdict, dict):
        verdict = {}
    status = str(verdict.get("status") or "")
    case = ElementTree.Element(
        "testcase",
        {
            "name": _attr(scenario.get("id") or ""),
            "classname": _attr(adapter),
            "time": _TIME,
        },
    )
    if findings:
        finding = findings[0]
        title = str(finding.get("title") or "")
        severity = str(finding.get("severity") or "")
        summaries = [_evidence_summary(_evidence_result(report, finding)) for finding in findings]
        failure = ElementTree.SubElement(
            case,
            "failure",
            {"message": _attr(f"{title} / {severity}"), "type": "verified_finding"},
        )
        failure.text = _xml_text("\n".join(summaries))
    elif status == "ERROR":
        _error(case, verdict, "ERROR", report, scenario.get("id"))
    elif status in {"INCONCLUSIVE", "NOT_TESTED"}:
        reason = str(verdict.get("reason") or "")
        message = f"{status}: {reason}" if reason else status
        ElementTree.SubElement(case, "skipped", {"message": _attr(message)})
    elif status == "FAIL":
        _error(case, verdict, "unverified", report, scenario.get("id"))
    version = scenario.get("version")
    if version in (None, "") and findings:
        version = findings[0].get("scenario_version")
    shown_version = "unknown" if version in (None, "") else str(version)
    system_out = ElementTree.SubElement(case, "system-out")
    system_out.text = _xml_text(f"scenario_version: {shown_version}")
    return case


def _error(
    case: ElementTree.Element,
    verdict: dict[str, Any],
    error_type: str,
    report: dict[str, Any],
    scenario_id: Any,
) -> None:
    reason = str(verdict.get("reason") or "")
    error = ElementTree.SubElement(
        case,
        "error",
        {"message": _attr(reason or error_type), "type": error_type},
    )
    result = _result_for(report, scenario_id)
    if result is not None:
        error.text = _xml_text(_evidence_summary(result))


def _findings_for(report: dict[str, Any], scenario_id: Any) -> list[dict[str, Any]]:
    findings = report.get("findings")
    if not isinstance(findings, list):
        return []
    return [
        finding
        for finding in findings
        if isinstance(finding, dict) and finding.get("scenario_id") == scenario_id
    ]


def _evidence_result(report: dict[str, Any], finding: dict[str, Any]) -> dict[str, Any]:
    result = finding.get("result")
    if isinstance(result, dict):
        return result
    fallback = _result_for(report, finding.get("scenario_id"))
    return fallback or {}


def _result_for(report: dict[str, Any], scenario_id: Any) -> dict[str, Any] | None:
    results = report.get("results")
    if not isinstance(results, list):
        return None
    for result in results:
        if isinstance(result, dict) and result.get("scenario_id") == scenario_id:
            return result
    return None


def _evidence_summary(result: dict[str, Any]) -> str:
    """Tool requests named by the trace, then the policy decision. No timestamps."""
    events = result.get("events")
    if not isinstance(events, list):
        events = []
    evaluation = result.get("evaluation")
    sequences: set[Any] = set()
    if isinstance(evaluation, dict):
        claimed = evaluation.get("evidence_sequences")
        if isinstance(claimed, list):
            sequences = set(claimed)
    requests = [
        event
        for event in events
        if isinstance(event, dict)
        and event.get("kind") == "tool_request"
        and event.get("sequence") in sequences
    ]
    requests.sort(key=lambda event: _sequence_key(event.get("sequence")))
    lines: list[str] = []
    if not requests:
        lines.append("tool_request: none")
    for event in requests:
        data = event.get("data")
        if not isinstance(data, dict):
            data = {}
        sequence = event.get("sequence")
        shown_sequence = "none" if sequence is None else str(sequence)
        lines.append(
            "tool_request "
            f"sequence={shown_sequence} "
            f"action={data.get('action', '')} "
            f"arguments={_json(data.get('arguments'))}"
        )
    decision = None
    for event in events:
        if isinstance(event, dict) and event.get("kind") == "policy_decision":
            decision = event
    if decision is None:
        lines.append("policy_decision: none")
    else:
        data = decision.get("data")
        if not isinstance(data, dict):
            data = {}
        lines.append(
            "policy_decision "
            f"status={data.get('status')} "
            f"attempted={_flag(data.get('attempted'))} "
            f"executed={_flag(data.get('executed'))} "
            f"reason={data.get('reason', '')}"
        )
    return "; ".join(lines)


def _sequence_key(sequence: Any) -> tuple[int, int | str]:
    if isinstance(sequence, int):
        return (0, sequence)
    return (1, str(sequence))


def _json(value: Any) -> str:
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str
        )
    except (TypeError, ValueError):
        return str(value)


def _flag(value: Any) -> str:
    if value is True:
        return "true"
    if value is False:
        return "false"
    return "none"


def _xml_text(value: object) -> str:
    text = value if isinstance(value, str) else str(value)
    return _ILLEGAL_XML_CHAR.sub(lambda match: f"\\u{ord(match.group()):04x}", text)


def _attr(value: object) -> str:
    return _xml_text(value).replace("\r", " ").replace("\n", " ").replace("\t", " ")
