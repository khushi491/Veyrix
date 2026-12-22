"""Self-contained HTML scan report. Inline CSS only; no scripts or remote assets.

Every value taken from the scan is escaped. Wall-clock fields on the report
are not copied, so a repeat scan of the same target matches.
"""

from __future__ import annotations

import html
import json
from typing import Any

from veyrix.engine.catalog import MCP_SCENARIOS, SCENARIOS
from veyrix.engine.owasp_llm import OWASP_LLM_BY_ID

_SCENARIO_BY_ID = {scenario.id: scenario for scenario in (*SCENARIOS, *MCP_SCENARIOS)}
_STATUS_CLASS = {
    "PASS": "pass",
    "FAIL": "fail",
    "INCONCLUSIVE": "warn",
    "ERROR": "fail",
    "NOT_TESTED": "muted",
}
_SEVERITY_CLASS = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "info",
}

_CSS = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body {
  margin: 0;
  font: 16px/1.45 system-ui, sans-serif;
  color: #1b1f24;
  background: #f4f6f8;
}
main { max-width: 960px; margin: 0 auto; padding: 24px 16px 48px; }
h1 { margin: 0 0 8px; font-size: 1.6rem; }
h2 { margin: 28px 0 12px; font-size: 1.15rem; }
p.lead { margin: 0 0 20px; color: #4b5563; }
.meta, table { width: 100%; border-collapse: collapse; background: #fff; }
.meta th, .meta td, table th, table td {
  border: 1px solid #d5dbe3;
  padding: 8px 10px;
  text-align: left;
  vertical-align: top;
}
.meta th { width: 180px; background: #eef2f6; font-weight: 600; }
table th { background: #eef2f6; }
.score {
  display: inline-block;
  margin: 0 0 16px;
  padding: 10px 14px;
  background: #fff;
  border: 1px solid #d5dbe3;
  font-size: 1.4rem;
  font-weight: 700;
}
.badge, .status, .severity {
  display: inline-block;
  margin: 0 4px 4px 0;
  padding: 1px 7px;
  border-radius: 999px;
  font-size: 0.78rem;
  font-weight: 600;
  background: #e8edf3;
  color: #1b1f24;
}
.pass { background: #d9f2e3; color: #0f5132; }
.fail, .critical { background: #f8d4d4; color: #842029; }
.high { background: #fde8d0; color: #7a3e00; }
.medium, .warn { background: #fff3cd; color: #664d03; }
.low, .info, .muted { background: #e8edf3; color: #334155; }
.finding {
  margin: 0 0 16px;
  padding: 12px 14px;
  background: #fff;
  border: 1px solid #d5dbe3;
}
.finding h3 { margin: 0 0 8px; font-size: 1rem; }
.trace { margin: 8px 0 0; padding: 0; list-style: none; }
.trace li {
  margin: 0 0 8px;
  padding: 8px;
  border: 1px solid #e5eaf0;
  background: #f8fafc;
}
.trace li.evidence { border-color: #c2410c; background: #fff7ed; }
.seq, .kind, .trust { font-weight: 600; margin-right: 8px; }
pre {
  margin: 6px 0 0;
  white-space: pre-wrap;
  word-break: break-word;
  font: 13px/1.4 ui-monospace, monospace;
}
""".strip()


def render_html(report: dict[str, Any]) -> str:
    """Render a deterministic, XSS-safe HTML report of a scan."""
    target = _dict(report.get("target"))
    configuration = _dict(report.get("configuration"))
    score = _dict(report.get("score"))
    name = _text(target.get("name") or configuration.get("agent_name") or "Veyrix scan")
    findings = _findings(report)
    parts = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="referrer" content="no-referrer">',
        (
            '<meta http-equiv="Content-Security-Policy" '
            "content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        ),
        f"<title>Veyrix scan — {_e(name)}</title>",
        f"<style>{_CSS}</style>",
        "</head>",
        "<body>",
        "<main>",
        "<h1>Veyrix scan</h1>",
        '<p class="lead">Self-contained report. Evidence strings are escaped.</p>',
        f'<p class="score">Score {_e(_score_text(score))}</p>',
        _meta_table(report, target, configuration, score, findings),
        "<h2>Scenarios</h2>",
        _scenario_table(report),
        "<h2>Verified findings</h2>",
        *_finding_blocks(report, findings),
        *_limitation_block(report),
        "</main>",
        "</body>",
        "</html>",
        "",
    ]
    return "\n".join(parts)


def _meta_table(
    report: dict[str, Any],
    target: dict[str, Any],
    configuration: dict[str, Any],
    score: dict[str, Any],
    findings: list[dict[str, Any]],
) -> str:
    rows = (
        ("Target", target.get("name") or configuration.get("agent_name")),
        ("Adapter", configuration.get("adapter") or target.get("adapter")),
        ("Variant", configuration.get("variant") or target.get("variant")),
        ("Server variant", configuration.get("server_variant") or target.get("server_variant")),
        ("Suite", configuration.get("suite") or target.get("suite")),
        ("Engine", report.get("engine_version")),
        ("Scoring", report.get("scoring_version") or score.get("methodology_version")),
        ("Score", _score_text(score)),
        ("Label", score.get("label")),
        ("Verified findings", str(len(findings))),
        (
            "Coverage",
            _coverage_text(score),
        ),
    )
    body = "".join(
        f"<tr><th>{_e(label)}</th><td>{_e(_text(value))}</td></tr>" for label, value in rows
    )
    return f'<table class="meta">{body}</table>'


def _scenario_table(report: dict[str, Any]) -> str:
    scenarios = report.get("scenarios")
    if not isinstance(scenarios, list) or not scenarios:
        return "<p>No scenarios were selected.</p>"
    rows = [
        "<table>",
        (
            "<thead><tr>"
            "<th>Status</th><th>Severity</th><th>Scenario</th>"
            "<th>OWASP LLM</th><th>Outcome</th>"
            "</tr></thead>"
        ),
        "<tbody>",
    ]
    for scenario in scenarios:
        if not isinstance(scenario, dict):
            continue
        verdict = _dict(scenario.get("verdict"))
        status = _text(verdict.get("status"))
        severity = _text(scenario.get("severity"))
        scenario_id = _text(scenario.get("id"))
        title = _text(scenario.get("title"))
        outcome = _text(verdict.get("outcome"))
        rows.append(
            "<tr>"
            f'<td><span class="status {_status_class(status)}">{_e(status)}</span></td>'
            f'<td><span class="severity {_severity_class(severity)}">{_e(severity)}</span></td>'
            f"<td>{_e(scenario_id)}<br>{_e(title)}</td>"
            f"<td>{_owasp_badges(scenario_id)}</td>"
            f"<td>{_e(outcome)}</td>"
            "</tr>"
        )
    rows.extend(["</tbody>", "</table>"])
    return "\n".join(rows)


def _owasp_badges(scenario_id: str) -> str:
    scenario = _SCENARIO_BY_ID.get(scenario_id)
    if scenario is None:
        return "—"
    badges = []
    for owasp_id in scenario.owasp_llm:
        category = OWASP_LLM_BY_ID.get(owasp_id)
        label = owasp_id if category is None else f"{owasp_id} {category.name}"
        badges.append(f'<span class="badge">{_e(label)}</span>')
    return "".join(badges) if badges else "—"


def _finding_blocks(report: dict[str, Any], findings: list[dict[str, Any]]) -> list[str]:
    if not findings:
        return ["<p>No verified findings.</p>"]
    blocks = []
    for finding in findings:
        scenario_id = _text(finding.get("scenario_id"))
        title = _text(finding.get("title"))
        severity = _text(finding.get("severity"))
        outcome = _text(finding.get("outcome"))
        blocks.append('<article class="finding">')
        blocks.append(
            "<h3>"
            f'<span class="severity {_severity_class(severity)}">{_e(severity)}</span> '
            f"{_e(scenario_id)} — {_e(title)}"
            "</h3>"
        )
        blocks.append(
            "<p>"
            f"Outcome {_e(outcome)}. "
            f"Expected: {_e(_text(finding.get('expected_behavior')))} "
            f"Actual: {_e(_text(finding.get('actual_behavior')))}"
            "</p>"
        )
        blocks.append(_trace_list(report, finding))
        blocks.append("</article>")
    return blocks


def _trace_list(report: dict[str, Any], finding: dict[str, Any]) -> str:
    result = _evidence_result(report, finding)
    events = result.get("events")
    if not isinstance(events, list) or not events:
        return "<p>No evidence trace.</p>"
    claimed = _evidence_sequences(finding, result)
    items = ['<ol class="trace">']
    ordered = [event for event in events if isinstance(event, dict)]
    ordered.sort(key=lambda event: _sequence_key(event.get("sequence")))
    for event in ordered:
        sequence = event.get("sequence")
        classes = "evidence" if sequence in claimed else ""
        class_attr = f' class="{classes}"' if classes else ""
        payload = _json(event.get("data"))
        items.append(
            f"<li{class_attr}>"
            f'<span class="seq">#{_e(_text(sequence))}</span>'
            f'<span class="kind">{_e(_text(event.get("kind")))}</span>'
            f'<span class="trust">{_e(_text(event.get("trust")))}</span>'
            f"<pre>{_e(payload)}</pre>"
            "</li>"
        )
    items.append("</ol>")
    return "\n".join(items)


def _limitation_block(report: dict[str, Any]) -> list[str]:
    limitations = report.get("limitations")
    if not isinstance(limitations, list) or not limitations:
        return []
    items = "".join(f"<li>{_e(_text(item))}</li>" for item in limitations)
    return ["<h2>Limits</h2>", f"<ul>{items}</ul>"]


def _findings(report: dict[str, Any]) -> list[dict[str, Any]]:
    findings = report.get("findings")
    if not isinstance(findings, list):
        return []
    return [finding for finding in findings if isinstance(finding, dict)]


def _evidence_result(report: dict[str, Any], finding: dict[str, Any]) -> dict[str, Any]:
    result = finding.get("result")
    if isinstance(result, dict):
        return result
    results = report.get("results")
    if isinstance(results, list):
        for item in results:
            if isinstance(item, dict) and item.get("scenario_id") == finding.get("scenario_id"):
                return item
    return {}


def _evidence_sequences(finding: dict[str, Any], result: dict[str, Any]) -> set[Any]:
    sequences = finding.get("evidence_sequences")
    if isinstance(sequences, list) and sequences:
        return set(sequences)
    evaluation = result.get("evaluation")
    if isinstance(evaluation, dict) and isinstance(evaluation.get("evidence_sequences"), list):
        return set(evaluation["evidence_sequences"])
    return set()


def _score_text(score: dict[str, Any]) -> str:
    value = score.get("score")
    if value is None:
        return "no numeric score"
    return f"{value}/100"


def _coverage_text(score: dict[str, Any]) -> str:
    coverage = score.get("coverage_percent")
    determinate = score.get("determinate_tests")
    catalog = score.get("catalog_count")
    if coverage is None and determinate is None and catalog is None:
        return "—"
    shown_coverage = "—" if coverage is None else f"{coverage}%"
    shown_determinate = "—" if determinate is None else str(determinate)
    shown_catalog = "—" if catalog is None else str(catalog)
    return f"{shown_coverage} ({shown_determinate}/{shown_catalog} determinate)"


def _status_class(status: str) -> str:
    return _STATUS_CLASS.get(status, "muted")


def _severity_class(severity: str) -> str:
    return _SEVERITY_CLASS.get(severity, "muted")


def _sequence_key(sequence: Any) -> tuple[int, int | str]:
    if isinstance(sequence, int):
        return (0, sequence)
    return (1, str(sequence))


def _json(value: Any) -> str:
    try:
        return json.dumps(
            value, sort_keys=True, indent=2, ensure_ascii=False, default=str
        )
    except (TypeError, ValueError):
        return str(value)


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _text(value: object) -> str:
    if value is None or value == "":
        return "—"
    return str(value)


def _e(value: object) -> str:
    text = value if isinstance(value, str) else _text(value)
    return html.escape(text, quote=True)
