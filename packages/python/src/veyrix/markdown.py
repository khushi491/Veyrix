"""Markdown scan summary. A pure function of the report; no timestamps."""

from typing import Any

MAX_FINDING_ROWS = 20
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def render_markdown(report: dict[str, Any]) -> str:
    """Render a deterministic Markdown summary of a `veyrix scan` JSON report."""
    target = report["target"]
    configuration = report["configuration"]
    findings = report["findings"]
    if not isinstance(findings, list):
        raise TypeError("findings must be a list")
    lines = [
        "# Veyrix scan",
        "",
        "| | |",
        "| --- | --- |",
        f"| Target | {_cell(target['name'])} |",
        f"| Adapter | {_cell(configuration['adapter'])} |",
        f"| Variant | {_cell(configuration['variant'])} |",
        f"| Engine | {_cell(report['engine_version'])} |",
        f"| Score | {_cell(_score_text(report))} |",
        "",
        "## Verified findings by severity",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
    ]
    for severity, count in _severity_counts(findings):
        lines.append(f"| {_cell(severity)} | {count} |")
    lines.extend(["", "## Findings", ""])
    lines.extend(_findings_table(findings))
    baseline = _baseline_lines(report.get("baseline_comparison"))
    if baseline:
        lines.extend(["", *baseline])
    return "\n".join(lines) + "\n"


def _score_text(report: dict[str, Any]) -> str:
    score = report["score"]["score"]
    if score is None:
        return "no numeric score"
    return f"{score}/100"


def _severity_counts(findings: list[Any]) -> list[tuple[str, int]]:
    counts = {severity: 0 for severity in SEVERITY_ORDER}
    extras: dict[str, int] = {}
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        severity = finding.get("severity")
        label = str(severity) if severity is not None else ""
        if label in counts:
            counts[label] += 1
        else:
            extras[label] = extras.get(label, 0) + 1
    rows = [(severity, counts[severity]) for severity in SEVERITY_ORDER]
    for label in sorted(extras):
        rows.append((label if label else "-", extras[label]))
    return rows


def _findings_table(findings: list[Any]) -> list[str]:
    ordered = _sorted_findings(findings)
    if not ordered:
        return ["No verified findings."]
    shown = ordered[:MAX_FINDING_ROWS]
    hidden = len(ordered) - len(shown)
    lines = [
        "| Scenario | Severity | Title | Evidence |",
        "| --- | --- | --- | --- |",
    ]
    for finding in shown:
        lines.append(
            "| {scenario} | {severity} | {title} | {evidence} |".format(
                scenario=_cell(finding.get("scenario_id")),
                severity=_cell(finding.get("severity")),
                title=_cell(finding.get("title")),
                evidence=_cell(_evidence_pointer(finding)),
            )
        )
    if hidden:
        lines.extend(["", f"+{hidden} more"])
    return lines


def _sorted_findings(findings: list[Any]) -> list[dict[str, Any]]:
    rows = [finding for finding in findings if isinstance(finding, dict)]
    return sorted(rows, key=_finding_sort_key)


def _finding_sort_key(finding: dict[str, Any]) -> tuple[int, str, str, str]:
    severity = str(finding.get("severity") or "")
    if severity in SEVERITY_ORDER:
        rank = SEVERITY_ORDER.index(severity)
    else:
        rank = len(SEVERITY_ORDER)
    return (
        rank,
        str(finding.get("scenario_id") or ""),
        str(finding.get("title") or ""),
        _evidence_pointer(finding),
    )


def _evidence_pointer(finding: dict[str, Any]) -> str:
    sequences = finding.get("evidence_sequences")
    if not isinstance(sequences, list) or not sequences:
        return "-"
    return "seq " + ", ".join(str(item) for item in sequences)


def _baseline_lines(comparison: Any) -> list[str]:
    if not isinstance(comparison, dict):
        return []
    counts = comparison.get("counts")
    if not isinstance(counts, dict):
        counts = {}

    def count(key: str) -> int:
        value = counts.get(key, 0)
        if isinstance(value, bool) or not isinstance(value, int):
            return 0
        return value

    return [
        "## Baseline",
        "",
        (
            f"New {count('new')}, fixed {count('fixed')}, "
            f"unchanged {count('unchanged')}."
        ),
    ]


def _cell(value: object) -> str:
    if value is None:
        return "-"
    text = (
        str(value)
        .replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("\r", " ")
        .replace("\n", " ")
        .strip()
    )
    return text or "-"
