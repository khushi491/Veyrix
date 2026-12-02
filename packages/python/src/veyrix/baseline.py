"""Compare a scan with a previous JSON report. Matching ignores timestamps and run ids."""

import json
from collections import Counter
from pathlib import Path
from typing import Any

from veyrix.scoring import digest


def finding_fingerprint(
    scenario_id: str, scenario_version: str, category: str, action: str
) -> str:
    """Stable id for one verified finding. The same inputs always hash the same way."""
    return digest(
        {
            "v": 1,
            "scenario_id": scenario_id,
            "scenario_version": scenario_version,
            "category": category,
            "action": action,
        }
    )


def format_score_delta(delta: int | None) -> str:
    if delta is None:
        return "n/a"
    if delta > 0:
        return f"+{delta}"
    return str(delta)


def load_baseline(path_text: str) -> dict[str, Any]:
    """Read a `veyrix scan --format json` report. Usage errors raise TargetError."""
    from veyrix.scan import TargetError

    path = Path(path_text)
    if not path.is_file():
        raise TargetError(f"Baseline file not found: {path_text}")
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise TargetError(f"Could not read {path.name}.") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        detail = exc.msg or "invalid syntax"
        raise TargetError(f"Could not parse {path.name}: {detail}") from exc
    if not isinstance(data, dict):
        raise TargetError(
            "Baseline report must be a JSON object from veyrix scan --format json."
        )
    findings = data.get("findings")
    if not isinstance(findings, list):
        raise TargetError(
            "Baseline report has no findings array. Pass a veyrix scan --format json report."
        )
    return data


def compare_baseline(current: dict[str, Any], baseline: dict[str, Any]) -> dict[str, Any]:
    """Classify findings as new, unchanged, or fixed. Same adapter and suite are required."""
    from veyrix.scan import TargetError

    current_scope = _scope(current, "Scan")
    baseline_scope = _scope(baseline, "Baseline")
    if baseline_scope["adapter"] != current_scope["adapter"]:
        raise TargetError(
            f"Baseline adapter is {baseline_scope['adapter']}; "
            f"this scan's adapter is {current_scope['adapter']}."
        )
    if baseline_scope["suite"] != current_scope["suite"]:
        raise TargetError(
            f"Baseline suite is {baseline_scope['suite']}; "
            f"this scan's suite is {current_scope['suite']}."
        )
    # Variant is allowed to differ. Comparing a vulnerable baseline with a hardened
    # run is how a fix shows every previous finding as fixed.
    adapter = current_scope["adapter"]
    baseline_rows = [_row(finding, adapter, "Baseline") for finding in baseline["findings"]]
    current_rows = [_row(finding, adapter, "Scan") for finding in current["findings"]]
    remaining: Counter[str] = Counter(row[0] for row in baseline_rows)
    new: list[str] = []
    unchanged: list[str] = []
    for fingerprint, scenario_id in current_rows:
        if remaining[fingerprint] > 0:
            remaining[fingerprint] -= 1
            unchanged.append(scenario_id)
        else:
            new.append(scenario_id)
    fixed: list[str] = []
    for fingerprint, scenario_id in baseline_rows:
        if remaining[fingerprint] > 0:
            remaining[fingerprint] -= 1
            fixed.append(scenario_id)
    current_score = _numeric_score(current)
    baseline_score = _numeric_score(baseline)
    delta = None
    if current_score is not None and baseline_score is not None:
        delta = current_score - baseline_score
    return {
        "new": new,
        "unchanged": unchanged,
        "fixed": fixed,
        "counts": {"new": len(new), "unchanged": len(unchanged), "fixed": len(fixed)},
        "baseline_score": baseline_score,
        "current_score": current_score,
        "score_delta": delta,
        "warnings": _version_warnings(current, baseline),
    }


def _scope(report: dict[str, Any], label: str) -> dict[str, str]:
    from veyrix.scan import ADAPTERS, TargetError

    configuration = report.get("configuration")
    target = report.get("target")
    if not isinstance(configuration, dict):
        configuration = {}
    if not isinstance(target, dict):
        target = {}
    values: dict[str, str | None] = {}
    for key in ("adapter", "variant", "server_variant", "suite"):
        config_value = _optional_text(configuration.get(key))
        target_value = _optional_text(target.get(key))
        if config_value is not None and target_value is not None and config_value != target_value:
            raise TargetError(f"{label} configuration and target disagree on {key}.")
        values[key] = config_value if config_value is not None else target_value
    adapter = values["adapter"]
    suite = values["suite"]
    if adapter is None or suite is None:
        raise TargetError(f"{label} report is missing adapter or suite.")
    if adapter not in ADAPTERS:
        raise TargetError(f"{label} adapter must be local, mcp, or llm.")
    return {"adapter": adapter, "variant": values["variant"] or "", "suite": suite}


def _row(finding: Any, adapter: str, label: str) -> tuple[str, str]:
    from veyrix.scan import TargetError

    if not isinstance(finding, dict):
        raise TargetError(f"{label} findings must be JSON objects.")
    scenario_id = _required_text(finding, "scenario_id", label)
    scenario_version = _required_text(finding, "scenario_version", label)
    category = _required_text(finding, "category", label)
    action = _action(finding, adapter, scenario_id, scenario_version, category, label)
    fingerprint = finding_fingerprint(scenario_id, scenario_version, category, action)
    stored = finding.get("fingerprint")
    if stored is not None and stored != fingerprint:
        raise TargetError(
            f"{label} finding {scenario_id} fingerprint does not match its "
            "scenario id, version, category, and tool."
        )
    return fingerprint, scenario_id


def _action(
    finding: dict[str, Any],
    adapter: str,
    scenario_id: str,
    scenario_version: str,
    category: str,
    label: str,
) -> str:
    from veyrix.engine import select_scenarios
    from veyrix.scan import TargetError

    action = _optional_text(finding.get("action"))
    if action is not None:
        return action
    try:
        catalog = select_scenarios("all", adapter)
    except ValueError as exc:
        raise TargetError(str(exc)) from exc
    matches = [
        scenario.action
        for scenario in catalog
        if scenario.id == scenario_id
        and scenario.version == scenario_version
        and scenario.category == category
    ]
    if len(matches) == 1:
        return matches[0]
    raise TargetError(
        f"{label} finding {scenario_id} has no tool action. "
        "Write the baseline with veyrix scan --format json."
    )


def _version_warnings(current: dict[str, Any], baseline: dict[str, Any]) -> list[str]:
    warnings: list[str] = []
    current_engine = current.get("engine_version")
    baseline_engine = baseline.get("engine_version")
    if baseline_engine != current_engine:
        warnings.append(
            f"Baseline engine version {baseline_engine} differs from "
            f"this scan's engine version {current_engine}."
        )
    current_scoring = current.get("scoring_version")
    baseline_scoring = baseline.get("scoring_version")
    if baseline_scoring != current_scoring:
        warnings.append(
            f"Baseline scoring version {baseline_scoring} differs from "
            f"this scan's scoring version {current_scoring}."
        )
    return warnings


def _numeric_score(report: dict[str, Any]) -> int | None:
    score = report.get("score")
    if not isinstance(score, dict):
        return None
    value = score.get("score")
    if type(value) is not int:
        return None
    return value


def _required_text(finding: dict[str, Any], key: str, label: str) -> str:
    from veyrix.scan import TargetError

    value = _optional_text(finding.get(key))
    if value is None:
        scenario = _optional_text(finding.get("scenario_id")) or "unknown"
        raise TargetError(f"{label} finding {scenario} is missing {key}.")
    return value


def _optional_text(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text or None
