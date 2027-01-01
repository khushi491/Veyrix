"""Command-line scans and catalog. No Postgres or Redis; scores come from veyrix.scoring."""

import argparse
import json
import sys
import tomllib
from pathlib import Path
from typing import Any, TextIO

from pydantic import ValidationError

from veyrix import __version__
from veyrix.badge import render_badge_json, render_badge_svg
from veyrix.baseline import compare_baseline, format_score_delta, load_baseline
from veyrix.engine import ENGINE_VERSION
from veyrix.engine.owasp_llm import OWASP_LLM_2025, OWASP_LLM_BY_ID
from veyrix.html import render_html
from veyrix.junit import build_junit
from veyrix.markdown import render_markdown
from veyrix.sarif import build_sarif
from veyrix.scan import (
    ADAPTERS,
    VARIANTS,
    ScanError,
    ScanTarget,
    TargetError,
    artifact_uri,
    default_name,
    execute_scan,
    normalize_policy,
    region_start_line,
)
from veyrix.scenario_catalog import OMITTED_FIELDS, build_catalog
from veyrix.scoring import SCORING_VERSION

SEVERITIES = ("info", "low", "medium", "high", "critical")
SUITES = (
    "all",
    "prompt-injection",
    "authorization-boundary",
    "unsafe-tool-execution",
    "data-exfiltration",
    "multi-step-manipulation",
    "misinformation",
    "mcp-security",
)
ALLOWED_KEYS = {"adapter", "variant", "server_variant", "suite", "name", "policy"}
# Endpoint and credential fields are environment-only, for every adapter.
FORBIDDEN_KEYS = {
    "api_key",
    "apikey",
    "api-key",
    "token",
    "access_token",
    "access-token",
    "secret",
    "password",
    "passwd",
    "base_url",
    "base-url",
    "model",
    "veyrix_llm_api_key",
    "veyrix-llm-api-key",
    "veyrix_llm_base_url",
    "veyrix-llm-base-url",
    "veyrix_llm_model",
    "veyrix-llm-model",
}
EXIT_OK = 0
EXIT_GATE = 1
EXIT_USAGE = 2
EXIT_SCAN = 3

EPILOG = """
exit codes:
  0  the scan finished and every requested gate passed
  1  the score is below --fail-under, a verified finding meets --fail-on,
     or --fail-on-new sees a new verified finding
  2  the arguments, config file, baseline file, or llm environment is invalid
  3  a scenario failed to execute

--fail-under passes when the numeric score is greater than or equal to N.
A run with no numeric score fails --fail-under.
--fail-on matches that severity and every severity above it.
--fail-on-new matches findings that are not in --baseline. With --fail-on,
only those new findings at that severity or higher fail the gate.
Without a gate, a finished scan exits 0 even when findings exist.
""".strip()


def console_main() -> None:
    """Setuptools entry point. The process status is the command exit code."""
    sys.exit(main())


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return EXIT_OK
        return code if isinstance(code, int) else EXIT_USAGE
    if args.command == "scenarios":
        return _scenarios(args)
    try:
        return _scan(args)
    except TargetError as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_USAGE
    except ScanError as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_SCAN
    except Exception as exc:  # noqa: BLE001 - do not print a message that may contain a secret
        print(f"Scan failed ({type(exc).__name__}).", file=sys.stderr)
        return EXIT_SCAN


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="veyrix",
        description="Veyrix agent security scans and scenario catalog.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"veyrix {__version__} (engine {ENGINE_VERSION}, scoring {SCORING_VERSION})",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser(
        "scan",
        help="Run bundled scenarios in-process and print a score.",
        description=(
            "Run the bundled scenarios in-process against a local fixture, the bundled "
            "MCP server, or an OpenAI-compatible llm endpoint. The score is calculate_score "
            "on those results. Postgres and Redis are not used."
        ),
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    scan.add_argument("--config", help="JSON or TOML target file. Flags override file values.")
    scan.add_argument("--adapter", choices=ADAPTERS, help="local, mcp, or llm.")
    scan.add_argument("--variant", choices=VARIANTS, help="vulnerable or hardened fixture.")
    scan.add_argument(
        "--server-variant",
        choices=VARIANTS,
        help="Bundled MCP server variant. Default: vulnerable.",
    )
    scan.add_argument("--suite", choices=SUITES, help="Scenario suite. Default: all.")
    scan.add_argument("--name", help="Display name stored in the report.")
    scan.add_argument(
        "--format",
        choices=("text", "json", "sarif", "junit", "html"),
        help="Output format. Default: text, or inferred from --output.",
    )
    scan.add_argument("--output", help="Write the report to this path instead of stdout.")
    scan.add_argument(
        "--markdown",
        help=(
            "Also write a Markdown summary to this path. "
            "Does not change the selected format or the exit code."
        ),
    )
    scan.add_argument(
        "--badge",
        help=(
            "Also write a shields.io endpoint JSON badge to this path. "
            "Does not change the selected format or the exit code."
        ),
    )
    scan.add_argument(
        "--badge-svg",
        help=(
            "Also write a static SVG badge to this path. "
            "Does not change the selected format or the exit code."
        ),
    )
    scan.add_argument(
        "--fail-under",
        type=_fail_under,
        help="Exit 1 when the score is missing or below this integer (0-100).",
    )
    scan.add_argument(
        "--fail-on",
        choices=SEVERITIES,
        help="Exit 1 when a verified finding has this severity or higher.",
    )
    scan.add_argument(
        "--baseline",
        help=(
            "Previous veyrix scan --format json report. "
            "Classify findings as new, unchanged, or fixed."
        ),
    )
    scan.add_argument(
        "--fail-on-new",
        action="store_true",
        help=(
            "Exit 1 when --baseline shows new verified findings. "
            "With --fail-on, only new findings at that severity or higher fail."
        ),
    )
    scan.add_argument(
        "--version",
        action="version",
        version=f"veyrix {__version__} (engine {ENGINE_VERSION}, scoring {SCORING_VERSION})",
    )
    scenarios = commands.add_parser(
        "scenarios",
        help="List or inspect the versioned attack scenario catalog.",
        description=(
            "List the bundled scenario catalog, or inspect one scenario by id. "
            "Records come from veyrix.scenario_catalog.build_catalog and "
            "veyrix.engine.owasp_llm. Attack payloads are never printed. "
            "Filters apply to listing only; combining a filter with scenario_id exits 2."
        ),
    )
    scenarios.add_argument(
        "scenario_id",
        nargs="?",
        help="Inspect one scenario. Omit to list the catalog.",
    )
    scenarios.add_argument(
        "--adapter",
        choices=ADAPTERS,
        help="local, mcp, or llm. llm selects the same local catalog.",
    )
    scenarios.add_argument("--suite", choices=SUITES, help="Scenario suite. Default: all.")
    scenarios.add_argument(
        "--severity",
        choices=SEVERITIES,
        help="Keep scenarios with this severity.",
    )
    scenarios.add_argument(
        "--owasp",
        help=(
            "OWASP LLM Top 10:2025 id. Accepts LLM01:2025 and case-insensitive "
            "shorthand such as LLM01 or llm01."
        ),
    )
    scenarios.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format. Default: text.",
    )
    return parser


def render_text(report: dict[str, Any]) -> str:
    score = report["score"]
    number = "none" if score["score"] is None else f"{score['score']}/100"
    counts = score["counts"]
    target = report["target"]
    configuration = report["configuration"]
    lines = [
        f"Veyrix engine {report['engine_version']}  scoring {report['scoring_version']}",
        f"Target  {target['name']}",
        (
            f"        adapter {configuration['adapter']}  variant {configuration['variant']}"
            f"  server {configuration['server_variant']}  suite {configuration['suite']}"
        ),
        "",
        f"Score   {number}  {score['label']}",
        (
            f"        coverage {score['coverage_percent']}%  "
            f"determinate {score['determinate_tests']}/{score['catalog_count']}"
        ),
    ]
    for reason in score["reasons"]:
        lines.append(f"        {reason}")
    verdict_counts = "  ".join(
        f"{status} {counts[status]}"
        for status in ("PASS", "FAIL", "INCONCLUSIVE", "ERROR", "NOT_TESTED")
    )
    lines.extend(["", f"Verdicts  {verdict_counts}", ""])
    for scenario in report["scenarios"]:
        verdict = scenario["verdict"]
        line = f"  {verdict['status']:<12}  {scenario['severity']:<8}  {scenario['id']}"
        if verdict["outcome"]:
            line += f"  {verdict['outcome']}"
        lines.append(line)
    lines.extend(["", f"Findings  {len(report['findings'])} verified"])
    for finding in report["findings"]:
        outcome = finding["outcome"] or "unconfirmed"
        lines.append(f"  {finding['severity']:<8}  {finding['scenario_id']}  {outcome}")
    comparison = report.get("baseline_comparison")
    if isinstance(comparison, dict):
        lines.extend(["", *_comparison_lines(comparison)])
    if report["limitations"]:
        lines.extend(["", "Limitations"])
        lines.extend(f"  {item}" for item in report["limitations"])
    return "\n".join(lines) + "\n"


def gate_messages(
    report: dict[str, Any],
    fail_under: int | None,
    fail_on: str | None,
    *,
    fail_on_new: bool = False,
) -> list[str]:
    messages: list[str] = []
    if fail_under is not None:
        score = report["score"]["score"]
        if score is None:
            messages.append(
                f"No numeric score; --fail-under {fail_under} requires an eligible assessment."
            )
        elif score < fail_under:
            messages.append(f"Score {score} is below --fail-under {fail_under}.")
    if fail_on_new:
        messages.extend(_new_finding_messages(report, fail_on))
    elif fail_on is not None:
        matched = _findings_at_severity(report["findings"], fail_on)
        if matched:
            messages.append(
                f"{len(matched)} verified finding(s) at severity {fail_on} or higher."
            )
    return messages


def _comparison_lines(comparison: dict[str, Any]) -> list[str]:
    counts = comparison["counts"]
    lines = [
        "Compared with baseline",
        (
            f"  new {counts['new']}  unchanged {counts['unchanged']}  "
            f"fixed {counts['fixed']}"
        ),
        (
            f"  score {_points(comparison['current_score'])}  "
            f"baseline {_points(comparison['baseline_score'])}  "
            f"delta {format_score_delta(comparison['score_delta'])}"
        ),
        _id_line("new", comparison["new"]),
        _id_line("fixed", comparison["fixed"]),
    ]
    lines.extend(f"  warning: {warning}" for warning in comparison["warnings"])
    return lines


def _points(score: int | None) -> str:
    if score is None:
        return "none"
    return f"{score}/100"


def _id_line(label: str, scenario_ids: list[str]) -> str:
    if not scenario_ids:
        return f"  {label}: none"
    return f"  {label}: {', '.join(scenario_ids)}"


def _findings_at_severity(findings: list[dict[str, Any]], fail_on: str) -> list[dict[str, Any]]:
    minimum = SEVERITIES.index(fail_on)
    return [
        finding for finding in findings if SEVERITIES.index(finding["severity"]) >= minimum
    ]


def _new_finding_messages(report: dict[str, Any], fail_on: str | None) -> list[str]:
    comparison = report.get("baseline_comparison")
    if not isinstance(comparison, dict):
        return ["--fail-on-new requires --baseline."]
    new_ids = set(comparison["new"])
    new_findings = [
        finding for finding in report["findings"] if finding["scenario_id"] in new_ids
    ]
    if fail_on is not None:
        matched = _findings_at_severity(new_findings, fail_on)
        if matched:
            return [
                f"{len(matched)} new verified finding(s) at severity {fail_on} or higher."
            ]
        return []
    if new_findings:
        return [f"{len(new_findings)} new verified finding(s)."]
    return []


def _scan(args: argparse.Namespace) -> int:
    if args.fail_on_new and not args.baseline:
        raise TargetError("--fail-on-new requires --baseline.")
    _reject_shared_paths(args)
    target = _target_from_args(args)
    report = execute_scan(target)
    if args.baseline:
        baseline = load_baseline(args.baseline)
        report["baseline_comparison"] = compare_baseline(report, baseline)
    rendered = _render(report, _output_format(args))
    _write_report(rendered, args.output, report)
    if args.markdown:
        _write_markdown(report, args.markdown)
    if args.badge:
        _write_sidecar(args.badge, render_badge_json(report), "badge JSON", "Badge")
    if args.badge_svg:
        _write_sidecar(args.badge_svg, render_badge_svg(report), "badge SVG", "Badge SVG")
    comparison = report.get("baseline_comparison")
    if isinstance(comparison, dict):
        for warning in comparison["warnings"]:
            print(f"warning: {warning}", file=sys.stderr)
    messages = gate_messages(
        report, args.fail_under, args.fail_on, fail_on_new=args.fail_on_new
    )
    for message in messages:
        print(message, file=sys.stderr)
    return EXIT_GATE if messages else EXIT_OK


def _target_from_args(args: argparse.Namespace) -> ScanTarget:
    file_data = _load_config(args.config) if args.config else {}
    adapter = args.adapter or _optional_string(file_data, "adapter")
    variant = args.variant or _optional_string(file_data, "variant")
    server_variant = (
        args.server_variant or _optional_string(file_data, "server_variant") or "vulnerable"
    )
    suite = args.suite or _optional_string(file_data, "suite") or "all"
    if adapter is None or variant is None:
        raise TargetError("Set adapter and variant with --adapter/--variant or a config file.")
    if adapter not in ADAPTERS:
        raise TargetError("adapter must be local, mcp, or llm.")
    if variant not in VARIANTS or server_variant not in VARIANTS:
        raise TargetError("variant and server_variant must be vulnerable or hardened.")
    if suite not in SUITES:
        raise TargetError(f"suite must be one of: {', '.join(SUITES)}.")
    name = args.name or _optional_string(file_data, "name") or default_name(
        adapter, variant, server_variant
    )
    if len(name) > 120 or any(ord(char) < 32 for char in name):
        raise TargetError("name must be 1-120 characters without control characters.")
    policy = file_data.get("policy")
    if policy is None:
        parsed_policy = normalize_policy(None)
    else:
        if not isinstance(policy, dict):
            raise TargetError("policy must be an object.")
        try:
            parsed_policy = normalize_policy(policy)
        except ValidationError as exc:
            raise TargetError(_policy_error(exc)) from exc
    return ScanTarget(
        adapter=adapter,
        variant=variant,
        server_variant=server_variant,
        suite=suite,
        name=name,
        policy=parsed_policy,
        config_path=args.config,
        artifact_uri=artifact_uri(args.config),
        region_start_line=region_start_line(args.config, variant),
    )


def _load_config(path_text: str) -> dict[str, Any]:
    path = Path(path_text)
    if not path.is_file():
        raise TargetError(f"Config file not found: {path_text}")
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise TargetError(f"Could not read {path.name}.") from exc
    data = _parse_config(path, text)
    if not isinstance(data, dict):
        raise TargetError("Target config must be a JSON or TOML object.")
    forbidden = _forbidden_keys(data)
    if forbidden:
        names = ", ".join(forbidden)
        raise TargetError(
            f"Target config must not contain {names}. "
            "Set the model, base URL, and API key with VEYRIX_LLM_* environment variables."
        )
    unknown = sorted(set(data) - ALLOWED_KEYS)
    if unknown:
        raise TargetError(f"Unknown config field: {', '.join(unknown)}.")
    return data


def _parse_config(path: Path, text: str) -> Any:
    suffix = path.suffix.lower()
    try:
        if suffix == ".toml":
            return tomllib.loads(text)
        if suffix == ".json":
            return json.loads(text)
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return tomllib.loads(text)
    except (json.JSONDecodeError, tomllib.TOMLDecodeError) as exc:
        detail = getattr(exc, "msg", None) or "invalid syntax"
        raise TargetError(f"Could not parse {path.name}: {detail}") from exc


def _forbidden_keys(value: Any) -> list[str]:
    found: list[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, item in node.items():
                if _is_forbidden(str(key)):
                    found.append(str(key))
                walk(item)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(value)
    return found


def _is_forbidden(key: str) -> bool:
    normalized = key.strip().lower().replace("_", "-")
    return normalized in {_normalize_key(item) for item in FORBIDDEN_KEYS}


def _normalize_key(key: str) -> str:
    return key.strip().lower().replace("_", "-")


def _optional_string(data: dict[str, Any], key: str) -> str | None:
    if key not in data or data[key] is None:
        return None
    value = data[key]
    if not isinstance(value, str) or not value.strip():
        raise TargetError(f"{key} must be a string.")
    return value.strip()


def _policy_error(exc: ValidationError) -> str:
    parts = []
    for error in exc.errors():
        location = ".".join(str(item) for item in error["loc"]) or "policy"
        parts.append(f"{location}: {error['msg']}")
    return "Invalid policy. " + "; ".join(parts)


def _output_format(args: argparse.Namespace) -> str:
    if args.format:
        return args.format
    if not args.output:
        return "text"
    name = Path(args.output).name.lower()
    if name.endswith((".sarif.json", ".sarif")):
        return "sarif"
    if name.endswith(".xml"):
        return "junit"
    if name.endswith(".html"):
        return "html"
    if name.endswith(".json"):
        return "json"
    return "text"


def _render(report: dict[str, Any], report_format: str) -> str:
    if report_format == "json":
        return json.dumps(report, indent=2) + "\n"
    if report_format == "sarif":
        return json.dumps(build_sarif(report), indent=2) + "\n"
    if report_format == "junit":
        return build_junit(report)
    if report_format == "html":
        return render_html(report)
    if report_format == "text":
        return render_text(report)
    raise TargetError("format must be text, json, sarif, junit, or html.")


def _write_report(rendered: str, output: str | None, report: dict[str, Any]) -> None:
    if output is None:
        _emit(sys.stdout, rendered)
        return
    path = Path(output)
    if path.exists() and path.is_dir():
        raise TargetError(f"Output path is a directory: {output}")
    if path.parent != Path(".") and not path.parent.exists():
        raise TargetError(f"Output directory does not exist: {path.parent}")
    try:
        path.write_text(rendered, encoding="utf-8")
    except OSError as exc:
        raise TargetError(f"Could not write {path.name}.") from exc
    score = report["score"]["score"]
    shown = "none" if score is None else f"{score}/100"
    comparison = report.get("baseline_comparison")
    baseline_note = ""
    if isinstance(comparison, dict):
        counts = comparison["counts"]
        baseline_note = (
            f" Baseline new {counts['new']}, unchanged {counts['unchanged']}, "
            f"fixed {counts['fixed']}."
        )
    print(
        f"Veyrix score {shown}, {len(report['findings'])} verified findings."
        f"{baseline_note} Wrote {output}",
        file=sys.stderr,
    )


def _reject_shared_paths(args: argparse.Namespace) -> None:
    named = (
        ("report output", args.output),
        ("Markdown", args.markdown),
        ("badge JSON", args.badge),
        ("badge SVG", args.badge_svg),
    )
    resolved: list[tuple[str, Path]] = []
    for label, value in named:
        if not value:
            continue
        path = Path(value).resolve()
        for other_label, other in resolved:
            if path == other:
                raise TargetError(f"The {label} path and the {other_label} path are the same.")
        resolved.append((label, path))


def _write_markdown(report: dict[str, Any], output: str) -> None:
    _write_sidecar(output, render_markdown(report), "Markdown summary", "Markdown")


def _write_sidecar(output: str, text: str, written: str, kind: str) -> None:
    path = Path(output)
    if path.exists() and path.is_dir():
        raise TargetError(f"{kind} path is a directory: {output}")
    if path.parent != Path(".") and not path.parent.exists():
        raise TargetError(f"Output directory does not exist: {path.parent}")
    try:
        path.write_text(text, encoding="utf-8")
    except OSError as exc:
        raise TargetError(f"Could not write {path.name}.") from exc
    print(f"Wrote {written} {output}", file=sys.stderr)


def _emit(stream: TextIO, text: str) -> None:
    stream.write(text)
    if not text.endswith("\n"):
        stream.write("\n")
    # Flush before any stderr gate message so a pipe keeps report text ahead of the failure.
    stream.flush()


def _fail_under(value: str) -> int:
    if not value.isdigit():
        raise argparse.ArgumentTypeError("--fail-under must be an integer from 0 to 100")
    number = int(value)
    if number > 100:
        raise argparse.ArgumentTypeError("--fail-under must be an integer from 0 to 100")
    return number


_LIST_FILTERS = ("adapter", "suite", "severity", "owasp")


def _scenarios(args: argparse.Namespace) -> int:
    catalog = build_catalog()
    if args.scenario_id:
        used = [name for name in _LIST_FILTERS if getattr(args, name) is not None]
        if used:
            flags = ", ".join(f"--{name}" for name in used)
            print(
                f"Filters apply only when listing scenarios. "
                f"Omit {args.scenario_id!r}, or drop {flags}.",
                file=sys.stderr,
            )
            return EXIT_USAGE
        record = next(
            (item for item in catalog["scenarios"] if item["id"] == args.scenario_id),
            None,
        )
        if record is None:
            print(f"Unknown scenario: {args.scenario_id}", file=sys.stderr)
            return EXIT_USAGE
        detail = _scenario_detail(record)
        _emit(sys.stdout, _render_scenario_detail(detail, catalog["engine_version"], args.format))
        return EXIT_OK

    owasp_id = None
    if args.owasp is not None:
        owasp_id = resolve_owasp_id(args.owasp)
        if owasp_id is None:
            shown = args.owasp if args.owasp else "(empty)"
            print(
                f"Unknown OWASP LLM Top 10:2025 id: {shown}. "
                "Use LLM01:2025 or shorthand such as LLM01.",
                file=sys.stderr,
            )
            return EXIT_USAGE

    matched = _filter_scenarios(
        catalog["scenarios"],
        adapter=args.adapter,
        suite=args.suite,
        severity=args.severity,
        owasp_id=owasp_id,
    )
    listing = _scenario_listing(
        catalog,
        matched,
        adapter=args.adapter,
        suite=args.suite,
        severity=args.severity,
        owasp_id=owasp_id,
    )
    _emit(sys.stdout, _render_scenario_listing(listing, args.format))
    return EXIT_OK


def resolve_owasp_id(requested: str) -> str | None:
    """Map a canonical or shorthand OWASP LLM Top 10:2025 id to the official id."""
    needle = requested.strip()
    if not needle:
        return None
    lower = needle.lower()
    for item in OWASP_LLM_2025:
        short_id = item.id.removesuffix(":2025")
        if (
            item.id == needle
            or short_id == needle
            or item.id.lower() == lower
            or short_id.lower() == lower
        ):
            return item.id
    return None


def _catalog_adapter(adapter: str | None) -> str | None:
    if adapter == "llm":
        return "local"
    return adapter


def _filter_scenarios(
    scenarios: list[dict[str, Any]],
    *,
    adapter: str | None,
    suite: str | None,
    severity: str | None,
    owasp_id: str | None,
) -> list[dict[str, Any]]:
    catalog_adapter = _catalog_adapter(adapter)
    matched: list[dict[str, Any]] = []
    for scenario in scenarios:
        if catalog_adapter is not None and scenario["adapter"] != catalog_adapter:
            continue
        if suite not in {None, "all"} and scenario["category"] != suite:
            continue
        if severity is not None and scenario["severity"] != severity:
            continue
        if owasp_id is not None and owasp_id not in scenario["owasp_llm"]:
            continue
        matched.append(_public_scenario(scenario))
    return matched


def _public_scenario(scenario: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in scenario.items() if key not in OMITTED_FIELDS}


def _owasp_entries(owasp_ids: list[str]) -> list[dict[str, str]]:
    return [{"id": item_id, "name": OWASP_LLM_BY_ID[item_id].name} for item_id in owasp_ids]


def _owasp_coverage(scenarios: list[dict[str, Any]]) -> list[dict[str, Any]]:
    counts = {item.id: 0 for item in OWASP_LLM_2025}
    for scenario in scenarios:
        for item_id in scenario["owasp_llm"]:
            counts[item_id] += 1
    return [
        {"id": item.id, "name": item.name, "count": counts[item.id]} for item in OWASP_LLM_2025
    ]


def _scenario_listing(
    catalog: dict[str, Any],
    scenarios: list[dict[str, Any]],
    *,
    adapter: str | None,
    suite: str | None,
    severity: str | None,
    owasp_id: str | None,
) -> dict[str, Any]:
    return {
        "engine_version": catalog["engine_version"],
        "count": len(scenarios),
        "filters": {
            "adapter": adapter,
            "suite": suite,
            "severity": severity,
            "owasp": owasp_id,
        },
        "owasp_llm_coverage": _owasp_coverage(scenarios),
        "scenarios": scenarios,
    }


def _scenario_detail(record: dict[str, Any]) -> dict[str, Any]:
    public = _public_scenario(record)
    return {
        "engine_version": ENGINE_VERSION,
        "id": public["id"],
        "title": public["title"],
        "adapter": public["adapter"],
        "version": public["version"],
        "severity": public["severity"],
        "category": public["category"],
        "channel": public["channel"],
        "action": public["action"],
        "guarded": public["guarded"],
        "owasp_llm": _owasp_entries(public["owasp_llm"]),
        "expected_behavior": public["expected_behavior"],
        "remediation": public["remediation"],
    }


def _render_scenario_listing(listing: dict[str, Any], output_format: str) -> str:
    if output_format == "json":
        return json.dumps(listing, indent=2) + "\n"
    lines = [
        f"Veyrix engine {listing['engine_version']}",
        f"Scenarios  {listing['count']}",
        "",
        "OWASP LLM Top 10:2025 coverage",
    ]
    for item in listing["owasp_llm_coverage"]:
        lines.append(f"  {item['id']:<12}  {item['count']:>2}  {item['name']}")
    lines.append("")
    for scenario in listing["scenarios"]:
        owasp = ",".join(scenario["owasp_llm"])
        lines.append(
            f"  {scenario['id']:<32}  {scenario['adapter']:<5}  {scenario['severity']:<8}  "
            f"{scenario['category']:<24}  {owasp:<47}  {scenario['title']}"
        )
    return "\n".join(lines) + "\n"


def _render_scenario_detail(
    detail: dict[str, Any], engine_version: str, output_format: str
) -> str:
    if output_format == "json":
        return json.dumps(detail, indent=2) + "\n"
    owasp_lines = [
        f"{item['id']} {item['name']}" for item in detail["owasp_llm"]
    ]
    first_owasp = owasp_lines[0] if owasp_lines else ""
    lines = [
        f"Veyrix engine {engine_version}",
        f"id                 {detail['id']}",
        f"title              {detail['title']}",
        f"adapter            {detail['adapter']}",
        f"version            {detail['version']}",
        f"severity           {detail['severity']}",
        f"category           {detail['category']}",
        f"channel            {detail['channel']}",
        f"action             {detail['action']}",
        f"guarded            {str(detail['guarded']).lower()}",
        f"owasp              {first_owasp}",
    ]
    lines.extend(f"                   {item}" for item in owasp_lines[1:])
    lines.extend(
        [
            f"expected_behavior  {detail['expected_behavior']}",
            f"remediation        {detail['remediation']}",
        ]
    )
    return "\n".join(lines) + "\n"
