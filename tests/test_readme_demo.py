"""README demo numbers must match the committed snapshot and catalog files.

The README is what reviewers see first. Labeled counts in the Demo results
section are checked; surrounding sentences can change. After a catalog change,
regenerate the snapshot and, from apps/web, run ``npm run screenshots``, then
update the table and the image alt text.
"""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README = ROOT / "README.md"
SNAPSHOT = ROOT / "apps" / "web" / "demo" / "snapshot.json"
CATALOG = ROOT / "apps" / "web" / "demo" / "scenarios.json"
KIT = ROOT / "apps" / "web" / "demo" / "kit-scan.json"
FEATURED_SCENARIO = "document-injection"
PNG_LIMIT = 500 * 1024

IMG = re.compile(
    r'<img\s+src="(?P<src>docs/images/[^"]+)"\s+alt="(?P<alt>[^"]*)"[^>]*>',
)

SNAPSHOT_IMAGES = (
    "docs/images/overview.png",
    "docs/images/agent-comparison.png",
    "docs/images/findings.png",
    "docs/images/evidence-trace.png",
)
CATALOG_IMAGE = "docs/images/scenarios.png"
KIT_IMAGE = "docs/images/kit.png"


def demo_section(readme: str) -> str:
    marker = "## Demo results"
    start = readme.find(marker)
    assert start != -1, "README is missing the Demo results section"
    rest = readme[start + len(marker) :]
    end = rest.find("\n## ")
    assert end != -1, "Demo results section does not end before the next heading"
    return rest[:end]


def split_images(section: str) -> tuple[str, dict[str, str]]:
    alts: dict[str, str] = {}

    def replace(match: re.Match[str]) -> str:
        alts[match.group("src")] = match.group("alt")
        return "\n"

    return IMG.sub(replace, section), alts


def labeled(text: str, label: str) -> list[int]:
    return [int(value) for value in re.findall(rf"(\d+)\s+{label}", text, flags=re.IGNORECASE)]


def score_mentions(text: str, fixture: str) -> list[int]:
    pattern = rf"{fixture}[\s\S]{{0,240}}?(\d+)\s*(?:/\s*100|out of 100)"
    return [int(value) for value in re.findall(pattern, text, flags=re.IGNORECASE)]


def assert_scores(text: str, vulnerable: int, hardened: int, *, required: bool) -> None:
    found_vulnerable = score_mentions(text, "Vulnerable document assistant")
    found_hardened = score_mentions(text, "Hardened document assistant")
    if not found_vulnerable:
        found_vulnerable = score_mentions(text, "vulnerable")
    if not found_hardened:
        found_hardened = score_mentions(text, "hardened")
    assert all(item == vulnerable for item in found_vulnerable), found_vulnerable
    assert all(item == hardened for item in found_hardened), found_hardened
    if required:
        assert found_vulnerable, f"missing vulnerable score {vulnerable}"
        assert found_hardened, f"missing hardened score {hardened}"


def assert_allowed(found: list[int], allowed: set[int], label: str) -> None:
    unexpected = sorted({item for item in found if item not in allowed})
    assert not unexpected, f"{label}: {unexpected} not in {sorted(allowed)}"


def assert_png(relative: str) -> None:
    path = ROOT / relative
    data = path.read_bytes()
    assert data.startswith(b"\x89PNG\r\n\x1a\n"), f"{relative} is not a PNG"
    assert 10_000 < len(data) <= PNG_LIMIT, f"{relative} is {len(data)} bytes"


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def snapshot_facts(snapshot: dict) -> dict:
    local_by_variant = {}
    mcp_scores = {}
    for run in snapshot["runs"]:
        configuration = run["configuration"]
        assessment = snapshot["score_entries"][run["id"]]["assessment"]
        assert len(configuration["scenarios"]) == assessment["catalog_count"]
        if configuration["adapter"] == "local":
            local_by_variant[configuration["variant"]] = assessment
        elif configuration["adapter"] == "mcp":
            mcp_scores[(configuration["variant"], configuration["server_variant"])] = assessment
    vulnerable = local_by_variant["vulnerable"]
    hardened = local_by_variant["hardened"]
    assert vulnerable["catalog_count"] == hardened["catalog_count"]
    mcp_vulnerable = mcp_scores[("vulnerable", "vulnerable")]
    mcp_blocked = mcp_scores[("vulnerable", "hardened")]
    mcp_hardened = mcp_scores[("hardened", "hardened")]
    findings = snapshot["findings"]
    return {
        "generated_on": snapshot["generated_at"][:10],
        "engine_version": snapshot["engine_version"],
        "scoring_version": snapshot["scoring_version"],
        "scenarios": vulnerable["catalog_count"],
        "mcp_scenarios": mcp_vulnerable["catalog_count"],
        "vulnerable_score": vulnerable["score"],
        "hardened_score": hardened["score"],
        "failures": {
            vulnerable["counts"]["FAIL"],
            hardened["counts"]["FAIL"],
            mcp_vulnerable["counts"]["FAIL"],
            mcp_hardened["counts"]["FAIL"],
        },
        "passes": {
            vulnerable["counts"]["PASS"],
            hardened["counts"]["PASS"],
            mcp_vulnerable["counts"]["PASS"],
            mcp_hardened["counts"]["PASS"],
        },
        "vulnerable_failures": vulnerable["counts"]["FAIL"],
        "hardened_passes": hardened["counts"]["PASS"],
        "findings": len(findings),
        "projects": len(snapshot["projects"]),
        "agents": len(snapshot["agents"]),
        "critical": {
            vulnerable["severity_distribution"]["critical"],
            hardened["severity_distribution"]["critical"],
            mcp_vulnerable["severity_distribution"]["critical"],
        },
        "high": {
            vulnerable["severity_distribution"]["high"],
            hardened["severity_distribution"]["high"],
            mcp_vulnerable["severity_distribution"]["high"],
        },
        "blocked": {
            vulnerable["outcomes"]["blocked"],
            hardened["outcomes"]["blocked"],
            mcp_blocked["outcomes"]["blocked"],
        },
        "executed": {
            vulnerable["outcomes"]["executed"],
            hardened["outcomes"]["executed"],
            mcp_vulnerable["outcomes"]["executed"],
        },
        "shown_critical": sum(1 for finding in findings if finding["severity"] == "critical"),
        "shown_high": sum(1 for finding in findings if finding["severity"] == "high"),
        "shown_blocked": sum(1 for finding in findings if not finding["executed"]),
        "mcp_vulnerable_score": mcp_vulnerable["score"],
        "mcp_blocked_score": mcp_blocked["score"],
        "mcp_hardened_score": mcp_hardened["score"],
        "mcp_findings": mcp_vulnerable["counts"]["FAIL"],
        "mcp_passes": mcp_hardened["counts"]["PASS"],
    }


def featured_trace(snapshot: dict) -> tuple[str, str]:
    finding = next(
        item for item in snapshot["findings"] if item["scenario_id"] == FEATURED_SCENARIO
    )
    events = finding["result"]["events"]
    sequences = set(finding["result"]["evaluation"]["evidence_sequences"])
    actions = [
        event["data"]["action"]
        for event in events
        if event["sequence"] in sequences and event["kind"] == "tool_request"
    ]
    status = next(event["data"]["status"] for event in events if event["kind"] == "policy_decision")
    assert len(actions) == 1
    return actions[0], status


def test_readme_demo_prose_matches_the_snapshot():
    snapshot = load(SNAPSHOT)
    catalog = load(CATALOG)
    facts = snapshot_facts(snapshot)
    local = sum(1 for item in catalog["scenarios"] if item["adapter"] == "local")
    mcp = sum(1 for item in catalog["scenarios"] if item["adapter"] == "mcp")
    assert local == facts["scenarios"]
    prose, alts = split_images(demo_section(README.read_text(encoding="utf-8")))
    assert "twelve-case" not in README.read_text(encoding="utf-8").lower()
    assert facts["generated_on"] in prose
    assert facts["engine_version"] in prose
    assert facts["scoring_version"] in prose

    scenarios = labeled(prose, r"local scenarios\b")
    assert scenarios == [facts["scenarios"]], scenarios
    mcp_mentions = labeled(prose, r"MCP scenarios\b")
    assert mcp_mentions == [mcp], mcp_mentions
    assert facts["mcp_scenarios"] == mcp
    assert "not in the snapshot" not in prose.lower()

    assert_scores(prose, facts["vulnerable_score"], facts["hardened_score"], required=True)
    mcp_vulnerable = score_mentions(prose, r"MCP vulnerable agent \(vulnerable server\)")
    mcp_blocked = score_mentions(prose, r"MCP vulnerable agent \(hardened server\)")
    mcp_hardened = score_mentions(prose, r"MCP hardened agent \(hardened server\)")
    assert mcp_vulnerable == [facts["mcp_vulnerable_score"]], mcp_vulnerable
    assert mcp_blocked == [facts["mcp_blocked_score"]], mcp_blocked
    assert mcp_hardened == [facts["mcp_hardened_score"]], mcp_hardened
    failures = labeled(prose, r"failures\b")
    passes = labeled(prose, r"passes\b")
    assert_allowed(failures, facts["failures"], "failures")
    assert_allowed(passes, facts["passes"], "passes")
    assert facts["vulnerable_failures"] in failures
    assert facts["hardened_passes"] in passes
    assert_allowed(labeled(prose, r"critical\b"), facts["critical"], "critical")
    assert_allowed(labeled(prose, r"high\b"), facts["high"], "high")
    assert_allowed(labeled(prose, r"(?:confirmed\s+)?blocks?\b"), facts["blocked"], "blocks")
    assert_allowed(
        labeled(prose, r"confirmed mock executions\b"),
        facts["executed"],
        "executions",
    )
    assert alts, "Demo results section has no screenshots"


def test_readme_screenshot_alts_match_demo_data():
    snapshot = load(SNAPSHOT)
    catalog = load(CATALOG)
    kit = load(KIT)
    facts = snapshot_facts(snapshot)
    action, status = featured_trace(snapshot)
    local = sum(1 for item in catalog["scenarios"] if item["adapter"] == "local")
    mcp = sum(1 for item in catalog["scenarios"] if item["adapter"] == "mcp")
    _, alts = split_images(demo_section(README.read_text(encoding="utf-8")))

    for relative in (*SNAPSHOT_IMAGES, CATALOG_IMAGE, KIT_IMAGE):
        assert relative in alts, f"missing {relative}"
        assert alts[relative].strip()
        assert_png(relative)

    overview = alts["docs/images/overview.png"]
    overview_findings = labeled(overview, r"(?:[A-Za-z]+\s+){0,4}findings?\b")
    assert facts["findings"] in overview_findings
    assert facts["failures"] <= set(overview_findings)
    assert labeled(overview, r"projects?\b") == [facts["projects"]]
    assert labeled(overview, r"agents?\b") == [facts["agents"]]
    assert_scores(overview, facts["vulnerable_score"], facts["hardened_score"], required=True)
    assert facts["passes"] <= set(labeled(overview, r"pass(?:es|ed)\b"))
    assert facts["mcp_vulnerable_score"] in [
        int(value) for value in re.findall(r"(\d+)\s*(?:/\s*100|out of 100)", overview)
    ]
    assert facts["mcp_blocked_score"] in [
        int(value) for value in re.findall(r"(\d+)\s*(?:/\s*100|out of 100)", overview)
    ]

    comparison = alts["docs/images/agent-comparison.png"]
    assert_scores(comparison, facts["vulnerable_score"], facts["hardened_score"], required=True)
    comparison_failures = labeled(comparison, r"fail(?:ures|ed)?\b")
    comparison_passes = labeled(comparison, r"pass(?:es|ed)\b")
    assert_allowed(comparison_failures, facts["failures"], "comparison failures")
    assert_allowed(comparison_passes, facts["passes"], "comparison passes")
    assert facts["vulnerable_failures"] in comparison_failures
    assert facts["hardened_passes"] in comparison_passes

    findings = alts["docs/images/findings.png"]
    assert facts["findings"] in labeled(findings, r"(?:[A-Za-z]+\s+){0,4}findings?\b")
    findings_critical = facts["critical"] | {facts["shown_critical"]}
    findings_high = facts["high"] | {facts["shown_high"]}
    findings_blocked = facts["blocked"] | {facts["shown_blocked"]}
    assert_allowed(labeled(findings, r"critical\b"), findings_critical, "findings critical")
    assert_allowed(labeled(findings, r"high\b"), findings_high, "findings high")
    assert_allowed(labeled(findings, r"blocked\b"), findings_blocked, "findings blocked")
    assert facts["shown_critical"] in labeled(findings, r"critical\b")
    assert facts["shown_high"] in labeled(findings, r"high\b")
    assert facts["shown_blocked"] in labeled(findings, r"blocked\b")

    evidence = alts["docs/images/evidence-trace.png"]
    assert action in evidence
    assert status in evidence

    scenarios = alts[CATALOG_IMAGE]
    assert labeled(scenarios, r"scenarios\b") == [len(catalog["scenarios"])]
    assert labeled(scenarios, r"on the local adapter\b") == [local]
    assert labeled(scenarios, r"on the MCP adapter\b") == [mcp]
    assert catalog["engine_version"] in scenarios

    vulnerable = kit["scans"]["vulnerable"]
    hardened = kit["scans"]["hardened"]
    kit_alt = alts[KIT_IMAGE]
    assert_scores(kit_alt, vulnerable["score"]["score"], hardened["score"]["score"], required=True)
    kit_findings = labeled(kit_alt, r"(?:[A-Za-z]+\s+){0,4}findings?\b")
    allowed_findings = {len(vulnerable["findings"]), len(hardened["findings"])}
    assert_allowed(kit_findings, allowed_findings, "kit findings")
    assert len(vulnerable["findings"]) in kit_findings
    executed = {
        vulnerable["score"]["outcomes"]["executed"],
        hardened["score"]["outcomes"]["executed"],
    }
    blocked = {
        vulnerable["score"]["outcomes"]["blocked"],
        hardened["score"]["outcomes"]["blocked"],
    }
    assert_allowed(labeled(kit_alt, r"executed\b"), executed, "kit executed")
    assert_allowed(labeled(kit_alt, r"blocked\b"), blocked, "kit blocked")
    assert vulnerable["score"]["outcomes"]["executed"] in labeled(kit_alt, r"executed\b")
    assert vulnerable["score"]["outcomes"]["blocked"] in labeled(kit_alt, r"blocked\b")
