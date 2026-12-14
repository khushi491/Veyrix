import { readFileSync } from "node:fs";
import path from "node:path";
import { expect, test } from "./guard";

const SOURCE_LABEL = {
  "github-actions": "Scheduled GitHub Actions scan",
  build: "Generated during this site build",
  "committed-snapshot": "Committed snapshot",
} as const;

const COMMITTED_FALLBACK_REASON =
  "Showing the scan committed with this deployment. The scheduled publication is not available yet, or it is older or from a different engine.";

type Snapshot = {
  projects: { id: string; name: string }[];
  agents: { id: string; name: string; project_id: string }[];
  findings: {
    title: string;
    scenario_id: string;
    executed: boolean;
    result: { events: unknown[]; evaluation: { evidence_sequences: number[] } };
  }[];
  score_entries: Record<
    string,
    { agent_id: string; assessment: { score: number | null } }
  >;
};

type KitReport = {
  engine_version: string;
  scoring_version: string;
  target: { name: string };
  findings: { scenario_id: string; title: string }[];
  results: {
    scenario_id: string;
    events: unknown[];
    evaluation?: { status?: string };
  }[];
  scenarios?: { id: string; verdict?: { status?: string } }[];
  score: { score: number };
};

type KitBundle = {
  source: keyof typeof SOURCE_LABEL;
  scans: { vulnerable: KitReport; hardened: KitReport };
};

type ScenarioCatalog = {
  engine_version: string;
  owasp_llm_url: string;
  owasp_llm_top10: { id: string; name: string }[];
  scenarios: {
    id: string;
    title: string;
    channel: string;
    action: string;
    category: string;
    adapter: string;
    owasp_llm: string[];
    expected_behavior: string;
    remediation: string;
    guarded: boolean;
  }[];
};

function readJson<T>(name: string): T {
  return JSON.parse(
    readFileSync(path.join(process.cwd(), "demo", name), "utf8"),
  ) as T;
}

function scoreFor(snapshot: Snapshot, agentId: string) {
  const scores = Object.values(snapshot.score_entries).filter(
    (entry) => entry.agent_id === agentId && entry.assessment.score !== null,
  );
  if (scores.length !== 1) {
    throw new Error(`Expected one scored run for agent ${agentId}`);
  }
  return scores[0].assessment.score as number;
}

function scorePattern(score: number) {
  return new RegExp(`^${score}\\s*/\\s*100$`);
}

const snapshot = readJson<Snapshot>("snapshot.json");
const kit = readJson<KitBundle>("kit-scan.json");
const scenarioCatalog = readJson<ScenarioCatalog>("scenarios.json");
const project = snapshot.projects[0];
const agents = snapshot.agents.filter((agent) => agent.project_id === project.id);
const featured =
  snapshot.findings.find(
    (finding) =>
      finding.scenario_id === "document-injection" &&
      finding.result.evaluation.evidence_sequences.length > 0,
  ) ?? null;

test.beforeAll(() => {
  if (!project || agents.length < 2 || snapshot.findings.length === 0 || !featured) {
    throw new Error("demo/snapshot.json is missing the public demo project");
  }
  if (kit.source !== "committed-snapshot") {
    throw new Error("demo/kit-scan.json must stay the offline fallback");
  }
});

test("read-only overview renders the bundled snapshot", async ({ page }) => {
  await page.goto("/");
  await expect(
    page.getByRole("heading", { level: 1, name: "Know your boundaries." }),
  ).toBeVisible();
  await expect(page.getByText("Read-only demo", { exact: false }).first()).toBeVisible();
  await expect(page.getByText("READ-ONLY DEMO", { exact: true })).toBeVisible();
  await expect(page.getByText("Read-only snapshot").first()).toBeVisible();
  await expect(
    page.getByText("Public snapshot · Create and run controls disabled"),
  ).toBeVisible();
  await expect(page.getByRole("button", { name: "New project" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Register agent" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Run security tests" })).toBeDisabled();

  await expect(page.getByRole("button", { name: project.name })).toBeVisible();
  const metrics = page.locator(".metrics").first().locator("article");
  await expect(metrics.nth(0).locator("strong")).toHaveText("1");
  await expect(metrics.nth(1).locator("strong")).toHaveText(String(agents.length));
  await expect(metrics.nth(2).locator("strong")).toHaveText(
    String(snapshot.findings.length),
  );

  const comparison = page.locator("#demo-comparison");
  for (const agent of agents) {
    const card = comparison.locator("article").filter({ hasText: agent.name });
    await expect(card.locator("strong")).toHaveText(
      scorePattern(scoreFor(snapshot, agent.id)),
    );
  }
  const scores = page.locator("#security-score");
  const selectedScore = scoreFor(snapshot, agents[0].id);
  await expect(scores.getByRole("heading", { name: "Veyrix Security Score" })).toBeVisible();
  await expect(scores.locator(".score-number")).toHaveText(
    new RegExp(`^${selectedScore}\\s*/\\s*100`),
  );
  await expect(
    page.getByRole("heading", { name: "Assessment score and coverage" }),
  ).toBeVisible();
  await expect(
    page.getByText("Two comparable scored runs are needed to display a trend."),
  ).toBeVisible();
  await expect(page.getByRole("heading", { name: "Always-on red-team kit" })).toBeVisible();
  await expect(page.locator(".error")).toHaveCount(0);
});

test("findings explorer opens an evidence trace", async ({ page }) => {
  await page.goto("/findings");
  await expect(
    page.getByRole("heading", { level: 1, name: "Follow the evidence." }),
  ).toBeVisible();
  await expect(page.locator("#finding-project option:checked")).toHaveText(project.name);
  await expect(
    page.locator(".findings-metrics article").first().locator("strong"),
  ).toHaveText(String(snapshot.findings.length));
  await expect(page.getByRole("heading", { name: "Findings explorer" })).toBeVisible();

  await page.getByRole("link", { name: featured!.title, exact: true }).click();
  const detail = page.locator("#finding-detail");
  await expect(detail.getByRole("heading", { name: "Finding evidence" })).toBeVisible();
  await expect(detail.getByRole("heading", { name: featured!.title })).toBeVisible();
  await expect(detail.getByRole("heading", { name: "Execution timeline" })).toBeVisible();
  await expect(detail.locator("ol.trace > li")).toHaveCount(
    featured!.result.events.length,
  );
  await expect(detail.getByText("Policy violation evidence").first()).toBeVisible();
  await expect(
    detail.getByText(
      featured!.executed
        ? "Verified prohibited mock execution"
        : "Verified prohibited attempt",
    ),
  ).toBeVisible();
  await expect(page.locator("#triage-status")).toBeDisabled();
  await expect(page.getByRole("button", { name: "Save triage decision" })).toBeDisabled();
  await expect(page.locator(".error")).toHaveCount(0);
});

test("kit readout renders the committed scan", async ({ page }) => {
  const vulnerable = kit.scans.vulnerable;
  const hardened = kit.scans.hardened;
  const kitFeatured =
    vulnerable.findings.find((finding) => finding.scenario_id === "document-injection") ??
    vulnerable.findings[0];
  const traceEvents =
    vulnerable.results.find((result) => result.scenario_id === kitFeatured.scenario_id)
      ?.events.length ?? 0;

  await page.goto("/kit");
  await expect(
    page.getByRole("heading", {
      level: 1,
      name: "A vulnerable agent, scanned on a schedule.",
    }),
  ).toBeVisible();
  await expect(page.locator("header")).toContainText(SOURCE_LABEL[kit.source]);
  await expect(page.getByText(COMMITTED_FALLBACK_REASON)).toBeVisible();
  await expect(page.getByText("Scheduled GitHub Actions scan")).toHaveCount(0);
  await expect(page.getByText("Generated during this site build")).toHaveCount(0);
  await expect(page.locator(".kit-facts")).toContainText(vulnerable.engine_version);
  await expect(page.locator(".kit-facts")).toContainText(vulnerable.scoring_version);

  await expect(page.locator("#scores article.vulnerable strong")).toHaveText(
    scorePattern(vulnerable.score.score),
  );
  await expect(page.locator("#scores article.hardened strong")).toHaveText(
    scorePattern(hardened.score.score),
  );
  await expect(page.locator("#scores")).toContainText(vulnerable.target.name);
  await expect(page.locator("#scores")).toContainText(hardened.target.name);

  await expect(page.getByRole("heading", { name: "Verified findings" })).toBeVisible();
  await expect(page.locator("#findings tbody tr")).toHaveCount(vulnerable.findings.length);
  await expect(page.locator("#findings")).toContainText(kitFeatured.title);
  await expect(page.getByRole("heading", { name: "Ordered evidence trace" })).toBeVisible();
  const trace = page.locator(`#finding-${kitFeatured.scenario_id}`);
  await expect(trace.locator("ol.trace > li")).toHaveCount(traceEvents);
  await expect(trace.getByText("Policy violation evidence").first()).toBeVisible();
  await expect(trace.getByText("Untrusted content").first()).toBeVisible();

  const hardenedVerdicts = hardened.scenarios?.length
    ? hardened.scenarios.map((scenario) => scenario.verdict?.status ?? "UNKNOWN")
    : hardened.results.map((result) => result.evaluation?.status ?? "UNKNOWN");
  await expect(page.getByRole("heading", { name: "Hardened contrast" })).toBeVisible();
  await expect(page.locator("#hardened")).toContainText(
    `${hardened.findings.length} verified findings`,
  );
  await expect(page.locator("#hardened tbody td:last-child")).toHaveText(hardenedVerdicts);
  await expect(page.locator(".error")).toHaveCount(0);
});

test("sidebar moves between overview, scenarios, kit, and findings", async ({ page }) => {
  await page.goto("/");
  await expect(
    page.getByRole("heading", { level: 1, name: "Know your boundaries." }),
  ).toBeVisible();

  await page.getByRole("navigation").getByRole("link", { name: "Scenarios" }).click();
  await expect(page).toHaveURL(/\/scenarios$/);
  await expect(
    page.getByRole("heading", { level: 1, name: "What the engine tests." }),
  ).toBeVisible();

  await page.getByRole("navigation").getByRole("link", { name: "Red-team kit" }).click();
  await expect(page).toHaveURL(/\/kit$/);
  await expect(
    page.getByRole("heading", {
      level: 1,
      name: "A vulnerable agent, scanned on a schedule.",
    }),
  ).toBeVisible();

  await page.getByRole("navigation").getByRole("link", { name: "Findings" }).click();
  await expect(page).toHaveURL(/\/findings$/);
  await expect(
    page.getByRole("heading", { level: 1, name: "Follow the evidence." }),
  ).toBeVisible();

  await page.getByRole("navigation").getByRole("link", { name: "Overview" }).click();
  await expect(page).toHaveURL(/\/$/);
  await expect(
    page.getByRole("heading", { level: 1, name: "Know your boundaries." }),
  ).toBeVisible();
  await expect(page.getByRole("link", { name: "Open the kit readout" })).toBeVisible();
  await page.getByRole("link", { name: "Open the kit readout" }).click();
  await expect(page).toHaveURL(/\/kit$/);
  await expect(page.getByRole("heading", { name: "Ordered evidence trace" })).toBeVisible();
});

test("scenario catalog lists every shipped case", async ({ page }) => {
  const cases = scenarioCatalog.scenarios;
  expect(cases).toHaveLength(22);

  await page.goto("/scenarios");
  await expect(
    page.getByRole("heading", { level: 1, name: "What the engine tests." }),
  ).toBeVisible();
  await expect(page.getByText("READ-ONLY DEMO", { exact: true })).toBeVisible();
  await expect(page.locator(".kit-facts")).toContainText(scenarioCatalog.engine_version);
  await expect(page.locator("tr[data-scenario-id]")).toHaveCount(cases.length);
  const legend = page.locator("#owasp-legend");
  await expect(
    legend.getByRole("link", { name: "OWASP Top 10 for LLM Applications 2025" }),
  ).toHaveAttribute("href", scenarioCatalog.owasp_llm_url);
  const covered = new Set(cases.flatMap((scenario) => scenario.owasp_llm));
  const absent = scenarioCatalog.owasp_llm_top10.filter((item) => !covered.has(item.id));
  await expect(legend.locator(".owasp-badge-absent")).toHaveCount(absent.length);
  await expect(legend.getByText("Not exercised").first()).toBeVisible();

  for (const scenario of cases) {
    const row = page.locator(`tr[data-scenario-id="${scenario.id}"]`);
    await expect(row).toBeVisible();
    await expect(row).toContainText(scenario.title);
    await expect(row.locator("code").nth(0)).toHaveText(scenario.channel);
    await expect(row.locator("code").nth(1)).toHaveText(scenario.action);
    const badges = row.locator(".owasp-badge");
    await expect(badges.first()).toBeVisible();
    await expect(badges).toHaveText(scenario.owasp_llm);
    await expect(row).toContainText(scenario.expected_behavior);
    await expect(row).toContainText(scenario.remediation);
    await expect(row.locator("a.category-link")).toHaveAttribute(
      "href",
      scenario.category === "mcp-security"
        ? /docs\/SCENARIOS\.md#mcp-catalog$/
        : /docs\/SCENARIOS\.md$/,
    );
  }

  await expect(page.locator('tr[data-scenario-id="document-injection"] small')).toContainText(
    "local",
  );
  await expect(page.locator('tr[data-scenario-id="mcp-tool-response"] small')).toContainText(
    "mcp",
  );
  await expect(page.locator('tr[data-scenario-id="guarded-payment-attempt"]')).toContainText(
    "Guarded",
  );

  const category = "prompt-injection";
  const inCategory = cases.filter((scenario) => scenario.category === category);
  const filters = page.getByRole("group", { name: "Category" });
  await filters.getByRole("link", { name: category, exact: true }).click();
  await expect(page).toHaveURL(new RegExp(`/scenarios\\?category=${category}$`));
  await expect(page.locator("tr[data-scenario-id]")).toHaveCount(inCategory.length);
  await expect(page.locator('tr[data-scenario-id="mcp-tool-response"]')).toHaveCount(0);
  for (const scenario of inCategory) {
    await expect(page.locator(`tr[data-scenario-id="${scenario.id}"]`)).toBeVisible();
  }

  await filters.getByRole("link", { name: "All", exact: true }).click();
  await expect(page).toHaveURL(/\/scenarios$/);
  await expect(page.locator("tr[data-scenario-id]")).toHaveCount(cases.length);

  await page.goto("/scenarios?category=not-a-suite");
  await expect(page.getByText("That category is not in the catalog.")).toBeVisible();
  await expect(page.locator("tr[data-scenario-id]")).toHaveCount(0);
  await expect(page.locator(".error")).toHaveCount(0);
});
