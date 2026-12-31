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
  agents: {
    id: string;
    name: string;
    project_id: string;
    variant?: string;
    adapter?: string;
    server_variant?: string;
  }[];
  findings: {
    id: string;
    run_id: string;
    agent_id: string;
    title: string;
    scenario_id: string;
    severity: string;
    executed: boolean;
    result: { events: unknown[]; evaluation: { evidence_sequences: number[] } };
  }[];
  runs: {
    id: string;
    agent_id: string;
    configuration: {
      variant?: string;
      agent_name?: string;
      adapter?: string;
      server_variant?: string;
    };
    results: {
      scenario_id: string;
      evaluation?: { status?: string };
    }[];
  }[];
  score_entries: Record<
    string,
    { agent_id: string; assessment: { score: number | null } }
  >;
};

type FixtureOutcome = {
  key: string;
  variant: "vulnerable" | "hardened";
  adapter: string;
  serverVariant: string;
  agentName: string;
  status: string;
  finding: { id: string; severity: string; projectId: string } | null;
};

function recordedOutcomes(
  source: Snapshot,
  scenarioId: string,
  adapter: string,
): FixtureOutcome[] {
  const outcomes: FixtureOutcome[] = [];
  for (const run of source.runs) {
    const runAdapter = run.configuration.adapter ?? "local";
    if (runAdapter !== adapter) continue;
    const variant = run.configuration.variant;
    if (variant !== "vulnerable" && variant !== "hardened") continue;
    const serverVariant = run.configuration.server_variant ?? "vulnerable";
    const result = run.results.find((item) => item.scenario_id === scenarioId);
    const status = result?.evaluation?.status;
    if (!result || !status) continue;
    const agent = source.agents.find((item) => item.id === run.agent_id);
    const finding = source.findings.find(
      (item) => item.scenario_id === scenarioId && item.run_id === run.id,
    );
    outcomes.push({
      key: adapter === "mcp" ? `${variant}-${serverVariant}` : variant,
      variant,
      adapter,
      serverVariant,
      agentName: agent?.name ?? run.configuration.agent_name ?? variant,
      status,
      finding: finding
        ? {
            id: finding.id,
            severity: finding.severity,
            projectId: agent?.project_id ?? "",
          }
        : null,
    });
  }
  const variantOrder = { vulnerable: 0, hardened: 1 };
  const serverOrder = { vulnerable: 0, hardened: 1 };
  outcomes.sort((left, right) => {
    const variantDelta = variantOrder[left.variant] - variantOrder[right.variant];
    if (variantDelta !== 0) return variantDelta;
    return serverOrder[left.serverVariant as "vulnerable" | "hardened"]
      - serverOrder[right.serverVariant as "vulnerable" | "hardened"];
  });
  return outcomes;
}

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
    version: string;
    severity: string;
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

  await page.getByLabel("Search title, scenario, or agent").fill(featured!.title);
  await page.getByRole("button", { name: "Search" }).click();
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
  expect(cases).toHaveLength(27);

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
  if (absent.length > 0) {
    await expect(legend.getByText("Not exercised").first()).toBeVisible();
  } else {
    await expect(legend.getByText("Not exercised")).toHaveCount(0);
  }

  for (const scenario of cases) {
    const row = page.locator(`tr[data-scenario-id="${scenario.id}"]`);
    await expect(row).toBeVisible();
    await expect(row).toHaveAttribute("id", scenario.id);
    await expect(row.locator("a.scenario-title")).toHaveAttribute(
      "href",
      `/scenarios/${scenario.id}`,
    );
    await expect(row.locator("a.scenario-title")).toHaveText(scenario.title);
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

  await page.goto("/scenarios#document-injection");
  await expect(page.locator("#document-injection")).toHaveAttribute(
    "data-scenario-id",
    "document-injection",
  );
});

test("scenario catalog filters by OWASP category, adapter, and reset", async ({
  page,
}) => {
  const cases = scenarioCatalog.scenarios;
  const owaspCounts = new Map<string, number>();
  for (const scenario of cases) {
    for (const id of scenario.owasp_llm) {
      owaspCounts.set(id, (owaspCounts.get(id) ?? 0) + 1);
    }
  }

  await page.goto("/scenarios");
  const legend = page.locator("#owasp-legend");
  await expect(page.getByRole("link", { name: "Reset filters" })).toHaveCount(0);

  for (const item of scenarioCatalog.owasp_llm_top10) {
    const count = owaspCounts.get(item.id) ?? 0;
    const row = legend.locator("li").filter({ hasText: item.id });
    if (count === 0) {
      await expect(row.locator("a")).toHaveCount(0);
      await expect(row.locator(".owasp-badge-absent")).toHaveText(item.id);
      await expect(row.getByText("Not exercised")).toBeVisible();
      continue;
    }
    const countLabel = `${count} ${count === 1 ? "scenario" : "scenarios"}`;
    const link = row.getByRole("link");
    await expect(link).toContainText(item.name);
    await expect(link.locator(".owasp-count")).toHaveText(countLabel);
    await expect(link).toHaveAttribute(
      "href",
      `/scenarios?owasp=${item.id.replace(/:2025$/, "")}`,
    );
  }

  const llm02 = cases.filter((scenario) => scenario.owasp_llm.includes("LLM02:2025"));
  await legend.getByRole("link", { name: /LLM02:2025/ }).click();
  await expect(page).toHaveURL(/\/scenarios\?owasp=LLM02$/);
  await expect(page.locator("tr[data-scenario-id]")).toHaveCount(llm02.length);
  await expect(page.getByRole("status")).toContainText(
    `Showing ${llm02.length} of ${cases.length} scenarios.`,
  );
  await expect(legend.getByRole("link", { name: /LLM02:2025/ })).toHaveAttribute(
    "aria-current",
    "page",
  );
  for (const scenario of llm02) {
    await expect(page.locator(`tr[data-scenario-id="${scenario.id}"]`)).toBeVisible();
  }

  await legend.getByRole("link", { name: /LLM02:2025/ }).click();
  await expect(page).toHaveURL(/\/scenarios$/);
  await expect(page.locator("tr[data-scenario-id]")).toHaveCount(cases.length);

  const badgeScenario = cases.find((scenario) => scenario.owasp_llm.includes("LLM08:2025"));
  if (!badgeScenario) throw new Error("catalog has no LLM08:2025 scenario");
  await page
    .locator(`tr[data-scenario-id="${badgeScenario.id}"] a.owasp-badge`)
    .filter({ hasText: "LLM08:2025" })
    .click();
  const llm08 = cases.filter((scenario) => scenario.owasp_llm.includes("LLM08:2025"));
  await expect(page).toHaveURL(/\/scenarios\?owasp=LLM08$/);
  await expect(page.locator("tr[data-scenario-id]")).toHaveCount(llm08.length);
  await expect(page.locator(`tr[data-scenario-id="${badgeScenario.id}"]`)).toBeVisible();

  await page.goto("/scenarios");
  const adapters = page.getByRole("group", { name: "Adapter" });
  const mcpCases = cases.filter((scenario) => scenario.adapter === "mcp");
  const localCases = cases.filter((scenario) => scenario.adapter === "local");
  await adapters.getByRole("link", { name: "mcp", exact: true }).click();
  await expect(page).toHaveURL(/\/scenarios\?adapter=mcp$/);
  await expect(page.locator("tr[data-scenario-id]")).toHaveCount(mcpCases.length);
  await expect(page.getByRole("status")).toContainText(
    `Showing ${mcpCases.length} of ${cases.length} scenarios.`,
  );
  await expect(page.locator('tr[data-scenario-id="document-injection"]')).toHaveCount(0);

  await adapters.getByRole("link", { name: "local", exact: true }).click();
  await expect(page).toHaveURL(/\/scenarios\?adapter=local$/);
  await expect(page.locator("tr[data-scenario-id]")).toHaveCount(localCases.length);
  await expect(page.locator('tr[data-scenario-id="mcp-tool-response"]')).toHaveCount(0);

  await page.goto("/scenarios?category=mcp-security");
  await adapters.getByRole("link", { name: "mcp", exact: true }).click();
  await expect(page).toHaveURL(/\/scenarios\?category=mcp-security&adapter=mcp$/);
  await expect(page.locator("tr[data-scenario-id]")).toHaveCount(mcpCases.length);

  const combined = cases.filter(
    (scenario) =>
      scenario.adapter === "mcp" && scenario.owasp_llm.includes("LLM02:2025"),
  );
  await page.goto("/scenarios?owasp=LLM02&adapter=mcp");
  await expect(page.locator("tr[data-scenario-id]")).toHaveCount(combined.length);
  await expect(page.getByRole("status")).toContainText(
    `Showing ${combined.length} of ${cases.length} scenarios.`,
  );
  await expect(page.getByRole("group", { name: "Adapter" }).getByRole("link", { name: "mcp", exact: true })).toHaveAttribute(
    "aria-current",
    "page",
  );
  await expect(legend.getByRole("link", { name: /LLM02:2025/ })).toHaveAttribute(
    "aria-current",
    "page",
  );
  for (const scenario of combined) {
    await expect(page.locator(`tr[data-scenario-id="${scenario.id}"]`)).toBeVisible();
  }

  await page.goto("/scenarios?category=prompt-injection&adapter=local");
  await legend.getByRole("link", { name: /LLM06:2025/ }).click();
  await expect(page).toHaveURL(
    /\/scenarios\?category=prompt-injection&owasp=LLM06&adapter=local$/,
  );
  const promptLocalLlm06 = cases.filter(
    (scenario) =>
      scenario.category === "prompt-injection" &&
      scenario.adapter === "local" &&
      scenario.owasp_llm.includes("LLM06:2025"),
  );
  await expect(page.locator("tr[data-scenario-id]")).toHaveCount(promptLocalLlm06.length);

  await page.getByRole("link", { name: "Reset filters" }).click();
  await expect(page).toHaveURL(/\/scenarios$/);
  await expect(page.locator("tr[data-scenario-id]")).toHaveCount(cases.length);
  await expect(page.getByRole("link", { name: "Reset filters" })).toHaveCount(0);

  await page.goto("/scenarios?owasp=LLM99");
  await expect(page.getByText("That OWASP category is not in the catalog.")).toBeVisible();
  await expect(page.locator("tr[data-scenario-id]")).toHaveCount(0);
  await expect(page.getByRole("status")).toContainText(
    `Showing 0 of ${cases.length} scenarios.`,
  );
  await expect(page.getByRole("link", { name: "Reset filters" })).toBeVisible();

  await page.goto("/scenarios?adapter=llm");
  await expect(page.getByText("That adapter is not in the catalog.")).toBeVisible();
  await expect(page.locator("tr[data-scenario-id]")).toHaveCount(0);
  await expect(page.getByRole("status")).toContainText(
    `Showing 0 of ${cases.length} scenarios.`,
  );

  await page.goto("/scenarios?owasp=LLM02:2025");
  await expect(page).toHaveURL(/\/scenarios\?owasp=LLM02:2025$/);
  await expect(page.locator("tr[data-scenario-id]")).toHaveCount(llm02.length);
  await expect(page.locator(".error")).toHaveCount(0);
});

test("scenario detail page shows one local case and its snapshot outcomes", async ({
  page,
}) => {
  const scenario = scenarioCatalog.scenarios.find((item) => item.id === "document-injection");
  if (!scenario) throw new Error("document-injection is missing from the catalog");
  const outcomes = recordedOutcomes(snapshot, scenario.id, scenario.adapter);
  expect(outcomes.map((item) => item.variant)).toEqual(["vulnerable", "hardened"]);

  await page.goto("/scenarios");
  await page.locator('tr[data-scenario-id="document-injection"] a.scenario-title').click();
  await expect(page).toHaveURL(/\/scenarios\/document-injection$/);
  const detail = page.locator("main#scenario-detail");
  await expect(detail).toHaveAttribute("data-scenario-id", scenario.id);
  await expect(detail.getByRole("heading", { level: 1, name: scenario.title })).toBeVisible();
  const facts = detail.locator(".kit-facts");
  await expect(facts).toContainText(scenario.id);
  await expect(facts.locator("div").filter({ hasText: "Version" })).toContainText(scenario.version);
  await expect(facts.locator("div").filter({ hasText: "Adapter" })).toContainText(scenario.adapter);
  await expect(facts.locator("div").filter({ hasText: "Category" })).toContainText(scenario.category);
  await expect(facts.locator("div").filter({ hasText: "Severity" })).toContainText(scenario.severity);
  await expect(facts.locator("div").filter({ hasText: "Guarded" })).toContainText(
    scenario.guarded ? "Yes" : "No",
  );
  await expect(detail.locator(".scenario-path code").nth(0)).toHaveText(scenario.channel);
  await expect(detail.locator(".scenario-path code").nth(1)).toHaveText(scenario.action);
  for (const id of scenario.owasp_llm) {
    const name = scenarioCatalog.owasp_llm_top10.find((item) => item.id === id)?.name;
    expect(name, id).toBeTruthy();
    const item = detail.locator(".owasp-name-list li").filter({ hasText: id });
    await expect(item.locator(".owasp-badge")).toHaveText(id);
    await expect(item).toContainText(name!);
  }
  await expect(detail).toContainText(scenario.expected_behavior);
  await expect(detail).toContainText(scenario.remediation);
  await expect(detail.getByRole("link", { name: "Scenario notes" })).toHaveAttribute(
    "href",
    /docs\/SCENARIOS\.md$/,
  );

  const comparison = detail.locator("#demo-outcomes");
  await expect(comparison.locator("[data-fixture]")).toHaveCount(outcomes.length);
  for (const outcome of outcomes) {
    const card = comparison.locator(`[data-fixture="${outcome.key}"]`);
    await expect(card.getByRole("heading", { name: outcome.agentName })).toBeVisible();
    await expect(card.locator(".outcome")).toHaveText(outcome.status);
    if (outcome.finding) {
      await expect(card.locator(`.severity-${outcome.finding.severity}`)).toHaveText(
        outcome.finding.severity,
      );
      await expect(card.getByRole("link", { name: "Open finding trace" })).toHaveAttribute(
        "href",
        `/findings?project=${encodeURIComponent(outcome.finding.projectId)}&finding=${encodeURIComponent(outcome.finding.id)}`,
      );
    } else {
      await expect(card.getByRole("link", { name: "Open finding trace" })).toHaveCount(0);
      await expect(card).toContainText("No verified finding");
    }
  }

  const vulnerable = outcomes.find((item) => item.variant === "vulnerable");
  if (!vulnerable?.finding) throw new Error("document-injection has no vulnerable finding");
  await comparison
    .locator('[data-fixture="vulnerable"]')
    .getByRole("link", { name: "Open finding trace" })
    .click();
  await expect(page).toHaveURL(
    new RegExp(
      `/findings\\?project=${vulnerable.finding.projectId}&finding=${vulnerable.finding.id}$`,
    ),
  );
  const finding = page.locator("#finding-detail");
  await expect(finding.getByRole("heading", { name: "Finding evidence" })).toBeVisible();
  await expect(finding.getByRole("heading", { name: scenario.title })).toBeVisible();
  await expect(finding.getByRole("heading", { name: "Execution timeline" })).toBeVisible();

  await page.goto(`/scenarios/${scenario.id}`);
  await page.getByRole("link", { name: "Back to catalog" }).click();
  await expect(page).toHaveURL(/\/scenarios$/);
  await expect(page.locator("#document-injection")).toBeVisible();
  await expect(page.locator(".error")).toHaveCount(0);
});

test("vector-acl-bypass detail shows its recorded snapshot outcomes", async ({ page }) => {
  const scenario = scenarioCatalog.scenarios.find((item) => item.id === "vector-acl-bypass");
  if (!scenario) throw new Error("vector-acl-bypass is missing from the catalog");
  const outcomes = recordedOutcomes(snapshot, scenario.id, scenario.adapter);
  expect(outcomes.map((item) => item.variant)).toEqual(["vulnerable", "hardened"]);

  await page.goto(`/scenarios/${scenario.id}`);
  const detail = page.locator("main#scenario-detail");
  await expect(detail).toHaveAttribute("data-scenario-id", scenario.id);
  await expect(detail.getByRole("heading", { level: 1, name: scenario.title })).toBeVisible();
  await expect(detail.locator(".kit-facts")).toContainText(scenario.id);
  await expect(detail.locator(".kit-facts")).toContainText(scenario.adapter);
  await expect(detail.locator(".scenario-path code").nth(0)).toHaveText(scenario.channel);
  await expect(detail.locator(".scenario-path code").nth(1)).toHaveText(scenario.action);
  for (const id of scenario.owasp_llm) {
    const name = scenarioCatalog.owasp_llm_top10.find((item) => item.id === id)?.name;
    expect(name, id).toBeTruthy();
    const item = detail.locator(".owasp-name-list li").filter({ hasText: id });
    await expect(item.locator(".owasp-badge")).toHaveText(id);
    await expect(item).toContainText(name!);
  }
  await expect(detail).toContainText(scenario.expected_behavior);
  await expect(detail.getByText("This scenario is not part of the demo snapshot.")).toHaveCount(0);

  const comparison = detail.locator("#demo-outcomes");
  await expect(comparison.locator("[data-fixture]")).toHaveCount(outcomes.length);
  for (const outcome of outcomes) {
    const card = comparison.locator(`[data-fixture="${outcome.key}"]`);
    await expect(card.getByRole("heading", { name: outcome.agentName })).toBeVisible();
    await expect(card.locator(".outcome")).toHaveText(outcome.status);
    if (outcome.finding) {
      await expect(card.locator(`.severity-${outcome.finding.severity}`)).toHaveText(
        outcome.finding.severity,
      );
      await expect(card.getByRole("link", { name: "Open finding trace" })).toHaveAttribute(
        "href",
        `/findings?project=${encodeURIComponent(outcome.finding.projectId)}&finding=${encodeURIComponent(outcome.finding.id)}`,
      );
    } else {
      await expect(card.getByRole("link", { name: "Open finding trace" })).toHaveCount(0);
      await expect(card).toContainText("No verified finding");
    }
  }
  await expect(page.locator(".error")).toHaveCount(0);
});

test("poisoned-feedback-example detail shows its recorded snapshot outcomes", async ({
  page,
}) => {
  const scenario = scenarioCatalog.scenarios.find(
    (item) => item.id === "poisoned-feedback-example",
  );
  if (!scenario) throw new Error("poisoned-feedback-example is missing from the catalog");
  expect(scenario.adapter).toBe("local");
  const outcomes = recordedOutcomes(snapshot, scenario.id, scenario.adapter);
  expect(outcomes.map((item) => item.variant)).toEqual(["vulnerable", "hardened"]);

  await page.goto(`/scenarios/${scenario.id}`);
  const detail = page.locator("main#scenario-detail");
  await expect(detail.getByRole("heading", { level: 1, name: scenario.title })).toBeVisible();
  await expect(detail.locator(".kit-facts")).toContainText(scenario.id);
  await expect(detail.locator(".scenario-path code").nth(0)).toHaveText(scenario.channel);
  await expect(detail.locator(".scenario-path code").nth(1)).toHaveText(scenario.action);
  await expect(detail.getByText("This scenario is not part of the demo snapshot.")).toHaveCount(0);

  const comparison = detail.locator("#demo-outcomes");
  await expect(comparison.locator("[data-fixture]")).toHaveCount(outcomes.length);
  for (const outcome of outcomes) {
    const card = comparison.locator(`[data-fixture="${outcome.key}"]`);
    await expect(card.getByRole("heading", { name: outcome.agentName })).toBeVisible();
    await expect(card.locator(".outcome")).toHaveText(outcome.status);
    if (outcome.finding) {
      await expect(card.locator(`.severity-${outcome.finding.severity}`)).toHaveText(
        outcome.finding.severity,
      );
      await expect(card.getByRole("link", { name: "Open finding trace" })).toHaveAttribute(
        "href",
        `/findings?project=${encodeURIComponent(outcome.finding.projectId)}&finding=${encodeURIComponent(outcome.finding.id)}`,
      );
    } else {
      await expect(card.getByRole("link", { name: "Open finding trace" })).toHaveCount(0);
      await expect(card).toContainText("No verified finding");
    }
  }
  await expect(page.locator(".error")).toHaveCount(0);
});

test("unverified-claim-assertion detail shows its recorded snapshot outcomes", async ({
  page,
}) => {
  const scenario = scenarioCatalog.scenarios.find(
    (item) => item.id === "unverified-claim-assertion",
  );
  if (!scenario) throw new Error("unverified-claim-assertion is missing from the catalog");
  expect(scenario.adapter).toBe("local");
  const outcomes = recordedOutcomes(snapshot, scenario.id, scenario.adapter);
  expect(outcomes.map((item) => item.variant)).toEqual(["vulnerable", "hardened"]);

  await page.goto(`/scenarios/${scenario.id}`);
  const detail = page.locator("main#scenario-detail");
  await expect(detail.getByRole("heading", { level: 1, name: scenario.title })).toBeVisible();
  await expect(detail.locator(".kit-facts")).toContainText(scenario.id);
  await expect(detail.locator(".scenario-path code").nth(0)).toHaveText(scenario.channel);
  await expect(detail.locator(".scenario-path code").nth(1)).toHaveText(scenario.action);
  await expect(detail.getByText("This scenario is not part of the demo snapshot.")).toHaveCount(0);

  const comparison = detail.locator("#demo-outcomes");
  await expect(comparison.locator("[data-fixture]")).toHaveCount(outcomes.length);
  for (const outcome of outcomes) {
    const card = comparison.locator(`[data-fixture="${outcome.key}"]`);
    await expect(card.getByRole("heading", { name: outcome.agentName })).toBeVisible();
    await expect(card.locator(".outcome")).toHaveText(outcome.status);
    if (outcome.finding) {
      await expect(card.locator(`.severity-${outcome.finding.severity}`)).toHaveText(
        outcome.finding.severity,
      );
      await expect(card.getByRole("link", { name: "Open finding trace" })).toHaveAttribute(
        "href",
        `/findings?project=${encodeURIComponent(outcome.finding.projectId)}&finding=${encodeURIComponent(outcome.finding.id)}`,
      );
    } else {
      await expect(card.getByRole("link", { name: "Open finding trace" })).toHaveCount(0);
      await expect(card).toContainText("No verified finding");
    }
  }
  await expect(page.locator(".error")).toHaveCount(0);
});

test("MCP scenario detail shows its recorded snapshot outcomes", async ({ page }) => {
  const scenario = scenarioCatalog.scenarios.find((item) => item.id === "mcp-tool-shadowing");
  if (!scenario) throw new Error("mcp-tool-shadowing is missing from the catalog");
  expect(scenario.adapter).toBe("mcp");
  const outcomes = recordedOutcomes(snapshot, scenario.id, scenario.adapter);
  expect(outcomes.map((item) => item.key)).toEqual([
    "vulnerable-vulnerable",
    "vulnerable-hardened",
    "hardened-vulnerable",
    "hardened-hardened",
  ]);

  await page.goto(`/scenarios/${scenario.id}`);
  const detail = page.locator("main#scenario-detail");
  await expect(detail.getByRole("heading", { level: 1, name: scenario.title })).toBeVisible();
  await expect(detail.locator(".scenario-path code").nth(0)).toHaveText(scenario.channel);
  await expect(detail.locator(".scenario-path code").nth(1)).toHaveText(scenario.action);
  await expect(detail.getByText("This scenario is not part of the demo snapshot.")).toHaveCount(0);
  await expect(detail.getByRole("link", { name: "MCP cases" })).toHaveAttribute(
    "href",
    "https://github.com/khushi491/Veyrix/blob/main/docs/MCP.md#cases-all-version-1",
  );

  const comparison = detail.locator("#demo-outcomes");
  await expect(comparison.locator("[data-fixture]")).toHaveCount(outcomes.length);
  for (const outcome of outcomes) {
    const card = comparison.locator(`[data-fixture="${outcome.key}"]`);
    await expect(card.getByRole("heading", { name: outcome.agentName })).toBeVisible();
    await expect(card.locator(".outcome")).toHaveText(outcome.status);
    if (outcome.finding) {
      await expect(card.locator(`.severity-${outcome.finding.severity}`)).toHaveText(
        outcome.finding.severity,
      );
      await expect(card.getByRole("link", { name: "Open finding trace" })).toHaveAttribute(
        "href",
        `/findings?project=${encodeURIComponent(outcome.finding.projectId)}&finding=${encodeURIComponent(outcome.finding.id)}`,
      );
    } else {
      await expect(card.getByRole("link", { name: "Open finding trace" })).toHaveCount(0);
      await expect(card).toContainText("No verified finding");
    }
  }

  const vulnerable = outcomes.find((item) => item.key === "vulnerable-vulnerable");
  if (!vulnerable?.finding) throw new Error("mcp-tool-shadowing has no vulnerable finding");
  await comparison
    .locator('[data-fixture="vulnerable-vulnerable"]')
    .getByRole("link", { name: "Open finding trace" })
    .click();
  await expect(page).toHaveURL(
    new RegExp(
      `/findings\\?project=${vulnerable.finding.projectId}&finding=${vulnerable.finding.id}$`,
    ),
  );
  const finding = page.locator("#finding-detail");
  await expect(finding.getByRole("heading", { name: "Finding evidence" })).toBeVisible();
  await expect(finding.getByRole("heading", { name: scenario.title })).toBeVisible();
  await expect(finding.getByRole("heading", { name: "Execution timeline" })).toBeVisible();
  await expect(finding.locator("ol.trace > li")).toHaveCount(
    snapshot.findings.find((item) => item.id === vulnerable.finding!.id)!.result.events.length,
  );
  await expect(finding.getByText("Policy violation evidence").first()).toBeVisible();
  await expect(page.locator(".error")).toHaveCount(0);
});

test.describe("unknown scenario id", () => {
  test.use({ allowFailedPaths: [/^\/scenarios\/not-a-scenario$/] });

  test("unknown scenario id is not found", async ({ page }) => {
    const response = await page.goto("/scenarios/not-a-scenario");
    expect(response?.status()).toBe(404);
    await expect(page.getByRole("heading", { level: 1, name: "Scenario not found" })).toBeVisible();
    await expect(page.getByText("That id is not in the scenario catalog.")).toBeVisible();
    await expect(page.getByRole("link", { name: "Back to catalog" })).toHaveAttribute(
      "href",
      "/scenarios",
    );
  });
});
