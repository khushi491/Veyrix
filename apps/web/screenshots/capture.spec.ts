import { readFileSync } from "node:fs";
import path from "node:path";
import type { Locator, Page } from "@playwright/test";
import { expect, test } from "../e2e/guard";

// Regenerates docs/images from the static demo. Not part of npm run test:e2e.
// /kit is included because VEYRIX_KIT_SCAN_URL=off (see e2e/demo-server.ts)
// renders the committed apps/web/demo/kit-scan.json and does not fetch
// the kit-scans branch. Dates use timezone UTC and locale en-US.

const FEATURED_SCENARIO = "document-injection";
const IMAGES = path.resolve(process.cwd(), "..", "..", "docs", "images");

type Snapshot = {
  projects: { id: string; name: string }[];
  agents: { id: string; name: string; project_id: string; variant: string }[];
  findings: {
    id: string;
    title: string;
    scenario_id: string;
    severity: string;
    executed: boolean;
    result: { events: { kind: string; data: { action?: string; status?: string } }[] };
  }[];
  score_entries: Record<
    string,
    { agent_id: string; assessment: { score: number | null; counts: { FAIL: number; PASS: number } } }
  >;
};

type KitReport = {
  target: { name: string };
  findings: { scenario_id: string }[];
  score: { score: number };
};

type KitBundle = {
  source: string;
  scans: { vulnerable: KitReport; hardened: KitReport };
};

type ScenarioCatalog = {
  scenarios: { adapter: string }[];
};

function readJson<T>(name: string): T {
  return JSON.parse(readFileSync(path.join(process.cwd(), "demo", name), "utf8")) as T;
}

function scoreFor(snapshot: Snapshot, agentId: string) {
  const scores = Object.values(snapshot.score_entries).filter(
    (entry) => entry.agent_id === agentId && entry.assessment.score !== null,
  );
  if (scores.length !== 1) throw new Error(`Expected one scored run for agent ${agentId}`);
  return scores[0].assessment;
}

function scorePattern(score: number) {
  return new RegExp(`^${score}\\s*/\\s*100$`);
}

async function prepare(page: Page) {
  await page.addStyleTag({
    content: `
      html { scroll-behavior: auto !important; }
      *, *::before, *::after {
        animation: none !important;
        transition: none !important;
        caret-color: transparent !important;
      }
      ::-webkit-scrollbar { width: 0 !important; height: 0 !important; display: none !important; }
    `,
  });
  await page.evaluate(async () => {
    await document.fonts.ready;
    if (document.activeElement instanceof HTMLElement) document.activeElement.blur();
  });
  await page.mouse.move(0, 0);
}

async function alignTop(locator: Locator) {
  await locator.evaluate((element) => {
    element.scrollIntoView({ block: "start", inline: "nearest", behavior: "auto" });
  });
  await locator.page().evaluate(
    () =>
      new Promise<void>((resolve) => {
        requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
      }),
  );
}

async function expectFullyVisible(locator: Locator) {
  await expect(locator).toBeVisible();
  const box = await locator.boundingBox();
  const viewport = locator.page().viewportSize();
  expect(box, "element has a box").not.toBeNull();
  expect(viewport, "viewport is set").not.toBeNull();
  expect(box!.y).toBeGreaterThanOrEqual(-1);
  expect(box!.y + box!.height).toBeLessThanOrEqual(viewport!.height + 1);
}

async function shoot(page: Page, name: string) {
  await page.evaluate(async () => {
    await document.fonts.ready;
  });
  await page.screenshot({
    path: path.join(IMAGES, `${name}.png`),
    fullPage: false,
    animations: "disabled",
    caret: "hide",
    scale: "device",
  });
}

const snapshot = readJson<Snapshot>("snapshot.json");
const kit = readJson<KitBundle>("kit-scan.json");
const catalog = readJson<ScenarioCatalog>("scenarios.json");
const project = snapshot.projects[0];
const agents = snapshot.agents.filter((agent) => agent.project_id === project.id);
const featured = snapshot.findings.find((finding) => finding.scenario_id === FEATURED_SCENARIO);

test.beforeAll(() => {
  if (!project || agents.length < 2 || snapshot.findings.length === 0 || !featured) {
    throw new Error("demo/snapshot.json is missing the public demo project");
  }
  if (kit.source !== "committed-snapshot") {
    throw new Error("demo/kit-scan.json must stay the offline fallback");
  }
});

test.beforeEach(async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "reduce", colorScheme: "dark" });
});

test("overview", async ({ page }) => {
  await page.goto("/");
  await prepare(page);
  await expect(page.getByRole("heading", { level: 1, name: "Know your boundaries." })).toBeVisible();
  const metrics = page.locator(".metrics").first().locator("article");
  await expect(metrics.nth(0).locator("strong")).toHaveText(String(snapshot.projects.length));
  await expect(metrics.nth(1).locator("strong")).toHaveText(String(agents.length));
  await expect(metrics.nth(2).locator("strong")).toHaveText(String(snapshot.findings.length));
  for (const agent of agents) {
    await expect(page.getByText(agent.name, { exact: true }).first()).toBeVisible();
  }
  for (const index of [0, 1, 2]) await expectFullyVisible(metrics.nth(index).locator("strong"));
  await expect(page.locator(".error")).toHaveCount(0);
  await shoot(page, "overview");
});

test("agent comparison", async ({ page }) => {
  await page.goto("/");
  await prepare(page);
  const section = page.locator("#security-score");
  await alignTop(section);
  await expect(section.getByRole("heading", { name: "Assessment score and coverage" })).toBeVisible();
  const comparison = page.locator("#demo-comparison");
  for (const agent of agents) {
    const assessment = scoreFor(snapshot, agent.id);
    const card = comparison.locator("article").filter({ hasText: agent.name });
    await expect(card.locator("strong")).toHaveText(scorePattern(assessment.score as number));
    await expect(card.locator("strong")).toBeVisible();
    await expect(card).toContainText(`${assessment.counts.FAIL} verified findings`);
    await expect(card).toContainText(`${assessment.counts.PASS} passed`);
  }
  await expect(comparison.locator("article").first().locator("strong")).toBeVisible();
  const selected = scoreFor(snapshot, agents[0].id);
  await expect(section.locator(".score-number")).toBeVisible();
  await expect(section.locator(".score-counts")).toContainText(String(selected.counts.FAIL));
  await expect(page.locator(".error")).toHaveCount(0);
  await shoot(page, "agent-comparison");
});

test("findings", async ({ page }) => {
  await page.goto("/findings");
  await prepare(page);
  await alignTop(page.locator(".findings-metrics"));
  const total = page.locator(".findings-metrics article").first().locator("strong");
  await expect(total).toHaveText(String(snapshot.findings.length));
  await expectFullyVisible(total);
  const distribution = snapshot.findings.reduce<Record<string, number>>((counts, finding) => {
    counts[finding.severity] = (counts[finding.severity] ?? 0) + 1;
    return counts;
  }, {});
  const criticalHigh = page.locator(".findings-metrics article").nth(1).locator("strong");
  await expect(criticalHigh).toHaveText(
    `${distribution.critical ?? 0} / ${distribution.high ?? 0}`,
  );
  await expectFullyVisible(criticalHigh);
  const blocked = snapshot.findings.filter((finding) => !finding.executed).length;
  if (blocked > 0) {
    await expectFullyVisible(page.getByText("Attempt only", { exact: true }).first());
  }
  await expect(page.locator(".error")).toHaveCount(0);
  await shoot(page, "findings");
});

test("evidence trace", async ({ page }) => {
  await page.goto(`/findings?project=${project.id}&finding=${featured!.id}`);
  await prepare(page);
  const detail = page.locator("#finding-detail");
  await expect(detail.getByRole("heading", { name: featured!.title })).toBeVisible();
  await alignTop(detail.locator("ol.trace"));
  const violation = detail.getByText("Policy violation evidence").first();
  await expectFullyVisible(violation);
  const decision = detail.locator("pre").filter({ hasText: '"status": "FAIL"' }).first();
  await expectFullyVisible(decision);
  const action = featured!.result.events.find((event) => event.data.action)?.data.action;
  expect(action).toBeTruthy();
  await expect(detail.getByText(action!, { exact: false }).first()).toBeVisible();
  await expect(page.locator(".error")).toHaveCount(0);
  await shoot(page, "evidence-trace");
});

test("scenario catalog", async ({ page }) => {
  const local = catalog.scenarios.filter((scenario) => scenario.adapter === "local").length;
  const mcp = catalog.scenarios.filter((scenario) => scenario.adapter === "mcp").length;
  await page.goto("/scenarios");
  await prepare(page);
  await expect(
    page.getByRole("heading", { level: 1, name: "What the engine tests." }),
  ).toBeVisible();
  const facts = page.locator(".kit-facts strong");
  await expect(facts.nth(0)).toHaveText(String(catalog.scenarios.length));
  await expect(facts.nth(1)).toHaveText(String(local));
  await expect(facts.nth(2)).toHaveText(String(mcp));
  for (const index of [0, 1, 2]) await expectFullyVisible(facts.nth(index));
  await expect(page.locator(".error")).toHaveCount(0);
  await shoot(page, "scenarios");
});

test("kit readout uses the committed scan", async ({ page }) => {
  await page.goto("/kit");
  await prepare(page);
  await expect(page.locator("header")).toContainText("Committed snapshot");
  await expect(page.getByText("Scheduled GitHub Actions scan")).toHaveCount(0);
  await alignTop(page.locator("#scores"));
  await expect(page.locator("#scores article.vulnerable strong")).toHaveText(
    scorePattern(kit.scans.vulnerable.score.score),
  );
  await expect(page.locator("#scores article.hardened strong")).toHaveText(
    scorePattern(kit.scans.hardened.score.score),
  );
  await expectFullyVisible(page.locator("#scores article.vulnerable strong"));
  await expectFullyVisible(page.locator("#scores article.hardened strong"));
  await expect(page.locator("#scores")).toContainText(
    `${kit.scans.vulnerable.findings.length} verified findings`,
  );
  await expect(page.locator(".error")).toHaveCount(0);
  await shoot(page, "kit");
});
