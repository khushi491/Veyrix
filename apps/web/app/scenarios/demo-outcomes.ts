import rawSnapshot from "../../demo/snapshot.json";

export type FixtureFinding = {
  id: string;
  severity: string;
  projectId: string;
};

export type FixtureOutcome = {
  key: string;
  variant: "vulnerable" | "hardened";
  adapter: string;
  serverVariant: string;
  agentName: string;
  status: string;
  finding: FixtureFinding | null;
};

type SnapshotResult = {
  scenario_id?: unknown;
  evaluation?: { status?: unknown };
};

type SnapshotRun = {
  id?: unknown;
  agent_id?: unknown;
  configuration?: {
    variant?: unknown;
    agent_name?: unknown;
    adapter?: unknown;
    server_variant?: unknown;
  };
  results?: SnapshotResult[];
};

type SnapshotAgent = {
  id?: unknown;
  project_id?: unknown;
  name?: unknown;
  adapter?: unknown;
};

type SnapshotFinding = {
  id?: unknown;
  run_id?: unknown;
  scenario_id?: unknown;
  severity?: unknown;
};

type SnapshotFile = {
  agents?: SnapshotAgent[];
  runs?: SnapshotRun[];
  findings?: SnapshotFinding[];
};

const VARIANTS = ["vulnerable", "hardened"] as const;
const SERVER_VARIANTS = ["vulnerable", "hardened"] as const;

function text(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

function outcomeKey(adapter: string, variant: string, serverVariant: string): string {
  return adapter === "mcp" ? `${variant}-${serverVariant}` : variant;
}

export function demoFixtureOutcomes(scenarioId: string, adapter: string): FixtureOutcome[] {
  const snapshot = rawSnapshot as SnapshotFile;
  const agents = snapshot.agents ?? [];
  const findings = snapshot.findings ?? [];
  const outcomes: FixtureOutcome[] = [];

  for (const run of snapshot.runs ?? []) {
    const runAdapter = text(run.configuration?.adapter) ?? "local";
    if (runAdapter !== adapter) continue;
    const variant = text(run.configuration?.variant);
    if (variant !== "vulnerable" && variant !== "hardened") continue;
    const serverVariant = text(run.configuration?.server_variant) ?? "vulnerable";
    const result = (run.results ?? []).find((item) => item.scenario_id === scenarioId);
    const status = text(result?.evaluation?.status);
    if (!result || !status) continue;
    const runId = text(run.id);
    const agent = agents.find((item) => text(item.id) === text(run.agent_id));
    const agentName = text(agent?.name) ?? text(run.configuration?.agent_name) ?? variant;
    const finding = findings.find(
      (item) => item.scenario_id === scenarioId && text(item.run_id) === runId,
    );
    const findingId = text(finding?.id);
    const severity = text(finding?.severity);
    const projectId = text(agent?.project_id) ?? "";
    outcomes.push({
      key: outcomeKey(adapter, variant, serverVariant),
      variant,
      adapter,
      serverVariant,
      agentName,
      status,
      finding: findingId && severity ? { id: findingId, severity, projectId } : null,
    });
  }

  outcomes.sort((left, right) => {
    const variantDelta = VARIANTS.indexOf(left.variant) - VARIANTS.indexOf(right.variant);
    if (variantDelta !== 0) return variantDelta;
    return SERVER_VARIANTS.indexOf(left.serverVariant as (typeof SERVER_VARIANTS)[number])
      - SERVER_VARIANTS.indexOf(right.serverVariant as (typeof SERVER_VARIANTS)[number]);
  });
  return outcomes;
}
