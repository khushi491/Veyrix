import rawSnapshot from "../../demo/snapshot.json";

export type FixtureFinding = {
  id: string;
  severity: string;
  projectId: string;
};

export type FixtureOutcome = {
  variant: "vulnerable" | "hardened";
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
  configuration?: { variant?: unknown; agent_name?: unknown };
  results?: SnapshotResult[];
};

type SnapshotAgent = {
  id?: unknown;
  project_id?: unknown;
  name?: unknown;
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

function text(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

export function demoFixtureOutcomes(scenarioId: string): FixtureOutcome[] {
  const snapshot = rawSnapshot as SnapshotFile;
  const agents = snapshot.agents ?? [];
  const findings = snapshot.findings ?? [];
  const outcomes: FixtureOutcome[] = [];

  for (const run of snapshot.runs ?? []) {
    const variant = text(run.configuration?.variant);
    if (variant !== "vulnerable" && variant !== "hardened") continue;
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
      variant,
      agentName,
      status,
      finding: findingId && severity ? { id: findingId, severity, projectId } : null,
    });
  }

  outcomes.sort((a, b) => VARIANTS.indexOf(a.variant) - VARIANTS.indexOf(b.variant));
  return outcomes;
}
