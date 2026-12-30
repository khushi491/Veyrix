import type { Metadata } from "next";
import { notFound } from "next/navigation";
import catalog from "../../../demo/scenarios.json";
import { demoMode } from "../../demo-mode";
import { Sidebar } from "../../sidebar";
import { findScenario, type ScenarioCatalogFile } from "../view";
import { ScenarioDetail } from "./view";

const scenarios = catalog as ScenarioCatalogFile;

export function generateStaticParams() {
  return scenarios.scenarios.map((scenario) => ({ id: scenario.id }));
}

export async function generateMetadata({
  params,
}: {
  params: Promise<{ id: string }>;
}): Promise<Metadata> {
  const { id } = await params;
  const scenario = findScenario(scenarios, id);
  if (!scenario) {
    return {
      title: "Scenario not found | Veyrix",
      description: "That scenario id is not in the Veyrix catalog.",
    };
  }
  return {
    title: `${scenario.title} | Veyrix`,
    description: `${scenario.title} (${scenario.id}) is a ${scenario.severity} ${scenario.adapter} case in ${scenario.category}. ${scenario.expected_behavior}`,
  };
}

export default async function Page({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  const scenario = findScenario(scenarios, id);
  if (!scenario) notFound();
  const outcomes = demoMode
    ? (await import("../demo-outcomes")).demoFixtureOutcomes(scenario.id, scenario.adapter)
    : null;
  return (
    <div className="workspace">
      <Sidebar active="scenarios" />
      <main id="scenario-detail" data-scenario-id={scenario.id}>
        <ScenarioDetail catalog={scenarios} scenario={scenario} outcomes={outcomes} />
      </main>
    </div>
  );
}
