import type { Metadata } from "next";
import catalog from "../../demo/scenarios.json";
import { Sidebar } from "../sidebar";
import { ScenarioCatalog } from "./view";

export const metadata: Metadata = {
  title: "Scenario catalog | Veyrix",
  description:
    "Every local and MCP attack scenario in the Veyrix engine catalog.",
};

export default async function Page({
  searchParams,
}: {
  searchParams: Promise<{ category?: string | string[] }>;
}) {
  const params = await searchParams;
  return (
    <div className="workspace">
      <Sidebar active="scenarios" />
      <main id="scenarios">
        <ScenarioCatalog catalog={catalog} category={params.category} />
      </main>
    </div>
  );
}
