import type { Metadata } from "next";
import catalog from "../../demo/scenarios.json";
import { Sidebar } from "../sidebar";
import type { CatalogSearchParams } from "./filters";
import { ScenarioCatalog } from "./view";

export const metadata: Metadata = {
  title: "Scenario catalog | Veyrix",
  description:
    "Every local and MCP attack scenario in the Veyrix engine catalog.",
};

export default async function Page({
  searchParams,
}: {
  searchParams: Promise<CatalogSearchParams>;
}) {
  const params = await searchParams;
  return (
    <div className="workspace">
      <Sidebar active="scenarios" />
      <main id="scenarios">
        <ScenarioCatalog
          catalog={catalog}
          category={params.category}
          owasp={params.owasp}
          adapter={params.adapter}
        />
      </main>
    </div>
  );
}
