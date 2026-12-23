import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import {
  catalogFiltersActive,
  catalogHref,
  catalogQueryFromResolved,
  filterScenarios,
  owaspQueryValue,
  owaspScenarioCounts,
  resolveCatalogFilters,
  resolveOwaspId,
} from "./filters.ts";

type Catalog = {
  owasp_llm_top10: { id: string; name: string }[];
  scenarios: {
    id: string;
    category: string;
    adapter: string;
    owasp_llm: string[];
  }[];
};

const catalog = JSON.parse(
  readFileSync(path.join(process.cwd(), "demo", "scenarios.json"), "utf8"),
) as Catalog;

const categories = [...new Set(catalog.scenarios.map((scenario) => scenario.category))];
const adapters = [...new Set(catalog.scenarios.map((scenario) => scenario.adapter))];

function resolve(params: {
  category?: string | string[];
  owasp?: string | string[];
  adapter?: string | string[];
}) {
  return resolveCatalogFilters(params, {
    categories,
    adapters,
    owaspTop10: catalog.owasp_llm_top10,
  });
}

describe("owasp query ids", () => {
  it("accepts the short 2025 id and the catalog id", () => {
    assert.equal(resolveOwaspId("LLM01", catalog.owasp_llm_top10), "LLM01:2025");
    assert.equal(resolveOwaspId("LLM01:2025", catalog.owasp_llm_top10), "LLM01:2025");
    assert.equal(resolveOwaspId("llm02", catalog.owasp_llm_top10), "LLM02:2025");
    assert.equal(owaspQueryValue("LLM08:2025"), "LLM08");
  });

  it("rejects ids that are not in the 2025 Top 10", () => {
    assert.equal(resolveOwaspId("LLM99", catalog.owasp_llm_top10), undefined);
    assert.equal(resolveOwaspId("prompt-injection", catalog.owasp_llm_top10), undefined);
  });
});

describe("catalogHref", () => {
  it("omits all and empty params", () => {
    assert.equal(catalogHref(), "/scenarios");
    assert.equal(catalogHref({ category: "all", owasp: "all", adapter: "all" }), "/scenarios");
  });

  it("writes a stable combinable query string", () => {
    assert.equal(
      catalogHref({ category: "prompt-injection" }),
      "/scenarios?category=prompt-injection",
    );
    assert.equal(catalogHref({ owasp: "LLM01:2025" }), "/scenarios?owasp=LLM01");
    assert.equal(
      catalogHref({ owasp: "LLM02", adapter: "mcp" }),
      "/scenarios?owasp=LLM02&adapter=mcp",
    );
    assert.equal(
      catalogHref({
        category: "mcp-security",
        owasp: "LLM02:2025",
        adapter: "mcp",
      }),
      "/scenarios?category=mcp-security&owasp=LLM02&adapter=mcp",
    );
  });
});

describe("resolveCatalogFilters", () => {
  it("keeps the existing category=all behavior", () => {
    const filters = resolve({ category: "all" });
    assert.equal(filters.category, "all");
    assert.equal(catalogFiltersActive(filters), false);
    assert.deepEqual(catalogQueryFromResolved(filters), {});
  });

  it("treats unknown category, owasp, and adapter values as unknown", () => {
    assert.equal(resolve({ category: "not-a-suite" }).category, "unknown");
    assert.equal(resolve({ owasp: "LLM99" }).owasp, "unknown");
    assert.equal(resolve({ adapter: "llm" }).adapter, "unknown");
  });

  it("canonicalizes a known owasp catalog id to the short query value", () => {
    const filters = resolve({ owasp: "LLM02:2025", adapter: "mcp" });
    assert.equal(filters.owasp, "LLM02:2025");
    assert.deepEqual(catalogQueryFromResolved(filters), {
      owasp: "LLM02",
      adapter: "mcp",
    });
  });

  it("uses the first value when a search param is repeated", () => {
    const filters = resolve({ category: ["prompt-injection", "mcp-security"] });
    assert.equal(filters.category, "prompt-injection");
  });
});

describe("filterScenarios", () => {
  it("returns every scenario when no filter is active", () => {
    const visible = filterScenarios(catalog.scenarios, resolve({}));
    assert.equal(visible.length, catalog.scenarios.length);
  });

  it("filters by category, owasp, and adapter together", () => {
    const categoryOnly = filterScenarios(
      catalog.scenarios,
      resolve({ category: "prompt-injection" }),
    );
    assert.ok(categoryOnly.length > 0);
    assert.ok(categoryOnly.every((scenario) => scenario.category === "prompt-injection"));

    const owaspOnly = filterScenarios(catalog.scenarios, resolve({ owasp: "LLM02" }));
    assert.equal(
      owaspOnly.length,
      catalog.scenarios.filter((scenario) => scenario.owasp_llm.includes("LLM02:2025")).length,
    );

    const adapterOnly = filterScenarios(catalog.scenarios, resolve({ adapter: "mcp" }));
    assert.equal(
      adapterOnly.length,
      catalog.scenarios.filter((scenario) => scenario.adapter === "mcp").length,
    );

    const combined = filterScenarios(
      catalog.scenarios,
      resolve({ owasp: "LLM02", adapter: "mcp" }),
    );
    assert.ok(combined.length > 0);
    assert.ok(
      combined.every(
        (scenario) =>
          scenario.adapter === "mcp" && scenario.owasp_llm.includes("LLM02:2025"),
      ),
    );
    assert.equal(
      combined.length,
      catalog.scenarios.filter(
        (scenario) =>
          scenario.adapter === "mcp" && scenario.owasp_llm.includes("LLM02:2025"),
      ).length,
    );
  });

  it("returns no rows for unknown filters or a covered-empty combination", () => {
    assert.deepEqual(filterScenarios(catalog.scenarios, resolve({ category: "not-a-suite" })), []);
    assert.deepEqual(filterScenarios(catalog.scenarios, resolve({ owasp: "not-an-owasp" })), []);
    assert.deepEqual(filterScenarios(catalog.scenarios, resolve({ adapter: "llm" })), []);
    assert.deepEqual(
      filterScenarios(
        catalog.scenarios,
        resolve({ category: "mcp-security", adapter: "local" }),
      ),
      [],
    );
  });

  it("counts scenarios for each covered OWASP category", () => {
    const counts = owaspScenarioCounts(catalog.scenarios);
    assert.equal(counts.get("LLM01:2025"), catalog.scenarios.length);
    assert.equal(counts.get("LLM04:2025") ?? 0, 0);
    assert.equal(counts.get("LLM09:2025") ?? 0, 0);
    assert.ok((counts.get("LLM02:2025") ?? 0) > 0);
  });
});
