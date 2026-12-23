export type CatalogSearchParams = {
  category?: string | string[];
  owasp?: string | string[];
  adapter?: string | string[];
};

export type CatalogFilterQuery = {
  category?: string;
  owasp?: string;
  adapter?: string;
};

export type ResolvedCatalogFilters = {
  category: string;
  owasp: string;
  adapter: string;
  requestedCategory: string;
  requestedOwasp: string;
  requestedAdapter: string;
};

export type FilterableScenario = {
  category: string;
  adapter: string;
  owasp_llm: string[];
};

const OWASP_YEAR_SUFFIX = ":2025";

export function firstSearchParam(value: string | string[] | undefined): string {
  if (Array.isArray(value)) return value[0] ?? "";
  return value ?? "";
}

export function owaspQueryValue(id: string): string {
  return id.endsWith(OWASP_YEAR_SUFFIX) ? id.slice(0, -OWASP_YEAR_SUFFIX.length) : id;
}

export function resolveOwaspId(
  requested: string,
  top10: readonly { id: string }[],
): string | undefined {
  const needle = requested.trim();
  if (!needle) return undefined;
  const lower = needle.toLowerCase();
  return top10.find((item) => {
    const shortId = owaspQueryValue(item.id);
    return (
      item.id === needle ||
      shortId === needle ||
      item.id.toLowerCase() === lower ||
      shortId.toLowerCase() === lower
    );
  })?.id;
}

function selectedValue(
  requested: string,
  known: readonly string[],
): "all" | "unknown" | string {
  if (!requested || requested === "all") return "all";
  return known.includes(requested) ? requested : "unknown";
}

export function resolveCatalogFilters(
  params: CatalogSearchParams,
  options: {
    categories: readonly string[];
    adapters: readonly string[];
    owaspTop10: readonly { id: string }[];
  },
): ResolvedCatalogFilters {
  const requestedCategory = firstSearchParam(params.category);
  const requestedOwasp = firstSearchParam(params.owasp);
  const requestedAdapter = firstSearchParam(params.adapter);
  const resolvedOwasp = resolveOwaspId(requestedOwasp, options.owaspTop10);

  return {
    category: selectedValue(requestedCategory, options.categories),
    owasp:
      !requestedOwasp || requestedOwasp === "all"
        ? "all"
        : (resolvedOwasp ?? "unknown"),
    adapter: selectedValue(requestedAdapter, options.adapters),
    requestedCategory,
    requestedOwasp,
    requestedAdapter,
  };
}

export function catalogQueryFromResolved(
  filters: ResolvedCatalogFilters,
): CatalogFilterQuery {
  const query: CatalogFilterQuery = {};
  if (filters.category !== "all") {
    query.category =
      filters.category === "unknown" ? filters.requestedCategory : filters.category;
  }
  if (filters.owasp !== "all") {
    query.owasp =
      filters.owasp === "unknown"
        ? filters.requestedOwasp
        : owaspQueryValue(filters.owasp);
  }
  if (filters.adapter !== "all") {
    query.adapter =
      filters.adapter === "unknown" ? filters.requestedAdapter : filters.adapter;
  }
  return query;
}

export function catalogHref(query: CatalogFilterQuery = {}): string {
  const params = new URLSearchParams();
  if (query.category && query.category !== "all") {
    params.set("category", query.category);
  }
  if (query.owasp && query.owasp !== "all") {
    params.set("owasp", owaspQueryValue(query.owasp));
  }
  if (query.adapter && query.adapter !== "all") {
    params.set("adapter", query.adapter);
  }
  const encoded = params.toString();
  return encoded ? `/scenarios?${encoded}` : "/scenarios";
}

export function catalogFiltersActive(filters: ResolvedCatalogFilters): boolean {
  return (
    filters.category !== "all" || filters.owasp !== "all" || filters.adapter !== "all"
  );
}

export function filterScenarios<T extends FilterableScenario>(
  scenarios: readonly T[],
  filters: ResolvedCatalogFilters,
): T[] {
  if (
    filters.category === "unknown" ||
    filters.owasp === "unknown" ||
    filters.adapter === "unknown"
  ) {
    return [];
  }
  return scenarios.filter((scenario) => {
    if (filters.category !== "all" && scenario.category !== filters.category) {
      return false;
    }
    if (filters.adapter !== "all" && scenario.adapter !== filters.adapter) {
      return false;
    }
    if (filters.owasp !== "all" && !scenario.owasp_llm.includes(filters.owasp)) {
      return false;
    }
    return true;
  });
}

export function owaspScenarioCounts(
  scenarios: readonly FilterableScenario[],
): Map<string, number> {
  const counts = new Map<string, number>();
  for (const scenario of scenarios) {
    for (const id of scenario.owasp_llm) {
      counts.set(id, (counts.get(id) ?? 0) + 1);
    }
  }
  return counts;
}
