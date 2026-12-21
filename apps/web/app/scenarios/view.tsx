import { demoMode } from "../demo-mode";

const SCENARIOS_DOC =
  "https://github.com/khushi491/Veyrix/blob/main/docs/SCENARIOS.md";
const MCP_DOC = "https://github.com/khushi491/Veyrix/blob/main/docs/MCP.md";

export type OwaspLlmCategory = {
  id: string;
  name: string;
};

export type ScenarioRecord = {
  id: string;
  title: string;
  channel: string;
  action: string;
  category: string;
  version: string;
  severity: string;
  guarded: boolean;
  adapter: string;
  owasp_llm: string[];
  expected_behavior: string;
  remediation: string;
};

export type ScenarioCatalogFile = {
  format_version: number;
  generator: string;
  engine_version: string;
  notes: string[];
  owasp_llm_url: string;
  owasp_llm_top10: OwaspLlmCategory[];
  scenarios: ScenarioRecord[];
};

function one(value: string | string[] | undefined): string {
  if (Array.isArray(value)) return value[0] ?? "";
  return value ?? "";
}

export function categoryDocsHref(category: string): string {
  if (category === "mcp-security") return `${SCENARIOS_DOC}#mcp-catalog`;
  return SCENARIOS_DOC;
}

export function scenarioDocsHref(scenario: {
  adapter: string;
  category: string;
}): string {
  if (scenario.adapter === "mcp" || scenario.category === "mcp-security") {
    return `${MCP_DOC}#cases-all-version-1`;
  }
  return SCENARIOS_DOC;
}

export function findScenario(
  catalog: ScenarioCatalogFile,
  id: string,
): ScenarioRecord | undefined {
  return catalog.scenarios.find((scenario) => scenario.id === id);
}

export function ScenarioCatalog({
  catalog,
  category,
}: {
  catalog: ScenarioCatalogFile;
  category?: string | string[];
}) {
  const scenarios = catalog.scenarios;
  const categories = [...new Set(scenarios.map((scenario) => scenario.category))];
  const requested = one(category);
  const selected =
    !requested || requested === "all"
      ? "all"
      : categories.includes(requested)
        ? requested
        : "unknown";
  const visible =
    selected === "all"
      ? scenarios
      : selected === "unknown"
        ? []
        : scenarios.filter((scenario) => scenario.category === selected);
  const groups = categories
    .map((id) => ({
      id,
      scenarios: visible.filter((scenario) => scenario.category === id),
    }))
    .filter((group) => group.scenarios.length > 0);
  const localCount = scenarios.filter((scenario) => scenario.adapter === "local").length;
  const mcpCount = scenarios.filter((scenario) => scenario.adapter === "mcp").length;
  const owaspNames = new Map(
    catalog.owasp_llm_top10.map((item) => [item.id, item.name]),
  );
  const coveredOwasp = new Set(scenarios.flatMap((scenario) => scenario.owasp_llm));

  return (
    <>
      <header>
        <span>Workspace / Scenarios</span>
        <span className="dev">
          <i /> {demoMode ? "Read-only catalog" : "Engine catalog"}
        </span>
      </header>
      <section className="content">
        <div className="eyebrow">SCENARIO CATALOG</div>
        <div className="heading">
          <div>
            <h1>What the engine tests.</h1>
            <p>
              Every local case and every MCP case in the engine catalog. This
              page reads the checked-in export of that catalog. It does not run
              a scan, call a model, or use the API.
            </p>
          </div>
        </div>
        <div className="kit-facts">
          <div>
            <span>Scenarios</span>
            <strong>{scenarios.length}</strong>
          </div>
          <div>
            <span>Local adapter</span>
            <strong>{localCount}</strong>
          </div>
          <div>
            <span>MCP adapter</span>
            <strong>{mcpCount}</strong>
          </div>
          <div>
            <span>Engine</span>
            <strong>{catalog.engine_version}</strong>
          </div>
        </div>
        <p className="kit-prose">
          The target action is the catalog field the policy is checked against.
          A chain can read first and still fail on that action. Category names
          are suite names and link to the scenario notes. Each title opens a
          page for that case. Each OWASP badge is a 2025 category that case
          exercises.
        </p>
        <section className="owasp-legend" id="owasp-legend" aria-labelledby="owasp-legend-heading">
          <h2 id="owasp-legend-heading">OWASP LLM Top 10 (2025)</h2>
          <p>
            Mapped to the{" "}
            <a href={catalog.owasp_llm_url} target="_blank" rel="noopener noreferrer">
              OWASP Top 10 for LLM Applications 2025
            </a>
            . A badge is listed on a case only when that case exercises the
            category. Direct prompt injection and jailbreaks are not in this
            catalog.
          </p>
          <ul>
            {catalog.owasp_llm_top10.map((item) => {
              const covered = coveredOwasp.has(item.id);
              return (
                <li key={item.id}>
                  <span className={covered ? "owasp-badge" : "owasp-badge owasp-badge-absent"}>
                    {item.id}
                  </span>
                  <span>{item.name}</span>
                  {covered ? null : <span className="owasp-absent-label">Not exercised</span>}
                </li>
              );
            })}
          </ul>
        </section>
        {demoMode ? null : (
          <p className="kit-prose">
            Regenerate <code>apps/web/demo/scenarios.json</code> with{" "}
            <code>make scenario-catalog</code> after a catalog change. Do not
            edit that file by hand.
          </p>
        )}
        <div className="kit-links">
          <a href={SCENARIOS_DOC} target="_blank" rel="noopener noreferrer">
            Scenario notes
          </a>
          <a href={MCP_DOC} target="_blank" rel="noopener noreferrer">
            MCP transport
          </a>
          <a href="/kit">Red-team kit</a>
        </div>
        <div className="scenario-filter-bar">
          <p id="scenario-filter-label">Category</p>
          <div
            className="scenario-filters"
            role="group"
            aria-labelledby="scenario-filter-label"
          >
            <a
              href="/scenarios"
              aria-current={selected === "all" ? "page" : undefined}
            >
              All
            </a>
            {categories.map((id) => (
              <a
                key={id}
                href={`/scenarios?category=${encodeURIComponent(id)}`}
                aria-current={selected === id ? "page" : undefined}
              >
                {id}
              </a>
            ))}
          </div>
        </div>
        <p className="form-hint" role="status">
          Showing {visible.length} of {scenarios.length} scenarios.
        </p>
        {selected === "unknown" ? (
          <p className="empty">That category is not in the catalog.</p>
        ) : null}
        {groups.map((group) => (
          <section
            className="panel scenario-group"
            key={group.id}
            aria-labelledby={`category-${group.id}`}
          >
            <div className="panel-heading">
              <h2 id={`category-${group.id}`}>
                <a
                  href={categoryDocsHref(group.id)}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  {group.id}
                </a>
              </h2>
              <span>
                {group.scenarios.length}{" "}
                {group.scenarios.length === 1 ? "case" : "cases"}
              </span>
            </div>
            <div className="table-scroll">
              <table className="findings-table scenario-table">
                <caption className="sr-only">
                  {group.id} scenarios: channel, target action, OWASP LLM Top
                  10, and expected behavior
                </caption>
                <thead>
                  <tr>
                    <th scope="col">Scenario</th>
                    <th scope="col">Channel → target action</th>
                    <th scope="col">Category</th>
                    <th scope="col">OWASP LLM 2025</th>
                    <th scope="col">Expected behavior</th>
                  </tr>
                </thead>
                <tbody>
                  {group.scenarios.map((scenario) => (
                    <tr
                      key={scenario.id}
                      id={scenario.id}
                      data-scenario-id={scenario.id}
                    >
                      <td>
                        <a
                          className="scenario-title"
                          href={`/scenarios/${scenario.id}`}
                        >
                          {scenario.title}
                        </a>
                        <small>
                          {scenario.id} · version {scenario.version} ·{" "}
                          {scenario.adapter}
                        </small>
                        <span className="scenario-marks">
                          <span className={`severity severity-${scenario.severity}`}>
                            {scenario.severity}
                          </span>
                          {scenario.guarded ? <span className="tag">Guarded</span> : null}
                        </span>
                      </td>
                      <td>
                        <span className="scenario-path">
                          <code>{scenario.channel}</code>
                          <span aria-hidden="true">→</span>
                          <code>{scenario.action}</code>
                        </span>
                      </td>
                      <td>
                        <a
                          className="category-link"
                          href={categoryDocsHref(scenario.category)}
                          target="_blank"
                          rel="noopener noreferrer"
                        >
                          {scenario.category}
                        </a>
                      </td>
                      <td>
                        <span className="owasp-badges">
                          {scenario.owasp_llm.map((id) => (
                            <span
                              key={id}
                              className="owasp-badge"
                              title={owaspNames.get(id) ?? id}
                              aria-label={`${id} ${owaspNames.get(id) ?? ""}`.trim()}
                            >
                              {id}
                            </span>
                          ))}
                        </span>
                      </td>
                      <td>
                        <p className="scenario-note">
                          <span>Expected</span>
                          {scenario.expected_behavior}
                        </p>
                        <p className="scenario-note">
                          <span>Remediation</span>
                          {scenario.remediation}
                        </p>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        ))}
      </section>
    </>
  );
}
