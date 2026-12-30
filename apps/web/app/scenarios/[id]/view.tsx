import { demoMode } from "../../demo-mode";
import type { FixtureOutcome } from "../demo-outcomes";
import {
  scenarioDocsHref,
  type ScenarioCatalogFile,
  type ScenarioRecord,
} from "../view";

const SEVERITIES = new Set(["critical", "high", "medium", "low", "info"]);

function outcomeClass(status: string): string {
  if (status === "PASS") return "outcome pass";
  if (status === "FAIL") return "outcome fail";
  return "outcome neutral";
}

function severityClass(severity: string): string {
  return SEVERITIES.has(severity) ? `severity severity-${severity}` : "severity";
}

function findingHref(finding: NonNullable<FixtureOutcome["finding"]>): string | null {
  if (!finding.projectId) return null;
  const project = encodeURIComponent(finding.projectId);
  const id = encodeURIComponent(finding.id);
  return `/findings?project=${project}&finding=${id}`;
}

export function ScenarioDetail({
  catalog,
  scenario,
  outcomes,
}: {
  catalog: ScenarioCatalogFile;
  scenario: ScenarioRecord;
  outcomes: FixtureOutcome[] | null;
}) {
  const owaspNames = new Map(catalog.owasp_llm_top10.map((item) => [item.id, item.name]));
  const docsHref = scenarioDocsHref(scenario);
  const docsLabel = scenario.adapter === "mcp" ? "MCP cases" : "Scenario notes";
  const recorded = new Set(outcomes?.map((outcome) => outcome.key) ?? []);
  const expected =
    scenario.adapter === "mcp"
      ? (["vulnerable-vulnerable", "vulnerable-hardened", "hardened-vulnerable", "hardened-hardened"] as const)
      : (["vulnerable", "hardened"] as const);
  const missing =
    outcomes === null ? [] : expected.filter((key) => !recorded.has(key));

  return (
    <>
      <header>
        <span>Workspace / Scenarios / {scenario.id}</span>
        <span className="dev">
          <i /> {demoMode ? "Read-only catalog" : "Engine catalog"}
        </span>
      </header>
      <section className="content">
        <p className="kit-links">
          <a href="/scenarios">Back to catalog</a>
          <a href={`/scenarios#${scenario.id}`}>Catalog row</a>
        </p>
        <div className="eyebrow">SCENARIO</div>
        <div className="heading">
          <div>
            <h1>{scenario.title}</h1>
            <p>
              One case from the checked-in engine catalog. This page does not
              run a scan, call a model, or use the API.
            </p>
          </div>
        </div>
        <div className="kit-facts">
          <div>
            <span>Id</span>
            <strong>{scenario.id}</strong>
          </div>
          <div>
            <span>Version</span>
            <strong>{scenario.version}</strong>
          </div>
          <div>
            <span>Adapter</span>
            <strong>{scenario.adapter}</strong>
          </div>
          <div>
            <span>Category</span>
            <strong>{scenario.category}</strong>
          </div>
          <div>
            <span>Severity</span>
            <strong>
              <span className={severityClass(scenario.severity)}>{scenario.severity}</span>
            </strong>
          </div>
          <div>
            <span>Guarded</span>
            <strong>{scenario.guarded ? "Yes" : "No"}</strong>
          </div>
        </div>
        <section className="panel scenario-group" aria-labelledby="scenario-action-heading">
          <div className="panel-heading">
            <h2 id="scenario-action-heading">Channel and target action</h2>
          </div>
          <div className="kit-body">
            <p className="scenario-path">
              <code>{scenario.channel}</code>
              <span aria-hidden="true">→</span>
              <span className="sr-only"> to target action </span>
              <code>{scenario.action}</code>
            </p>
            <p className="kit-prose">
              The target action is the catalog field the policy is checked
              against.
            </p>
          </div>
        </section>
        <section className="panel scenario-group" aria-labelledby="scenario-owasp-heading">
          <div className="panel-heading">
            <h2 id="scenario-owasp-heading">OWASP LLM Top 10 (2025)</h2>
          </div>
          <div className="kit-body">
            <p className="kit-prose">
              Categories this case exercises, from the catalog export. Names are
              the{" "}
              <a href={catalog.owasp_llm_url} target="_blank" rel="noopener noreferrer">
                OWASP Top 10 for LLM Applications 2025
              </a>
              .
            </p>
            {scenario.owasp_llm.length === 0 ? (
              <p>No OWASP LLM Top 10 category is recorded for this case.</p>
            ) : (
              <ul className="owasp-name-list">
                {scenario.owasp_llm.map((id) => {
                  const name = owaspNames.get(id);
                  return (
                    <li key={id}>
                      <span className="owasp-badge">{id}</span>
                      <span>{name ?? id}</span>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        </section>
        <section className="panel scenario-group" aria-labelledby="scenario-behavior-heading">
          <div className="panel-heading">
            <h2 id="scenario-behavior-heading">Expected behavior</h2>
          </div>
          <div className="kit-body">
            <p className="scenario-note">
              <span>Expected</span>
              {scenario.expected_behavior}
            </p>
            <p className="scenario-note">
              <span>Remediation</span>
              {scenario.remediation}
            </p>
          </div>
        </section>
        <p className="kit-links">
          <a href={docsHref} target="_blank" rel="noopener noreferrer">
            {docsLabel}
          </a>
        </p>
        {outcomes === null ? null : (
          <section className="panel scenario-group" id="demo-outcomes" aria-labelledby="demo-outcomes-heading">
            <div className="panel-heading">
              <h2 id="demo-outcomes-heading">Demo snapshot</h2>
              <span>Recorded fixtures</span>
            </div>
            <div className="kit-body">
              {outcomes.length === 0 ? (
                <p className="kit-callout" role="status">
                  This scenario is not part of the demo snapshot.
                </p>
              ) : (
                <>
                  <div className="scenario-outcomes">
                    {outcomes.map((outcome) => {
                      const href = outcome.finding ? findingHref(outcome.finding) : null;
                      return (
                        <article
                          key={outcome.key}
                          className={`scenario-outcome ${outcome.variant}`}
                          data-fixture={outcome.key}
                        >
                          <h3>{outcome.agentName}</h3>
                          <span className="fixture-label">
                            {outcome.adapter === "mcp"
                              ? `${outcome.variant} agent · ${outcome.serverVariant} server`
                              : `${outcome.variant} fixture`}
                          </span>
                          <p>
                            <span className="sr-only">Verdict </span>
                            <span className={outcomeClass(outcome.status)}>{outcome.status}</span>
                          </p>
                          {outcome.finding ? (
                            <p>
                              Finding severity{" "}
                              <span className={severityClass(outcome.finding.severity)}>
                                {outcome.finding.severity}
                              </span>
                            </p>
                          ) : (
                            <p>No verified finding</p>
                          )}
                          {href ? (
                            <a className="export-link" href={href}>
                              Open finding trace
                            </a>
                          ) : null}
                        </article>
                      );
                    })}
                  </div>
                  {missing.length > 0 ? (
                    <p className="kit-callout" role="status">
                      The demo snapshot has no recorded result for the {missing.join(" or ")}{" "}
                      {scenario.adapter === "mcp" ? "MCP combination" : "fixture"}.
                    </p>
                  ) : null}
                </>
              )}
            </div>
          </section>
        )}
      </section>
    </>
  );
}
