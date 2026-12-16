import { Sidebar } from "../../sidebar";

export default function ScenarioNotFound() {
  return (
    <div className="workspace">
      <Sidebar active="scenarios" />
      <main id="scenario-missing">
        <header>
          <span>Workspace / Scenarios</span>
        </header>
        <section className="content">
          <div className="eyebrow">SCENARIO</div>
          <h1>Scenario not found</h1>
          <p>That id is not in the scenario catalog.</p>
          <p className="kit-links">
            <a href="/scenarios">Back to catalog</a>
          </p>
        </section>
      </main>
    </div>
  );
}
