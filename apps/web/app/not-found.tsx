import { Sidebar } from "./sidebar";

export default function NotFound() {
  return (
    <div className="workspace">
      <Sidebar />
      <main id="page-missing">
        <header>
          <span>Workspace</span>
        </header>
        <section className="content">
          <div className="eyebrow">NOT FOUND</div>
          <h1>Page not found</h1>
          <p>That page is not part of this dashboard.</p>
          <p className="kit-links">
            <a href="/">Overview</a>
            <a href="/scenarios">Back to catalog</a>
          </p>
        </section>
      </main>
    </div>
  );
}
