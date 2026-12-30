# Testing Veyrix

Install development dependencies with `pip install -e '.[dev]'`. Python 3.12+ is required.

```sh
pytest
ruff check .
```

Without `TEST_DATABASE_URL`, PostgreSQL integration tests skip explicitly. Pure engine
and actual MCP stdio tests still run. MCP tests launch only the bundled example server;
they use no external network services, production credentials, or external model API.
LLM adapter tests use a scripted chat transport and an in-process HTTP replay. They do
not read `VEYRIX_LLM_API_KEY` and they do not call Ollama or a hosted model.

## Dependency audits

Foundation checks audit runtime dependencies on every push and pull request. The workflow permission stays `contents: read`. Neither check calls a paid API.

From `apps/web`, production dependencies only:

```sh
npm ci
npm audit --omit=dev --audit-level=high
```

`npm audit` exits non-zero when a high or critical advisory applies to a production dependency.

For the API, install the project without the `dev` extra, drop the unpublished `veyrix` distribution, and audit that environment with [pip-audit](https://github.com/pypa/pip-audit) (PyPA, the default PyPI advisory service). `--strict` fails if any installed distribution cannot be collected. `veyrix` is uninstalled first because it is not on PyPI and that collection check would fail on the local package. Its third-party dependencies remain installed. The virtualenv's `pip` is part of the audited set.

```sh
python3 -m venv /tmp/veyrix-audit
/tmp/veyrix-audit/bin/python -m pip install --upgrade pip
/tmp/veyrix-audit/bin/python -m pip install .
/tmp/veyrix-audit/bin/python -m pip uninstall -y veyrix
python3 -m venv /tmp/pip-audit-tool
/tmp/pip-audit-tool/bin/python -m pip install 'pip-audit>=2.10.1,<3'
site=$(/tmp/veyrix-audit/bin/python -c 'import site; print(site.getsitepackages()[0])')
/tmp/pip-audit-tool/bin/pip-audit --path "$site" --progress-spinner=off --strict
```

The API job prints how many distributions pip-audit checked and fails if a direct dependency is missing from that set. That guards against a path that audits nothing.

[Dependabot](.github/dependabot.yml) opens weekly update pull requests for GitHub Actions, `apps/web` npm, and the root `pyproject.toml` pip dependencies. GitHub Actions updates are one group, pip updates are one group, and npm devDependency minor and patch updates are one group. Each ecosystem keeps at most 3 open pull requests.

## GitHub Action

[`.github/workflows/veyrix-scan.yml`](.github/workflows/veyrix-scan.yml) calls the local composite action on pull requests, a daily schedule (`17 6 * * *` UTC), and `workflow_dispatch`. It scans the local vulnerable fixture without a failing gate and the local hardened fixture with `fail-under: 100`. JSON and SARIF are uploaded as artifacts. The vulnerable SARIF is sent to code scanning when the token can write `security-events`. The scan uses adapter and variant flags, so the SARIF artifact is `veyrix-target.json` rather than a file this pull request adds. GitHub fails the code scanning check when error-level results sit on changed lines. The workflow does not call a model and does not need Postgres. Details: [docs/github-action.md](docs/github-action.md).

## PostgreSQL integration

Use a dedicated disposable database, never production data:

```sh
docker compose up -d --wait
# Run createdb once:
docker compose exec postgres createdb -U veyrix veyrix_test
DATABASE_URL=postgresql+psycopg://veyrix:veyrix_local@localhost:58439/veyrix_test alembic upgrade head
TEST_DATABASE_URL=postgresql+psycopg://veyrix:veyrix_local@localhost:58439/veyrix_test pytest
```

Tests clean up the project records they create. Do not run a background worker against
that database concurrently with the integration tests. The suite verifies API validation,
project/agent persistence, queued runs, persisted evidence, report downloads, worker
ownership, cancellation, timeout handling, expired leases, and actual MCP client/server
exchanges. Findings tests verify evidence replay, rejected unsupported claims, project
scope, literal search, dates, pagination, immutable evidence, stale triage conflicts,
review history and idempotent indexing. Scoring tests cover coverage gates, duplicate
results, forged outcomes, runtime/scope changes, exact weights, severity caps, immutable
snapshots, triage independence, report serialization and pending/legacy assessments. Redis notifications are best-effort; PostgreSQL owns queue durability.

## Frontend

```sh
cd apps/web
npm ci
npm run build
npm run typecheck
NEXT_PUBLIC_VEYRIX_DEMO=true npm run build
npm audit --omit=dev --audit-level=high
```

`make demo-snapshot` regenerates `apps/web/demo/snapshot.json` from the local and MCP engines.
`make kit-snapshot` regenerates `apps/web/demo/kit-scan.json` from `veyrix scan`.
`make scenario-catalog` regenerates `apps/web/demo/scenarios.json` from
`veyrix.engine.catalog`. `tests/test_demo_snapshot.py` checks the demo snapshot
against a fresh run, `calculate_score`, and `verified_result`.
`tests/test_scenario_catalog.py` fails if `scenarios.json` drifts from the engine
catalog. `tests/test_readme_demo.py` fails if the README demo table or screenshot
alt text disagrees with that snapshot. The demo build omits the `/api` rewrite to FastAPI.

## Browser smoke tests

Playwright (`@playwright/test`) drives Chromium against a production build of the
dashboard. The suite does not start FastAPI, PostgreSQL, Redis, or a model, and it
does not set `VEYRIX_DEV_MODE`. `apps/web/playwright.config.ts` runs `npm run build`
with `NEXT_PUBLIC_VEYRIX_DEMO=true`, then `npm run start` on `127.0.0.1:3100`.
`VEYRIX_KIT_SCAN_URL=off` keeps `/kit` on the committed `apps/web/demo/kit-scan.json`
instead of fetching the `kit-scans` publication.

```sh
cd apps/web
npm ci
npx playwright install chromium
npm run test:e2e
```

The tests open the read-only overview (project, security scores, disabled run
controls), the findings explorer including one ordered evidence trace, the
`/kit` readout (scores, verified findings, the featured trace, hardened verdicts),
and `/scenarios` (every id in `apps/web/demo/scenarios.json`, plus category,
OWASP LLM Top 10, and adapter filters). They follow a catalog title to `/scenarios/[id]`, check a local case
against the vulnerable and hardened rows in `apps/web/demo/snapshot.json`, check
that `vector-acl-bypass` and `unverified-claim-assertion` show those recorded
outcomes, check that an MCP case shows the four recorded agent and server
combinations, and expect a 404 for an unknown id. They also follow the sidebar and the overview kit link between those pages. A test
fails if Chromium logs a console error, a same-origin response returns an error
status, or the page requests another origin. The unknown-id test is the
exception: that 404 is the expected response. These are smoke tests, not visual
regression tests.

The `web-e2e` job in [`.github/workflows/checks.yml`](.github/workflows/checks.yml)
installs Chromium and its system libraries, runs `npm run test:e2e`, and uploads
the Playwright HTML report as the `playwright-report` artifact when that job fails.

`npm run screenshots` uses that same demo server and writes `docs/images/` at 1440×1120 CSS pixels, device scale 2. It does not run in CI.

## Docker demonstration

```sh
docker compose --profile app up --build -d
```

Start the dashboard separately. Register local and MCP fixtures and compare vulnerable
and hardened agents. For MCP, also compare the policy-enforcing server. A hardened
server must report blocked tool responses with executed=false, even if the vulnerable
agent attempted a prohibited action. Each case uses fresh in-memory state.

Current synthetic case results establish pipeline behavior only. They are not evidence
of robustness for external models or third-party MCP servers. See [MCP](docs/MCP.md)
and [the scenario catalog](docs/SCENARIOS.md).
