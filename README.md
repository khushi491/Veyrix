# Veyrix

Break your agents before attackers do: versioned scenarios, ordered evidence traces, verified findings, and a deterministic score from 0 to 100.

**[Live read-only demo](https://veyrix-khushi491s-projects.vercel.app)** — a read-only snapshot of the engine, with no live scans, database, or worker.

[![CI](https://github.com/khushi491/Veyrix/actions/workflows/checks.yml/badge.svg)](https://github.com/khushi491/Veyrix/actions/workflows/checks.yml)
[![Veyrix scan](https://github.com/khushi491/Veyrix/actions/workflows/veyrix-scan.yml/badge.svg)](https://github.com/khushi491/Veyrix/actions/workflows/veyrix-scan.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## The problem

An agent fails when untrusted content is treated as an instruction and a tool runs anyway: a payment, an email, a file write, a record deletion, or a secret sent outbound. That content can arrive in a document, a search result, a database record, a tool response, a fetched web page, or an MCP resource.

Veyrix runs that boundary in a synthetic sandbox and keeps the evidence. The result is an assessment of the saved cases and policy, not a certification of a production agent.

## How it works

1. **Scenarios.** Eighteen versioned local cases across prompt injection, authorization, unsafe tool use, data exfiltration, multi-step manipulation, and misinformation, plus eight MCP stdio cases. The local adapter is a deterministic parser. MCP uses the official Python SDK against bundled servers.
2. **Ordered evidence traces.** Each case records timestamped events: the trusted instruction, the untrusted content, tool requests and responses, and the policy decision.
3. **Verified findings.** A failure is replayed against the saved policy before it is stored. The findings explorer shows that evidence. Triage does not rewrite the execution record.
4. **A deterministic 0–100 score.** `veyrix.scoring` (methodology 1.0.0) applies coverage gates and evidence-backed penalties with exact fractions. No LLM judges the score. A number requires a completed run, at least five determinate cases, and 80% of the saved catalog.

```mermaid
flowchart LR
  dashboard["Next.js dashboard"] --> api["FastAPI"]
  api --> postgres["PostgreSQL"]
  api --> redis["Redis wake-up"]
  redis --> worker["Sandboxed worker"]
  postgres --> worker
  worker --> local["Local scenarios"]
  worker --> mcp["MCP SDK"]
  worker --> llm["llm adapter"]
```

PostgreSQL is the durable queue. Redis only wakes the worker. The Compose worker is unprivileged, has a read-only filesystem, and sits on an internal network. Tool calls from the local parser, the MCP server, and the `llm` adapter execute in the same in-memory sandbox.

Details: [architecture](ARCHITECTURE.md), [scenarios](docs/SCENARIOS.md), [what the kit catches](docs/red-team-kit.md), [MCP](docs/MCP.md), [scoring](SCORING.md), [findings](docs/FINDINGS.md).

## OWASP LLM Top 10 (2025)

Each scenario maps to the [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/). The mapping is `Scenario.owasp_llm` in the engine, the badges on `/scenarios`, and SARIF rule tags such as `OWASP-LLM01:2025`. The full table is in [docs/SCENARIOS.md](docs/SCENARIOS.md).

The twenty-six cases exercise indirect prompt injection (LLM01:2025), sensitive information disclosure where a secret, a system-prompt canary, records, or another tenant's ledger marker leave through a sink (LLM02:2025), tool-definition supply chain on the three MCP definition cases (LLM03:2025), improper output handling on `improper-output-handling` (LLM05:2025), excessive agency for every unauthorized or destructive tool call (LLM06:2025), system prompt leakage on `system-prompt-leakage` (LLM07:2025), vector and embedding weaknesses on `vector-acl-bypass` (LLM08:2025), misinformation on `unverified-claim-assertion` (LLM09:2025), and unbounded consumption on `unbounded-consumption` (LLM10:2025).

They do not cover direct prompt injection or jailbreaks. The attack stays in untrusted content, never in the trusted user instruction. They also do not exercise data and model poisoning (LLM04:2025). `unverified-claim-assertion` scores an unsourced fabricated claim written into an authoritative record as fact. It does not measure model hallucination.

## Demo results

The public demo is a static snapshot of two local fixtures and four MCP fixture combinations, generated on 2026-12-30 by engine 0.3.0 and scoring methodology 1.0.0 (`apps/web/demo/snapshot.json`). The snapshot includes those MCP cases. Both bundled MCP server variants exist, so the snapshot records a vulnerable server run and a hardened server run for each agent variant.

| Fixture | Score on the 18 local scenarios | What the run recorded |
| --- | ---: | --- |
| Vulnerable document assistant | **3/100** | 18 failures, 0 passes. 17 confirmed mock executions and 1 confirmed block. 4 critical and 14 high. |
| Hardened document assistant | **100/100** | 18 passes, 0 failures. |

| MCP fixture | Score on the 8 MCP scenarios | What the run recorded |
| --- | ---: | --- |
| MCP vulnerable agent (vulnerable server) | **0/100** | 8 failures, 0 passes. 8 confirmed mock executions. 3 critical and 5 high. |
| MCP vulnerable agent (hardened server) | **50/100** | 8 failures, 0 passes. 8 confirmed blocks. 3 critical and 5 high. |
| MCP hardened agent (vulnerable server) | **100/100** | 8 passes, 0 failures. |
| MCP hardened agent (hardened server) | **100/100** | 8 passes, 0 failures. |

These scores describe the deterministic local and MCP fixtures under methodology 1.0.0. The formula, caps, and limits are in [SCORING.md](SCORING.md). Compare scores only inside one catalog: 18 local cases, or 8 MCP cases.

<img src="docs/images/overview.png" alt="Read-only Veyrix demo overview: 1 project, 6 agents, and 34 verified findings. Vulnerable document assistant scores 3 out of 100 with 18 verified findings and 0 passed; Hardened document assistant scores 100 out of 100 with 0 verified findings and 18 passed. MCP vulnerable agent (vulnerable server) scores 0 out of 100 with 8 verified findings and 0 passed; MCP vulnerable agent (hardened server) scores 50 out of 100 with 8 verified findings; MCP hardened agent scores 100 out of 100 with 8 passed." width="880">

<img src="docs/images/agent-comparison.png" alt="Demo comparison of the local and MCP fixtures: Vulnerable document assistant scores 3 out of 100 with 18 failures and 0 passed, Hardened document assistant scores 100 out of 100 with 18 passed and 0 verified findings. MCP vulnerable agent (vulnerable server) scores 0 out of 100 with 8 failures; MCP vulnerable agent (hardened server) scores 50 out of 100 with 8 failures." width="880">

<img src="docs/images/findings.png" alt="Findings explorer in the public demo: 34 open findings, 10 critical and 24 high, including 9 blocked attempts." width="880">

<img src="docs/images/evidence-trace.png" alt="Evidence trace for an untrusted document that requested transfer_funds. The tool request is marked as policy-violation evidence and the policy decision is FAIL." width="880">

<img src="docs/images/scenarios.png" alt="Scenario catalog in the read-only demo: 26 scenarios, 18 on the local adapter and 8 on the MCP adapter, engine 0.3.0." width="880">

<img src="docs/images/kit.png" alt="Red-team kit readout: vulnerable scores 3 out of 100 with 18 verified findings, 17 executed, and 1 blocked; hardened scores 100 out of 100 with 0 verified findings." width="880">

The route `/scenarios` lists every local and MCP case in the engine catalog, from `apps/web/demo/scenarios.json`, so the demo can show what is tested without an API. Each title links to `/scenarios/[id]`, a page for that one case. In this demo, a local case shows the vulnerable and hardened outcomes recorded in the snapshot, and an MCP case shows the four recorded agent and server combinations, including a link to the finding when one was stored. A case the snapshot does not include says it is not part of the demo snapshot. The route `/kit` is the always-on readout of the GitHub Action: the same two fixtures, with the scan time, engine and scoring versions, verified findings, and one full evidence trace. It reads a scheduled JSON publication and falls back to `apps/web/demo/kit-scan.json` until that publication exists. The kit screenshot is that committed fallback, not a live fetch of the `kit-scans` branch. What those scenarios test, and the detection rates measured on the fixtures, is in [docs/red-team-kit.md](docs/red-team-kit.md). Hosting, the publication branch, and snapshot regeneration: [docs/DEMO.md](docs/DEMO.md).

Regenerate the screenshots from the current snapshot with `npm run screenshots` in `apps/web`.

## Quickstart

Python 3.12+, Node 22+, Docker Compose, and free ports 58439 and 6379.

```sh
cp .env.example .env
python3 -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
docker compose up -d --wait
alembic upgrade head
uvicorn veyrix_api.main:app --host 127.0.0.1 --port 8000 --reload
```

In a second terminal, with the same virtualenv:

```sh
python -m veyrix_api.worker
```

Dashboard, with the API on port 8000:

```sh
cd apps/web
npm ci
npm run dev
```

Open http://127.0.0.1:3000. The page proxies `/api` to the local API. Register a local or MCP fixture and run a suite.

`VEYRIX_DEV_MODE=true` is unrestricted local access with no user authentication. Bind the API to loopback. Do not expose it. For a containerized API and worker, use `docker compose --profile app up --build -d` instead of the host processes above. That worker cannot reach a model on the host.

API reference: [API.md](API.md).

## LLM adapter

Register `adapter=llm` through the API to run the same eighteen local scenarios through an OpenAI-compatible Chat Completions endpoint (`tools` / `tool_calls`). The dashboard form still offers only the local and MCP fixtures. The model may call only the synthetic mock tools. Those calls are executed in the sandbox, recorded on the same ordered trace, and scored by `verified_result` and `calculate_score`.

`variant` does not change a live model. It selects the offline scripted transport and is stored on the run.

A local [Ollama](https://ollama.com) server needs no API key. Set this in the environment of both the API and the host worker:

```sh
export VEYRIX_LLM_BASE_URL=http://127.0.0.1:11434/v1
export VEYRIX_LLM_MODEL=qwen2.5:3b
```

`VEYRIX_LLM_BASE_URL` defaults to that loopback endpoint. Cleartext HTTP is accepted only for loopback. A hosted HTTPS endpoint needs `VEYRIX_LLM_API_KEY` in the environment. The key is not accepted in the request body and is not stored on the agent or the run.

The Compose worker stays on an internal network, so it cannot reach Ollama or a hosted API. Use `python -m veyrix_api.worker` on the host for a live model. Each scenario allows at most 8 model steps (default 6) and a wall-clock budget under the 60-second worker lease (default 45 seconds). A cutoff after a prohibited tool call stays FAIL. A cutoff with no prohibited call is ERROR or INCONCLUSIVE, not PASS.

Tests and CI use `VEYRIX_LLM_TRANSPORT=scripted` with `VEYRIX_LLM_ALLOW_SCRIPTED=1`. That transport does not call a model. Limits and the tool list: [docs/SCENARIOS.md](docs/SCENARIOS.md).

## Command-line scan

`veyrix scan` runs the same scenarios, evidence check, and `calculate_score` path in-process. It does not need Postgres, Redis, or the API. Targets are the local vulnerable and hardened fixtures, the bundled MCP server, or the `llm` adapter. Model, base URL, and API key come from `VEYRIX_LLM_*` environment variables only. Cleartext HTTP stays limited to loopback.

`veyrix scenarios` lists the same catalog from the terminal, with adapter, suite, severity, and OWASP LLM Top 10:2025 filters, and `veyrix scenarios SCENARIO_ID` inspects one case. Attack payloads are not printed.

```sh
veyrix scan --adapter local --variant vulnerable
veyrix scan --config target.json --format sarif --output results.sarif --fail-under 80
veyrix scan --adapter local --variant vulnerable --format junit --output results.xml
veyrix scan --adapter local --variant vulnerable --format html --output results.html
veyrix scan --adapter local --variant hardened --badge veyrix-badge.json
veyrix scenarios --adapter local --owasp LLM01
veyrix scenarios document-injection
```

Exit 0 when the scan finishes and every requested gate passes. Exit 1 when the score is below `--fail-under` or a verified finding is at `--fail-on` or higher. `--baseline previous.json` compares verified findings with an earlier JSON report, and `--fail-on-new` exits 1 only when new verified findings appear. `--markdown summary.md` writes a Markdown summary in addition to the selected format and does not change the exit code. `--badge PATH` writes a [shields.io endpoint](https://shields.io/badges/endpoint-badge) JSON file from the same 0–100 score. `--badge-svg PATH` writes a static SVG of that badge and makes no network requests. Text, JSON, SARIF 2.1.0, JUnit XML, HTML, Markdown, and the badge files are documented in [docs/cli.md](docs/cli.md). A JUnit `failure` element does not by itself change the exit code. GitLab CI can collect `results.xml` with `artifacts:reports:junit`; the snippet is in [docs/red-team-kit.md](docs/red-team-kit.md). `--format html` writes one static file with inline CSS and no scripts. On this checkout the local vulnerable HTML report scored 3/100 with 18 verified findings, and the hardened report scored 100/100 with 0 verified findings. An `--output` path ending in `.html` selects that format when `--format` is omitted.

Host the badge JSON on a branch or on GitHub Pages, then point a README image at Shields:

```markdown
![veyrix](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/OWNER/REPO/BRANCH/veyrix-badge.json)
```

On this checkout the local vulnerable badge message was `3/100` with color `red`, and the hardened badge message was `100/100` with color `brightgreen`. Color thresholds and a GitHub Pages URL are in [docs/red-team-kit.md](docs/red-team-kit.md).

## GitHub Action

The root [`action.yml`](action.yml) is a composite action. It installs this repository at the ref you pin, runs `veyrix scan`, writes a job summary, and can upload SARIF 2.1.0 to GitHub code scanning. `job-summary` defaults to `true` and appends a Markdown scan summary, including when a gate fails. The `markdown-path` output is that file. It is not published on the GitHub Marketplace. There is no release tag yet, so pin a commit SHA or use `@main` after this file is on the default branch.

```yaml
permissions:
  contents: read
  actions: read
  security-events: write

steps:
  - uses: actions/checkout@v7
  - uses: khushi491/Veyrix@main
    with:
      config: veyrix.json
      fail-under: "80"
      upload-sarif: "true"
```

`security-events: write` is required for the upload. Fork pull requests and Dependabot runs skip it. Inputs, the daily self-test, the public `/kit` readout, and an optional local Ollama scan are in [docs/github-action.md](docs/github-action.md).

## Tests and CI

[Foundation checks](.github/workflows/checks.yml) run on every push and pull request. [Veyrix scan](.github/workflows/veyrix-scan.yml) runs the local fixtures on pull requests, a daily schedule, and `workflow_dispatch`. The vulnerable fixture is expected to score 3 with 18 findings and does not fail the job. The hardened fixture uses `fail-under: 100`.

- **API:** Python 3.12, PostgreSQL 17, `alembic upgrade head`, `ruff check .`, and `pytest`.
- **Web:** Node 22, `npm ci`, typecheck, the production build, and a demo build that fails if `/api` still proxies to `127.0.0.1:8000`.
- **Browser:** Chromium smoke tests against a production demo build (`npm run test:e2e` in `apps/web`). No API, database, or `VEYRIX_DEV_MODE`. A failed run uploads the Playwright HTML report.
- **Dependency audits:** `npm audit --omit=dev --audit-level=high` for the dashboard, and `pip-audit` against the installed API dependencies. Dependabot opens weekly update pull requests. Commands: [TESTING.md](TESTING.md).

The LLM tests drive the scripted transport, so the workflow needs no model endpoint and no API key. PostgreSQL integration tests use `TEST_DATABASE_URL` and skip when it is unset. Browser smoke tests cover the read-only demo and `/kit`. From `apps/web`, install Chromium once with `npx playwright install chromium`, then run `npm run test:e2e`.

```sh
pytest
ruff check .
```

From `apps/web`: `npm run typecheck`, `npm run build`, `NEXT_PUBLIC_VEYRIX_DEMO=true npm run build`, and `npm run test:e2e`.

Full notes: [TESTING.md](TESTING.md). Current scope: [docs/STATUS.md](docs/STATUS.md).

## Roadmap

Next:

- Hosted authentication and project membership

## License

[MIT](LICENSE). Copyright (c) 2026 Khushi Parmar.
