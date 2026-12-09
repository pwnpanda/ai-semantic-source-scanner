# ai-semantic-source-scanner (`ai-codescan`)

AI-driven SAST pipeline for JavaScript / TypeScript / Python / Java / Kotlin / Go / Ruby / PHP / C# / Swift / Objective-C / Perl / Bash / YAML / HTML codebases. Combines deterministic static analysis (AST, SCIP, CodeQL, Semgrep, optional Joern) with LLM agents that nominate bug candidates, write per-finding reports, and validate exploits in a hardened Docker sandbox.

Five-stage pipeline with human-in-the-loop gates between every stage. Swappable LLM provider (`claude`, `gemini`, or `codex`).

```
prep ─→ Gate 1 ─→ analyze ─→ Gate 2 ─→ validate ─→ Gate 3 ─→ report
```

---

## What it does

- **`prep`** — snapshots the target, runs ts-morph + parse5 + tree-sitter for AST, builds a SCIP cross-reference index, runs CodeQL (and optionally Semgrep / Joern), ingests every flow into a per-target DuckDB.
- **`nominate`** — wide-pass LLM proposes candidate bugs in three streams (CodeQL-traced, AI-discovered, model-extension proposals) with a one-line plain-English summary per item.
- **`gate-1` / `-2` / `-3`** — open the queue file in `$EDITOR`, mark `y/n:` per item, or `--yes` to accept all.
- **`analyze`** — per-finding sub-agent reads a minimal flow slice, walks evidence, writes `findings/<id>.md`.
- **`validate`** — per-finding PoC writer + sandboxed Docker runner; flips status to `verified` / `rejected` / `poc_inconclusive`.
- `report`: renders verified findings and a separate inventory of latent findings with unmet prerequisites.
- `gadgets`: finds exploit gadgets and compatible vulnerability links. It keeps unpaired gadgets visible in a separate report.
- **`visualize`** — Graphviz DOT/SVG/PNG of flows.

---

## Known Limitations

- **Frontend XSS flow modeling is incomplete.** A 2026-05-23 Storebrand run over recovered
  source-map TypeScript/React source produced 0 XSS flows in `inputs/flows.jsonl`. The pipeline
  can still surface heuristic candidates, but it does not yet reliably trace frontend XSS from
  URL/search/hash/API/FMS text sources into React/DOM sinks.
- **Planned:** implement dedicated XSS flow support for frontend projects, including
  `dangerouslySetInnerHTML`, `html-react-parser`, DOMPurify boundary handling, navigation and URL
  sinks, API/FMS text sources, source-map recovered sources, and React component prop propagation.

---

## Requirements

| Required | Why |
|---|---|
| **`uv`** | Python 3.13 venv + dep manager |
| **`node`** ≥ 22 + **`pnpm`** | AST worker (ts-morph + parse5 + tree-sitter) |
| **`git`** | Clean or explicitly pinned Git snapshots use `git worktree` |

| Optional | What you lose without it |
|---|---|
| **`codeql`** CLI 2.25+ | The default static engine. Without it, `--engine llm-heavy` works as a fallback |
| **`scip-typescript`** | SCIP cross-reference symbol IDs (`npm i -g @sourcegraph/scip-typescript`) |
| **`docker`** | `validate` PoC sandbox. Falls back to local execution with `--no-sandbox` |
| **`dot`** (graphviz) | `visualize --fmt svg|png` (`dot` output still works) |
| **`claude` / `gemini` / `codex`** | Pick whichever LLM CLI you want; at least one must be on PATH |
| **Joern** | Adds a third engine to `--engine hybrid` (deferred — see Install) |
| **Semgrep** | Auto-installed via `uv sync` (no separate install) |

---

## Install

The installer is interactive. It will:

1. Verify required tools are present.
2. Reuse an existing `.venv` if present, or create one (`uv venv`), then `uv sync --all-groups`.
3. Install Node worker deps (`pnpm install` inside `ai_codescan/ast/node_worker/`).
4. Report which optional integrations are present / missing.
5. **Prompt for a container runtime:** `docker`, `podman`, or `none`. Accepts full word, single letter (`d`/`p`/`n`), or numeric (`1`/`2`/`3`).
6. **Prompt explicitly about installing Joern (~1.5 GB)** — defaults to "no". When chosen, downloads `joern-cli.zip` directly, validates the archive, extracts, and links binaries into `$HOME/.local/bin`.
7. Optionally copy bundled Claude Code skills into `~/.claude/skills/`.
8. Run the test suite to verify.

```bash
git clone git@github.com:pwnpanda/ai-semantic-source-scanner.git
cd ai-semantic-source-scanner
bash scripts/install.sh
```

**Non-interactive install** (CI, dotfile bootstrap):

```bash
AICS_NONINTERACTIVE=1 AICS_INSTALL_JOERN=no bash scripts/install.sh
# or to force-install Joern without prompting:
AICS_NONINTERACTIVE=1 AICS_INSTALL_JOERN=yes bash scripts/install.sh
```

**Environment variables** (override prompts and defaults; all optional):

| Variable | Values | Default | Effect |
|----------|--------|---------|--------|
| `AICS_NONINTERACTIVE` | `1` | unset | Never prompt; use defaults for every choice. |
| `AICS_RUNTIME` | `docker` \| `podman` \| `none` | prompts | Pick the container runtime without prompting. |
| `AICS_INSTALL_JOERN` | `yes` \| `no` | prompts | Force-install or skip Joern without prompting. |
| `AICS_REINSTALL_JOERN` | `yes` | unset | Reinstall Joern even if `joern` is already on `PATH`. |
| `AICS_JOERN_DIR` | path | `$HOME/.local/share/joern` | Directory the Joern distribution is extracted into. |
| `AICS_JOERN_LINK_DIR` | path | `$HOME/.local/bin` | Directory the `joern`, `joern-parse`, `*2cpg` binaries are symlinked into. |
| `AICS_JOERN_VERSION` | tag (e.g. `v2.0.350`) | latest release | Pin a specific Joern release instead of `latest`. |

Examples:

```bash
# Pick podman without prompting; install Joern into a custom location pinned to a version.
AICS_RUNTIME=podman AICS_INSTALL_JOERN=yes \
  AICS_JOERN_DIR=/opt/joern AICS_JOERN_VERSION=v2.0.350 \
  bash scripts/install.sh

# Force a clean Joern reinstall on the next run.
AICS_REINSTALL_JOERN=yes bash scripts/install.sh
```

After install, the binary is available as `uv run ai-codescan` (or activate the venv with `source .venv/bin/activate` and use `ai-codescan` directly).

---

## Quick start

```bash
# Clone a target (for a real scan use a real target)
git clone --depth 1 https://github.com/expressjs/express /tmp/express

# Full autonomous pipeline: prep → nominate → gates → analyze → validate → report
uv run ai-codescan run /tmp/express \
  --target-bug-class injection \
  --llm-provider claude \
  --yes
```

`run` and `scan` default to `--engine hybrid`, so they run CodeQL + Semgrep + Joern when
Joern is on PATH, dedupes the flows, then drives the LLM stages. Reports land in
`./report/YYYY-MM-DD--<severity>--<vuln-class>--<component>.md`.

Scan trusted source only. Some SCIP and CodeQL indexers execute target build tooling outside a
sandbox during `prep`. Copy-based snapshots omit symlinks, local dependency trees, and generated
build output.

---

## Unattended runs

Use `ai-codescan run` with `--yes` to run the whole scanner without interactive
prompts:

```bash
uv run ai-codescan run <target> \
  --target-bug-class injection,xss,idor \
  --llm-provider claude \
  --llm-model opus \
  --yes
```

`--yes` auto-confirms:

- LLM provider/model prompts when you leave them unspecified (defaults to `claude`
  and the provider CLI's default model).
- `gate-1`, `gate-2`, and `gate-3`.
- Zero-output prompts.
- Rate-limit/auth recovery prompts.

The command runs every stage in order:

```text
prep → nominate → gate-1 → analyze → gate-2 → validate → gate-3 → report
```

Progress is persisted at `<cache>/<repo-id>/run.state.json`, so re-running the
same command resumes after the last completed stage. The default cache root is
`~/.ai_codescan/repos/`; override it with the global `--cache-dir` flag:

```bash
uv run ai-codescan --cache-dir /tmp/scan-cache run <target> --llm-provider claude --yes
```

For partial automation or retries, slice the flow:

```bash
uv run ai-codescan run <target> --from analyze --yes
uv run ai-codescan run <target> --to gate-1 --yes
uv run ai-codescan run <target> --phases validate,gate-3,report --yes
```

### Python target example

The same workflow drives Python projects — language is auto-detected from
`pyproject.toml` / `setup.py` / `setup.cfg` / `requirements.txt`. Running
`prep` on a Flask/FastAPI/Django service routes it through CodeQL Python
(`python-security-extended.qls`), Semgrep (`--config=auto`), Joern's
`pysrc2cpg` frontend, and tree-sitter-python AST extraction. Optional
SCIP indexing via `scip-python` (`npm i -g @sourcegraph/scip-python`) adds
cross-file symbol resolution.

```bash
uv run ai-codescan prep ./tests/fixtures/tiny-flask --engine hybrid
uv run ai-codescan run ./tests/fixtures/tiny-flask --target-bug-class injection --yes
```

---

## Common commands

```bash
# Discovery + filtering
uv run ai-codescan list-bug-classes
uv run ai-codescan prep <target> --target-bug-class xss,sqli,idor

# Pick a different LLM provider per gate
uv run ai-codescan run <target> --llm-provider gemini --llm-model gemini-2.5-pro --yes
uv run ai-codescan analyze        --llm-provider codex  --llm-model o3
uv run ai-codescan validate       --llm-provider claude --llm-model opus

# Inspect the project DB
uv run ai-codescan query "SELECT cwe, COUNT(*) FROM flows GROUP BY cwe"
uv run ai-codescan flows --from <symbol-id>
uv run ai-codescan view  --file /path/in/snapshot.ts
uv run ai-codescan entrypoints

# Engine alternatives
uv run ai-codescan prep <target> --engine codeql       # default
uv run ai-codescan prep <target> --engine llm-heavy    # LLM walks flows; no CodeQL needed
uv run ai-codescan prep <target> --engine hybrid       # CodeQL + Semgrep + Joern (when on PATH), deduped

# Layer 5 — stored / async second-order taint
uv run ai-codescan taint-schema --run                  # populate storage_locations + writes
uv run ai-codescan taint-schema --show
uv run ai-codescan taint-schema --edit                 # hand-edit annotations

# Visualization
uv run ai-codescan visualize --fmt svg --cwe CWE-89 --out flows.svg
uv run ai-codescan visualize --fmt png --limit 50 --out flows.png

# Cache management
uv run ai-codescan cache list
uv run ai-codescan cache rm <repo-id>
```

---

## Configuration

| Flag | Default | Notes |
|---|---|---|
| `--engine {codeql,llm-heavy,hybrid}` | `hybrid` for `run`/`scan`; `codeql` for standalone `prep` | Pick the static analysis backbone |
| `--target-bug-class <list>` | all | Comma-separated; e.g. `injection,xss,idor` or `@injection` |
| `--llm-provider {claude,gemini,codex}` | `claude` | LLM CLI to drive each phase |
| `--llm-model <name>` | provider default | e.g. `opus`, `gemini-2.5-pro`, `o3` |
| `--temperature <float>` | `0.0` | Determinism by default |
| `--report-dir <path>` | `./report/` | Where final reports land |
| `--cache-dir <path>` | `~/.ai_codescan/repos/<id>/` | Per-target snapshot + DuckDB |
| `--commit <sha>` | live tree | Pin a Git snapshot to a commit; dirty unpinned trees are copied as-is |
| `--yes` | off | Run unattended: auto-confirm LLM prompts, HITL gates, zero-output prompts, and rate-limit/auth recovery prompts |
| `--phases <list>` | all stages | `run` only; comma-separated subset of `prep,nominate,gate-1,analyze,gate-2,validate,gate-3,report` |
| `--from <stage>` / `--to <stage>` | full flow | `run` only; resume or stop at a named stage |
| `--no-sandbox` | off | `validate` runs PoC locally instead of in Docker |

LLM provider/model + temperature are persisted to `runs/<run_id>/run.json` for auditability. The `run` orchestrator also writes `<cache>/<repo-id>/run.state.json` after every stage.

### Pinned Semgrep rules

Prep pins the Semgrep registry ruleset to `<cache>/<repo-id>/semgrep/registry-snapshot.yaml`, downloaded once on first use. Without this, `--config=auto` resolves against the live registry on every run, so the same code at the same scanner commit yields different flows on different days — which silently changes the candidate set a scan is built on and makes a part-way scan impossible to resume cleanly.

To pick up newer community rules, delete the snapshot; the next prep re-downloads it. The snapshot is part of the prep fingerprint, so doing that correctly invalidates nominate/analyze/validate — expect those stages to re-run. A scan that falls back to the live registry (snapshot download failed, or `config='auto'` passed explicitly) is recorded as `complete_unpinned` and is deliberately not reusable by a later resume.

---

## Joern (deferred install)

`--engine hybrid` is wired to use Joern in addition to CodeQL and Semgrep. The installer asks before downloading because of the size:

- **Download:** ~1.5 GB (JVM + Joern distribution)
- **Disk:** ~2 GB unpacked
- **Adds:** broader cross-file taint coverage on JS/TS, Java, Python, Go, Kotlin
- **Without it:** hybrid still runs CodeQL + Semgrep and dedupes; you only lose the third opinion

Install later if you skipped initially:

```bash
AICS_INSTALL_JOERN=yes bash scripts/install.sh
```

---

## Project layout

```
ai_codescan/                         # Python package
├── snapshot.py                      # Read-only snapshot via git worktree or cp
├── stack_detect.py                  # Detect projects + frameworks + package manager
├── ast/                             # Node worker + Python wrapper
├── index/                           # SCIP indexer + DuckDB schema/ingestion
├── engines/                         # codeql, semgrep, joern, hybrid, llm_heavy
├── ingest/sarif.py                  # Parse SARIF into flows
├── findings/                        # Finding model + queue
├── analyzer.py / nominator.py / validator.py
├── report.py / latent.py / gadgets.py / visualize.py / sandbox.py
├── runs/state.py                    # Cost ledger + run state
├── llm.py                           # Swappable provider abstraction
├── taxonomy/bug_classes.yaml        # 35 bug classes with CWE/CodeQL mappings
└── skills/                          # Bundled Claude Code skills
    ├── wide_nominator/
    ├── deep_analyzer/
    ├── validator/
    └── llm_heavy/

docs/superpowers/
├── specs/                           # Phase 1 + 2 design specs
└── plans/                           # Per-sub-plan implementation plans

tests/                               # 158 tests, ~2 min full suite
```

---

## Development

```bash
make check          # ruff + ty + pytest
make lint           # ruff check
make format         # ruff format
make typecheck      # ty check --error-on-warning
make test           # pytest
```

Quality gates: zero ruff warnings, zero ty errors, all tests green. ~158 tests, ~2 min.

### Client data guard

This repository is public. Scan output and client names must never enter it. [`AGENTS.md`](AGENTS.md) holds the rules. `CLAUDE.md` and `GEMINI.md` link to it.

After each clone, install the hooks:

```bash
prek install
```

This installs a pre-commit hook and a pre-push hook. Both run `scripts/check_sensitive.py`. The hooks block scan output, agent session files, absolute home-directory paths, Nordic letters and domains, and private terms. The push hook also blocks unknown words: an added word that is not in the English dictionary, not already in the repository, and not in `.sensitive-allow.txt`. This catches new client names that no list knows yet.

Private terms come from two sources. The first source is `~/.config/ai-codescan/sensitive-terms.txt`, one client or engagement name per line. The second source is the folder names in `~/Testing` and the target names in `~/.ai_codescan`, which the check reads on each run. Do not commit the term file. It names the clients. To use other paths, set `AI_CODESCAN_SENSITIVE_TERMS`, `AI_CODESCAN_ENGAGEMENT_ROOTS`, or `AI_CODESCAN_CACHE_ROOTS`. If the term file is missing, the hooks block every commit and push.

To check a range by hand, run the push check:

```bash
PRE_COMMIT_FROM_REF=origin/dev PRE_COMMIT_TO_REF=HEAD python3 scripts/check_sensitive.py push
```

---

## Pointers

- **Phase 1 design:** [`docs/superpowers/specs/2026-05-08-ai-codescan-phase1-design.md`](docs/superpowers/specs/2026-05-08-ai-codescan-phase1-design.md)
- **Phase 2 design:** [`docs/superpowers/specs/2026-05-09-ai-codescan-phase2-design.md`](docs/superpowers/specs/2026-05-09-ai-codescan-phase2-design.md)
- **Per-sub-plan implementation plans:** `docs/superpowers/plans/`
- **Milestone tags:** `git tag -l` lists 14 (`phase-1a` through `phase-3`).

---

## Status

Phases 1, 2, and 3 are complete and tagged. JavaScript / TypeScript and Python are fully implemented (every layer of the pipeline — stack detection, CodeQL, Semgrep, Joern, AST extraction, SCIP indexing, storage-taint regexes, framework-aware entrypoint detection, fixtures, end-to-end smoke tests). Java, Go, Ruby, PHP, and C# reached MVP+: Java via `javasrc2cpg` + Spring/JAX-RS/Kafka entrypoints + tiny-spring SQLi fixture; Go via Joern's `gosrc2cpg` + Gin/Echo/Chi/Fiber/stdlib `http.HandleFunc` entrypoints + tiny-gin SQLi fixture; Ruby via tree-sitter-ruby AST + Rails routes / Sinatra DSL / Sidekiq workers + tiny-sinatra SQLi fixture (Joern's `rubysrc2cpg` is wired but beta — thin CPGs on DSL-heavy code); PHP via tree-sitter-php AST + Laravel/Symfony/Slim/WordPress entrypoints + tiny-slim SQLi fixture (CodeQL doesn't support PHP — coverage relies on Semgrep + Joern's `php2cpg` when `php` is on PATH); C# via CodeQL `--build-mode=none` + Joern `csharpsrc2cpg` + tree-sitter-c-sharp AST + ASP.NET Core attribute routing / minimal-API `app.MapGet` / Azure Functions entrypoints + tiny-aspnet SQLi fixture. Bare-source detection covers snippet repos and CTF challenges with no manifest. Joern install remains opt-in.

Perl is the one supported language with no interprocedural engine behind it: it has no Joern frontend, no CodeQL pack, and Semgrep has no native Perl parser. Its deterministic layer is a PPI-based AST worker (stack detection from `cpanfile` / `Makefile.PL` / `Build.PL`, sub symbols and call xrefs, Mojolicious / Dancer / Catalyst / CGI.pm / raw-PSGI entrypoints, DBI idioms in storage-taint) plus four Semgrep **generic-mode** rules in `engines/semgrep_rules/perl-injection.yaml` covering interpolated `system`, interpolated DBI SQL, two-argument `open`, and string `eval`. Cross-function taint tracking for Perl comes from the `llm-heavy` engine alone — see the `## Perl` section of `skills/llm_heavy/SKILL.md`. PPI is an optional dependency (`apt-get install libppi-perl`, or `cpanm PPI`); without it Perl files are skipped with a warning rather than failing the scan.

## Claude Sessions

| Session | Summary | Date |
|---------|---------|------|
| `python-language-support` | Added full-parity Python language support: stack_detect (pyproject/setup/requirements + framework + pkg-mgr detection), CodeQL Python query suite, Joern pysrc2cpg + Python source/sink patterns, tree-sitter-python AST worker, Python idiom regexes in storage_taint, tiny-flask fixture, end-to-end smoke test. | 2026-05-09 |
| `js-python-elevation` | Elevated JS/TS and Python from MVP to fully implemented: language-aware views.py (Python `#` comments), broader JS entrypoints (NestJS decorators, Next.js Pages/App Router, Remix loaders/actions), Python entrypoints (Flask/FastAPI/Django/Starlette + Celery/argparse), tightened Joern JS XSS receiver filter, optional scip-python integration, tiny-fastapi CWE-22 fixture, hybrid-mode integration test, README Python quickstart. | 2026-05-09 |
| `java-language-support` | Added Java MVP+ language support: stack_detect (Maven pom.xml + Gradle Groovy/KTS, framework detection for Spring Boot/Quarkus/Micronaut/Dropwizard/Helidon/Javalin/Vertx, multi-module skip, target/ skip), CodeQL Java (`--language=java-kotlin`, `--build-mode=none`, java-security-extended.qls), Joern's `javasrc2cpg` with annotated-parameter source detection (`@RequestParam`/`@RequestBody`/`@PathVariable`), tree-sitter-java AST worker emitting class/method/annotation symbols+xrefs, Java JDBC/Spring/Kafka idioms in storage_taint, Spring/JAX-RS/Kafka/Scheduled entrypoints, tiny-spring CWE-89 fixture. | 2026-05-09 |
| `go-language-support` | Added Go MVP+ language support: stack_detect (go.mod / go.work; framework detection for Gin/Echo/Chi/Fiber/Beego/Iris/gorilla/httprouter/fasthttp; vendor/ skip), CodeQL Go (`--language=go`, go-security-extended.qls), Joern's `gosrc2cpg` (`--language GOLANG`) with call-result source detection (`c.Query`, `r.URL.Query`, etc.), tree-sitter-go AST worker emitting function/method/struct/interface symbols and call xrefs, Go database/sql + go-redis + Spring-Kafka-equivalent idioms in storage_taint, stdlib `http.HandleFunc` + Gin/Echo/Chi/Fiber router-method entrypoints, tiny-gin CWE-89 fixture, narrowed Joern co-location fallback to JS-only (Go/Java/Python now rely solely on the data-flow engine). | 2026-05-09 |
| `ruby-language-support` | Added Ruby MVP+ language support: stack_detect (Gemfile / *.gemspec / config/application.rb; framework detection for Rails/Sinatra/Hanami/Grape/Roda/Padrino/Sidekiq/GoodJob/SolidQueue/Resque), CodeQL Ruby (`--language=ruby`, ruby-security-extended.qls; no toolchain on host), Joern's `rubysrc2cpg` (`--language RUBYSRC`; documented as beta — wired but produces thin CPGs on DSL-heavy code), tree-sitter-ruby AST worker emitting class/module/method/singleton-method symbols and call xrefs, ActiveRecord/Mysql2/PG/SQLite3 idioms in storage_taint, Rails routes DSL / Sinatra/Grape route DSLs / Sidekiq/ActiveJob worker includes / ARGV+OptionParser CLI entrypoints, tiny-sinatra CWE-89 fixture, fixed prep skip-parts to compare relative-to-base parts so `/tmp/` prefixes don't trip the Rails-`tmp/` skip. | 2026-05-09 |
| `php-and-bare-source` | Added PHP MVP+ language support and bare-source language detection. PHP: stack_detect (composer.json / wp-config.php / Drupal core marker; framework detection for Laravel/Symfony/CodeIgniter/Yii/Slim/CakePHP/WordPress/Drupal), Joern's `php2cpg` (`--language PHP`; needs `php` on PATH), tree-sitter-php@0.22.8 AST worker emitting function/method/class/interface/trait/enum symbols + call/attribute xrefs, PDO/mysqli/wpdb/Doctrine/Eloquent idioms in storage_taint, Laravel `Route::*` / Symfony `#[Route]` / Slim `$app->*` / WordPress `add_action`/`add_filter` / WP-CLI / Symfony Console entrypoints, tiny-slim CWE-89 fixture (CodeQL skipped — PHP not officially supported). Bare-source: stack_detect emits a Project per supported language (Python/Java/Go/Ruby/PHP) when no manifest is found, so snippet repos and CTF challenges are still indexed. 289 pass (+18). | 2026-05-10 |
| `csharp-language-support` | Added C#/.NET MVP+ language support: stack_detect (.csproj / .sln / Directory.Build.props / global.json; framework detection for ASP.NET Core MVC + minimal-APIs / Blazor WASM+Server / SignalR / Worker services / Azure Functions / gRPC / MassTransit / MediatR / Hangfire / Quartz / Orleans; sln-as-wrapper rule emits one project per .csproj when both coexist; bin/obj/.vs skip), CodeQL C# (`--language=csharp`, `--build-mode=none` GA in CLI 2.18.4, csharp-security-extended.qls), Joern's `csharpsrc2cpg` (`--language CSHARPSRC`), tree-sitter-c-sharp@0.21.3 AST worker emitting class/interface/record/struct/enum/method/constructor symbols + invocation/object-creation/attribute xrefs (so `[HttpGet]`/`[Route]`/`[Function]` surface to entrypoint detection), ADO.NET (SqlCommand) + Dapper + EF Core ExecuteSqlRaw idioms in storage_taint, ASP.NET Core attribute routing (`[Route]`, `[HttpGet]`, `[ApiController]`) + minimal-API `app.MapGet/Post/...` + Azure Functions `[Function]`/`[FunctionName]` entrypoints, tiny-aspnet minimal-API CWE-89 fixture. 301 pass (+12). | 2026-05-10 |
| `pipeline-quality-and-3-langs` | Quality lifts + three new languages. Real CodeQL integration tests for Java/Go/Ruby/C# (auto-fetch the language pack via `codeql pack download`, gate on host toolchain). Kotlin: tree-sitter-kotlin AST + Ktor `routing { get(...) {...} }` entrypoints + Spring-on-Kotlin annotations + Exposed ORM idioms in storage_taint + tiny-ktor SQLi fixture (reuses CodeQL `java-kotlin` extractor). Bash: tree-sitter-bash + bare-source ProjectKind.BASH + getopts/eval/source CLI markers + tiny-bash CWE-78 fixture (Semgrep covers; no CodeQL/Joern). YAML: ProjectKind.YAML + GitHub Actions / k8s / docker-compose / Helm detection + tree-sitter-yaml emitting yaml_key symbols + on:/run:/${{ github.event.* }} xrefs + tiny-actions CWE-78 fixture. schema.taint.yml LLM-suggested seeds: extended resolver prompt with per-language examples + bundled docs/schema.taint.yml.example + new `taint-schema --init` CLI. 324 pass (+23). | 2026-05-10 |
| `engines-polish-pass` | Pipeline-gap polish in three independent lifts. CodeQL pack auto-fetch hardening: new `engines.codeql.ensure_query_pack(language)` with bounded timeout + retry, called automatically before `codeql database analyze` so production runs work on fresh hosts (production move from test-only `_ensure_codeql_pack`); 5 unit tests cover retry/timeout/no-codeql/unknown-language paths. SCIP Java + SCIP Go: new `_build_scip_java`/`_build_scip_go` wrappers in `index/scip.py` with graceful skip when CLI is missing; `prep._scip_language_for_project` dispatches JAVA-kind (covers Kotlin via semanticdb) and GO-kind projects. Joern Kotlin: `kotlin → KOTLIN` mapping in `engines.joern`, Kotlin-heavy file-count heuristic in cli.py routes to `kotlin2cpg`, dedicated kotlin case in joern_queries.sc with Spring-on-Kotlin + Ktor request sources. Joern integration tests for tiny-vuln/tiny-flask/tiny-spring/tiny-gin/tiny-sinatra/tiny-slim/tiny-aspnet (gated on joern + per-language toolchain). Validator multi-language PoC support: `_PROFILES` table dispatches PoC scripts by file extension to `node:22-alpine`, `openjdk:21-slim`, `golang:1.22-alpine`, `ruby:3.3-alpine`, `php:8.3-cli-alpine`, `bash:5` (or `python:3.13-slim` legacy); TypeScript via `npx tsx`; `.cs` deferred (file-based `dotnet run` needs .NET 10+); `--no-sandbox` rejects non-Python with a clear `SandboxUnavailableError`. 343 unit pass (+19) plus 7 new gated Joern integration tests. | 2026-05-10 |
| `xss-flow-limitation-note` | Documented that frontend XSS flow modeling is currently incomplete and planned dedicated XSS-flow implementation for source-map recovered TypeScript/React projects. | 2026-05-23 |
