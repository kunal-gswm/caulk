# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.9.0] - YYYY-MM-DD

*Release prep (`YYYY-MM-DD` date placeholder to be set at tagging).*

### Added
- **Agent Output Format (`--format agent`, Schema `1.0`):** Added `--format agent` with packaged JSON Schema (`schemas/agent-output-1.0.schema.json`, reachable via `caulk-security schema` or `importlib.resources`), `--schema-version` (`1.0`), `--include-low` (default `MEDIUM+`), `--max-findings` (default `100`, pre-truncation `counts`), `scope` / `scope_details` (`mode`, `files_inspected`, `untrusted.{paths,base_ref}`) / `scope_fully_inspected` / `whole_repo_inspected`, `not_checked` / `not_checked_counts`, static `summary`, and static `untrusted_fields_notice` (`docs/agent-guide.md`, `eval/agent_performance.md`).
- **Anchored `finding_id` & Rule Metadata:** Added deterministic `caulk1:<RULE_ID>:<16-hex>` finding IDs (`src/caulk/finding_id.py`), static `why` / `triage_hints` / `fix_hint` per rule, `caulk-security explain <RULE_ID>`, and `caulk-security rules --format json`.
- **Scoped Scans (`--files`, `--staged`, `--since <ref>`):** Added path-validated `--files`, Git-index `--staged`, and hardened `--since <ref>` diff scans (with `DEP002` sibling lockfile checking, shallow-clone `merge-base` guard, and `"not verified (out of scope)"` baseline handling).
- **Output Safety & Universal Redaction:** Isolated all repo/CLI-derived strings inside `untrusted` objects with control/ANSI/OSC 8/bidi/zero-width stripping, length caps (`120`/`512`/`128`), and scan-wide secret-literal redaction (`len >= 12` across all categories' `untrusted` fields, `0` trailing chars), verified against the 8-category RFC §8.1 injection corpus (`docs/threat-model.md`).
- **Type Marker (`py.typed`):** Added `src/caulk/py.typed` to the wheel.

### Changed
- **`SEC005` / `SEC009` Slack Rule Ownership (Behavior Changes):**
  - Slack API/app tokens (`xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`, `xapp-`) and Slack incoming webhooks are now reported once, owned solely by `SEC005` (`SEC009` handles non-Slack provider tokens and yields on Slack spans).
  - Existing Slack token findings that `SEC009` previously reported now use rule ID `SEC005`, so baselines containing those `SEC009` entries will report a new `SEC005` finding until regenerated.
  - Preserved the highest severity previously emitted for `xoxb-`/`xoxp-`/`xoxa-` tokens: `SEC005` reports `CRITICAL` for `xox*`/`xapp` tokens in production paths and `HIGH` for webhooks, capped at `MEDIUM` in test/doc paths. **Escalation:** `xoxr-` and `xapp-` tokens moved from `HIGH` to `CRITICAL` in production paths and can newly fail `CRITICAL`-only gates. *(Not independently evaluated.)*
- **`SAST003` Non-Constant `eval`/`exec`/`compile` Advisories:** Non-constant arguments passed to `eval()`, `exec()`, or `compile()` (including `builtins` aliases) are now flagged at `MEDIUM` severity as dangerous-pattern advisories, not confirmed vulnerabilities (`CRITICAL` when tainted by untrusted web or `argv` input; downgraded to `LOW` in test/fixture/example/doc paths, and in `lib/`/`libs/` vendored directories for non-tainted advisories only). Static constants, `ast.literal_eval()`, and module-rebound `eval`/`exec`/`compile` names remain unflagged, and nested `exec(compile(...))` expressions emit a single finding. *(Not independently evaluated.)*

### Known limitations
- **Strict PR mode deferred to `0.10`:** Path-downgraded tokens in `tests/`/`docs/` are not escalated in PRs in `0.9.0` (`eval/strict_pr_upper_bound.md`, `docs/rfc/agent-output-schema.md`).
- **`SEC007` Variable-Name Allowlist:** Provider-named assignments without an explicit `api_key`/`auth_token`/`secret_key`-style suffix (e.g., `SLACK_TOKEN = "..."`) and bare `SECRET = "..."` / `TOKEN = "..."` assignments in code files are not flagged by `SEC007` because `is_sensitive_credential_name(..., include_generic=False)` restricts matching to the credential-suffix allowlist. `.env` files behave differently (`SEC008` fires), and everything that does fire (`SEC007`, `SEC008`) is `MEDIUM` severity.

---

## [0.8.1] - 2026-12-23

*Evaluation note: Multi-seed Round 2 secret recall (`998/1,000`) and untuned synthetic SAST (`18/20` TP, `0/10` FP) were measured on this branch; the `SEC005` Slack token and SAST changes are **not independently evaluated** on unseen real-world positives.*

### Added / Changed
- **`SEC005` Slack API/App Tokens:** Added detection for structured `xoxb-`, `xoxp-`, `xoxa-`, `xoxr-` (with numeric workspace/user ID segments) and `xapp-` Slack token formats (`HIGH` severity in production paths, capped at `MEDIUM` in test/doc paths) with placeholder filtering and redacted evidence (`{prefix}-[REDACTED_SLACK_TOKEN]`). *(Not independently evaluated.)*
- **`SAST002` Parameter Taint & `shlex.quote` Handling:** Function parameters passed to `os.system()`, `os.popen()`, or `subprocess` calls with `shell=True` are now flagged at `MEDIUM` severity (upgraded to `HIGH` when traced from untrusted input), with `shlex.quote()` recognized as a sanitizer. *(Not independently evaluated.)*
- **`SAST004` `pickle` / `marshal` Coverage:** Non-constant arguments passed to `pickle.load(s)`, `cPickle`, and `marshal.load(s)` are now flagged at `MEDIUM` severity as dangerous-pattern advisories, not confirmed vulnerabilities (`HIGH` when tainted by untrusted web input; constant/literal bytes remain unflagged). *(Not independently evaluated.)*
- **`SEC007` Narrower Locale Skip:** Restricted locale/translation skipping to translation file types (`.po`, `.pot`, `.xlf`, `.xliff`, `.json` under locale directories by design, and `.yaml`/`.yml` UI phrase values under locale directories); code and config files under `i18n/`, `locales/`, `translations/`, and `lang/` (e.g., `i18n/config.py`) are scanned normally (`998/1,000` multi-seed Round 2 recall).
- **Deterministic Round 2 Generator:** Sorted filesystem traversal in `eval/recall_round2_generator.py` and added `--val-seed` for reproducible evaluation runs.

---

## [0.8.0] - 2026-12-21

npm manifest and lockfile hygiene checks (NPM001-NPM003), baseline adoption workflow, fewer false incomplete scans, Python 3.14

### Added
- **Python 3.14 Support & `--allow-incomplete`:** Added Python `3.14` to the supported/tested interpreter matrix (`3.11`–`3.14`) and added `--allow-incomplete` (or `allow_incomplete = true` in a trusted `.caulk.toml`) so exit code depends on findings only while still marking `is_complete=false`.
- **npm Manifest & Lockfile Hygiene (`NPM001`–`NPM003`):** Added stdlib-only checks for suspicious npm lifecycle scripts (`NPM001`, `MEDIUM`), non-registry git/HTTP/tarball dependency specs (`NPM002`, `MEDIUM` / `LOW` when commit-SHA-pinned), and cleartext `http://` tarball URLs (`HIGH` across `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, and `pnpm-lock.yaml`) or missing `integrity` on `https://` registry tarballs (`MEDIUM` in `package-lock.json` / `npm-shrinkwrap.json`).
  - *Evaluation summary:* Self-written planted recall passed (`NPM001` `1/1`, `NPM002` `3/3`, `NPM003` `2/2` + `3/3`). On the 10-repo JS/TS holdout (`eval/holdout_js.md`, `10/10` complete), `NPM001` and `NPM003` found `0` real hits and `NPM002` found `7` true non-registry dependencies (`4` `LOW` SHA-pinned, `3` `MEDIUM` external `.tgz` URLs, `0%` FA). Browser-exposed secret candidate `SEC010` was evaluated and removed after producing `0` true positives (`1` FA on `vite-envs.d.ts`).
- **Fewer False Incomplete Scans & Aggregated AST Warnings:** Oversized (`> 5 MB`) data files (`.json`, `.geojson`, `.topojson`, `.jsonl`, `.ndjson`, `.sql`, `.csv`, `.xml`, `.po`, `.svg`, `.lock`, `.map`), vendored/minified assets (`vendor/`, `vendors/`, `third_party/`, `node_modules/`, `*.min.js`, `*.bundle.js`, `*.min.css`), non-production test/fixture paths, and Jinja-templated `.py` files (`{%`/`{{`) are now recorded as notices in `checks_not_performed` rather than marking `is_complete=false`. Multiple AST parse errors are collapsed to one summary line (with up to 5 example paths) in terminal and step-summary outputs while retaining the full list in JSON.
- **Path Severity & False-Alarm Reduction:**
  - Format-based provider tokens (`SEC002`, `SEC003`, `SEC005`, `SEC009`) in test/fixture and `docs/`/`doc/` paths are capped at `MEDIUM` (`LOW` confidence) so they stay visible without failing a `HIGH` gate; `SEC001` in `*.min.js`, `*.bundle.js`, `vendor/`, `vendors/`, `third_party/`, and `local_data/` is calibrated to `LOW`.
  - `SAST004` resolves local `SafeLoader`/`CSafeLoader`/`BaseLoader` subclasses transitively within a module; `SAST001` recognizes `quote_ident()` and `psycopg2.sql.Identifier`; `SEC007` skips locale/translation files, empty/humanized values, and Helm `values*.yaml` `existingSecret*` references.

---

## [0.7.0] - 2026-12-21

New: baseline files (`.caulk-baseline.json`) for adopting Caulk on existing repositories without failing CI on pre-existing findings.

### Added
- **Baseline Support (`.caulk-baseline.json`):** Added `caulk-security baseline create` and `caulk-security scan --baseline PATH` / `--no-baseline` (auto-loading `.caulk-baseline.json` when present) using salted `HMAC-SHA256` fingerprints over `[rule_id, posix_path, content_hash, occurrence]` (`docs/baseline.md`).
- **PR Trust Enforcement for Baselines:** In GitHub Actions pull-request mode (`action.py` / `action.yml`), `.caulk-baseline.json` is read from the base branch (or an external `baseline` input), never from the PR head.
- **Severity Escalation & Unverified Tracking:** Matched findings whose severity increases above the recorded baseline severity are reported as `NEW` (`escalated since baseline`); unmatched entries are reported as `fixed`, or `not verified (scan incomplete)` when their target file was skipped or unscanned.

---

## [0.6.2] - 2026-12-19

Behavior change: database URLs, generic API keys, passwords and tracked .env files are now MEDIUM and no longer fail the default HIGH gate.

### Behavioral Changes
- **Path-Based Severity Calibration:**
  - `SAST001`–`SAST004` in test paths (`tests/`, `unittests/`, `conftest.py`, `test_*.py`, `*_test.py`) are downgraded to `LOW` severity and `LOW` confidence.
  - `SAST001` in `migrations/`, `alembic/`, and `alembic/versions/` or `migrations/versions/` directories is downgraded to `LOW` severity and `LOW` confidence.
  - `CFG001` in `example/`, `examples/`, `example_app/`, `samples/`, and `demo/` directories and in `development.py`, `dev.py`, and `local.py` settings files is downgraded to `LOW` severity and `LOW` confidence.
  - `SEC003` in test paths is downgraded to `MEDIUM` severity (not `LOW`).
  - `SEC006` and `SEC007` in `k8s/`, `kubernetes/`, `helm/`, `charts/`, and `*configmap*.yaml` under `example`/`sample`/`demo` paths are downgraded to `LOW` severity.
  - `SEC002` and `SEC005` remain un-downgraded.

### Fixed
- **UTF-8 BOM AST Parsing:** Read Python source files as `utf-8-sig` before `ast.parse()` so files starting with `U+FEFF` parse cleanly and do not cause false `SyntaxError` incomplete scans.

---

## [0.6.1] - 2026-12-18

### Behavioral Changes
- **Non-Production Path Severity Calibration:** `SEC001`, `SEC006`, `SEC007`, and `SEC008` findings in non-production paths (tests, fixtures, examples, samples, docs, CI, compose, and `.env.dev`/`.env.example`/`.env.sample`/`.env.template`/`.env.test`) are downgraded centrally to `LOW` severity and `LOW` confidence without excluding those files, and `downgraded_by_path` counts are reported per rule in terminal, JSON, and SARIF outputs. (`SEC002` and `SEC005` retain their original severity.)
- **Dangling Symlinks Reported as Notices:** Dangling symlinks inside the repository are now recorded as scan notices rather than marking `is_complete = false`; symlinks pointing outside the repository root still fail closed (`is_complete = false`).
- **Markdown & RST Database URLs:** `SEC006` now scans `.md` and `.rst` files and reports plausible non-placeholder database connection URLs at `LOW` severity instead of skipping documentation files.
- **Jupyter Notebook & Dockerfile Scanning:** `SEC007` now scans `.ipynb` cell `source` and `outputs` text fields (reporting the exact 1-based raw `.ipynb` line number and honoring `# caulk: ignore` on that line) and scans `Dockerfile` / `Dockerfile.*` `ENV` credential assignments.
- **Short Credential Assignments (`SEC007`):** Plausible credential-named assignments of 6–11 characters (e.g. `Winter26!`, `hunter2024`) are now reported at `MEDIUM` severity while placeholder and dummy filters remain active.

### Fixed & Changed
- **Secret & SAST Precision:** `SEC001` skips bare PEM headers without a key body while still flagging commented PEM bodies; `SEC006` skips `USERNAME:PASSWORD@HOST` / `DUMMYUSER:DUMMYPASSWORD` placeholders and reports commented DB URLs at `LOW`; `SEC007` skips `ENV_X = "X"` / lowercase mirrored constants and `${...}` / `$$` interpolations, and supports concatenated string assignments; `SEC008` reports tracked `.env` files only when they contain a plausible credential-looking value.
- **Oversized File Filtering:** Added `skip_oversized_patterns` (empty by default) to downgrade matching oversized files to scan notices instead of `is_complete = false`.
- **AST Version Diagnostics:** Python `ast.parse()` syntax-error notices now include the running Python interpreter version when reporting unsupported syntax.

---

## [0.6.0] - 2026-12-18

### Breaking & Behavioral Changes
- **PR Trusted Configuration:** Pull-request Action runs (`pull_request` / `pull_request_target` or `GITHUB_BASE_REF`) no longer auto-load `.caulk.toml` from the PR head for either `scan` or `scan-history`. Caulk uses an explicit external `config` input (rejecting any path inside the PR checkout after resolving symlinks), falls back to the base branch's `.caulk.toml`, or falls back to `--no-config` (built-in defaults).
- **PR-Added Inline Suppressions Ignored:** Inline `# caulk: ignore <RULE_ID>` comments added in a PR diff no longer suppress findings (`--pr-base-ref` / `--no-inline-suppressions`). Existing suppressions on the base branch remain honoured.
- **PR Checkout `fetch-depth: 0` Requirement:** Pull-request workflows should fetch the base branch (`fetch-depth: 0`) so Caulk can read the base branch's `.caulk.toml` and diff PR-added suppressions. When the base branch cannot be read, Caulk emits a warning and falls back to `--no-config` and `--no-inline-suppressions`.
- **Fail-Closed Traversal & Zero-File Scans:** Symlinks escaping or unresolvable outside the repository root (`symlink_outside_root`, `unresolvable_symlink`, `symlink_escape`), `exceeded_max_depth_*` skips, and scans leaving zero files after exclusions now mark the scan incomplete (`is_complete = false`, exit code `3`).
- **Report Transparency:** Terminal, JSON, and SARIF outputs now record active excludes, disabled rules, and inline suppression counts (`history scan` also honors `--no-config`).

### Fixed & Changed
- **Discovery & Binary Detection:** `CaulkConfig()` now defaults `exclude_patterns` to `DEFAULT_EXCLUDED_PATTERNS`. Files within `max_file_size_bytes` are checked by NUL-byte detection only (never skipped by extension or header); oversized files (`> max_file_size_bytes`) starting with `%PDF-` or `%!PS-Adobe-` skip as `binary_file`, while all other oversized non-binary files mark the scan incomplete.
- **`CFG001` & `CFG004` Precision:** `CFG001` parses Python files via AST to ignore `DEBUG = True` in docstrings and ignores `asyncio.run(..., debug=True)`. `CFG004` detects leading-dot and prefixed `.env` targets (`COPY .env ...`, `ADD ./.env .`, `COPY prod.env .`, `COPY my.app.env .`) while allowing `.env.example` and `id_rsa.pub`.
- **Test Fixture Calibration:** Findings under test/fixture paths have `confidence` (and `CFG*` `severity`) lowered to `LOW` without excluding `tests/` from secret scanning.

---

## [0.5.0] - 2026-12-16

### Added
- **Web Security Inspector (`caulk-security web scan <URL>`):**
  - Passive, bounded HTTP & TLS inspection (`WEB001`–`WEB014`): HTTPS enforcement, HTTP-to-HTTPS redirect checks, redirect downgrade detection, TLS certificate validity/expiry, deprecated TLSv1/1.1 probing, security headers (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Resource-Policy`), server version disclosure, and 5xx/stack-trace status analysis.
  - Browser-facing security checks (`WEB015`–`WEB022`): redacted `Set-Cookie` (`Secure`/`HttpOnly`/`SameSite`) checks, active/passive mixed-content detection, CORS wildcard/reflection checks, directory listings, signature-verified exposed files (`/.env`, `/.git/HEAD`, `/.git/config`, `/config.json`), `security.txt`, `robots.txt`, and public `.js.map` source maps.
  - Bounded same-origin BFS crawler (`max_pages`, `max_depth`, canonical URL deduplication, content-type filtering, rate limiting).
  - Security architecture safeguards: target authorization, SSRF/private/loopback/metadata IP blocking, pin-on-resolve DNS rebinding protection, manual redirect validation, read-only `GET`/`HEAD` methods, and cookie/URL credential redaction.
- **Offline Log Analyzer (`caulk-security logs analyze <FILE>`):**
  - Streaming parser and offline indicator detector (`LOG001`–`LOG007`) for Nginx and Apache access and error logs, identifying repeated suspicious requests, high 401/403/404/5xx rates, traversal probes, SQLi-like patterns, unusual methods, scanner User-Agents, and auth failures with `classification="suspicious_indicator"`.
- **Reporting & Model Extensions:** Added `FindingCategory.WEB`, `FindingCategory.LOGS`, and optional `Finding.classification` (`verified_vulnerability`, `configuration_weakness`, `suspicious_indicator`) across Text, JSON, and SARIF 2.1.0 outputs.

---

## [0.4.0] - 2026-12-16

### Added
- **SARIF 2.1.0 Reporting (`--format sarif`):** Added `src/caulk/reporting/sarif.py` emitting SARIF v2.1.0 JSON compatible with GitHub Code Scanning.
- **Pre-commit Hook Support:** Added `.pre-commit-hooks.yaml` (`caulk-scan`) for local developer workflows.
- **Inline Rule Suppressions:** Added `# caulk: ignore <RULE_ID>` support in working-tree scans.
- **High-Signal Detection Expansion:**
  - `SAST003` (Python Code Injection): Detects untrusted input reaching `eval()` or `exec()`.
  - `SAST004` (Unsafe Deserialization): Detects tainted `pickle`/`marshal` deserialization and `yaml.load()` without `SafeLoader`.
  - `SEC009` (Provider Tokens): Detects Stripe live keys, Slack bot/user tokens, PyPI API tokens, and npm access tokens.
  - Added `uv.lock` and `poetry.lock` TOML lockfile parsing for dependency inventory and `--check-vulns`.

### Fixed
- **Fail-Closed Error Handling:** Recorded diagnostics and marked scans incomplete (`is_complete = False`) when `Rule.scan_project()`, `ScanContext.read_text()`, or `GitHistoryScanner._get_blob_findings()` encounter unexpected exceptions, or when working-tree discovery skips oversized/unreadable files.
- **OSV Advisory Hydration (`DEP003`):** Updated `OSVAdvisoryProvider` to hydrate minimal `/v1/querybatch` stubs via `/v1/vulns/{id}` with bounded retries, response caching, and explicit incomplete-scan error surfacing on hydration failure.
- **`SEC007` & Redaction Hardening:** Fixed `\b` word-boundary misses on prefixed credential names (`db_password`, `admin_password`, `jwt_secret`, `aws_secret_key`, `stripe_api_key`), added unquoted/YAML/alpha-numeric credential detection, and expanded `redact_line()` / `sanitize_evidence()` to mask unquoted `.env`/YAML assignments, JSON keys, and multiline private key blocks.
- **Git History `SEC008` Cache Key Isolation:** Separated path-dependent `.env` detection from content-only `blob_sha` caching so identical content in `.env.example` and `.env` is evaluated accurately in any traversal order.
- **Python SAST Dataflow Fixes:** Added `ast.BoolOp`, comprehension (`ListComp`/`SetComp`/`DictComp`/`GeneratorExp`), `self.attr` assignment, `shell=use_shell` variable resolution, f-string nested literal SQL keyword extraction, and non-overwriting `if/else` literal merging.
- **CLI & Config Reliability:** Wired `.caulk.toml` loading and `--no-progress` into `caulk-security history scan`, scoped `DEP002` missing-lockfile checks per package directory, added `pyproject.toml` checks to `DEP001`, removed over-broad default exclusions (`target`, `bin`, `out`, `vendor`), and bounded `ScanContext` caches with LRU eviction.

---

## [0.3.0] - 2026-10-21

### Added
- **Python AST Static Application Security Testing (SAST001 & SAST002):**
  - Deterministic AST analysis and intraprocedural taint tracking implemented with Python standard-library `ast` and zero third-party dependencies.
  - `SAST001` (Python SQL Injection): Flags dynamic inputs formatted into SQL query strings (via f-strings, concatenation `+`, `%` formatting, or `.format()`) and executed by database sinks (`cursor.execute()`, `.executemany()`, `.executescript()`, `Model.objects.raw()`).
  - `SAST002` (Command Injection via Shell Execution): Flags dynamic untrusted inputs passed to shell sinks: always-shell calls (`os.system()`, `os.popen()`, `subprocess.getoutput()`, `subprocess.getstatusoutput()`) and subprocess calls requiring `shell=True` (`subprocess.run()`, `Popen()`, `call()`, `check_call()`, `check_output()`).
  - False-positive controls: Fully exempts parameterized queries (`cursor.execute("SELECT ...", (param,))`), static queries, non-DB `.execute()` calls (`task_runner.execute(...)`), safe subprocess argument lists without `shell=True`, and static shell commands.
  - Comprehensive source detection: Flask request properties and methods (`args`, `form`, `values`, `cookies`, `json`, `data`, `get_json()`), Django request attributes (`GET`, `POST`, `COOKIES`, `headers`), `input()`, `builtins.input()`, and `sys.argv[...]` / `argv[...]`.
  - Intraprocedural taint engine: Evaluates execution-order statements, tracks intermediate variable assignments, unions branch taints across `if/else` and `try/except` blocks, propagates taint through string transformations (`strip`, `lower`, `upper`, `replace`, etc.), and clears taint upon safe constant reassignment.
  - Scope isolation: Function and class definitions maintain strictly isolated local variable scopes.
  - Import aliasing resolution: Resolves module aliases (`import subprocess as sp`) and imported function symbols (`from os import system as sys_exec`, `from subprocess import run as execute`).
  - Shared AST and analysis result caching in `ScanContext` (`_ast_cache`, `_sast_cache`).
- **CLI Scan Category & Disable Flags:**
  - Added `--category` / `-C` option to `caulk-security scan` to restrict scanner evaluation to specific categories (e.g. `--category SAST`).
  - Added `--disable` / `-d` option to `caulk-security scan` to disable specific rules from the CLI (e.g. `--disable SAST001`).
- **Git History Secret Scanner (`caulk-security history scan`):**
  - Dedicated CLI command to scan historical Git commits for exposed credentials across reachable branches, tags, and HEAD.
  - Streaming commit metadata and file diffs using `git log -c --raw --no-renames --root --no-abbrev`.
  - Batch blob extraction via persistent `git cat-file --batch` process with guaranteed stream synchronization, memory bounds, and binary null-byte filtering.
  - Full attribution of historical credentials to the introducing commit SHA, author name/email, author timestamp (ISO 8601), and commit subject.
  - Detection of secrets even if deleted, renamed, or replaced with placeholders in subsequent commits.
  - In-memory blob-level caching (`blob_sha -> findings template`) eliminating redundant regex inspection on identical Git object hashes across commits.
  - Parent-blob delta comparison ensuring secrets are reported exclusively for the commit where they were introduced or modified, preventing phantom duplicates on merge commits or branching workflows.
  - Full handling of merge conflict resolutions (evil merges) and multiple independent root commits (orphan branches).
  - Mandatory 5-point remediation guidance on all historical findings (exposure window, deletion ineffectiveness, immediate provider rotation, access log auditing, and safe post-rotation history rewriting).
  - Configurable scan limits: `--severity-threshold`, `--max-depth`, `--since`, `--ref`, `--max-blob-size`, `--exclude`, and `--no-progress`.
  - Deterministic exit codes: `0` for clean, `1` for findings at or above threshold, `2` for usage errors, and `3` for execution errors or incomplete scans.
- **Fail-Safe Git Subprocess & Object Handling:**
  - Typed blob read outcome isolation (`BlobReadStatus`: `SUCCESS`, `SKIPPED_BINARY`, `SKIPPED_OVERSIZED`, `MISSING_OBJECT`, `CORRUPT_OBJECT`, `READ_ERROR`).
  - Concurrent background stderr draining threads preventing pipe buffer deadlocks during `git log` and `git cat-file --batch`.
  - Strict input validation for `--ref` preventing option injection and invalid ref syntax.
  - Scan completeness tracking (`is_complete = False` on missing objects, corrupt objects, skipped oversized blobs, or timeouts).
  - Transparent scan scope disclosure in terminal reports, JSON reports, and GitHub Step Summaries (`--max-depth`, `--since`, `--ref`).
  - Strict exit semantics: incomplete history scans cannot receive clean exit code `0`; exit `3` (`EXIT_EXECUTION_ERROR`) is enforced.
  - GitHub Action fail-safe enforcement: incomplete history scans emit `scan-result=error` and render `⚠️ Incomplete Inspection` step summaries.
- **GitHub Action History Scanning Support:**
  - Added optional `scan-history: 'false'` action input allowing CI workflows to run historical secret scanning instead of working-tree inspection.
  - Extended GitHub Step Summary reporting with commit SHA coordinates and history scan metrics.
- **Shallow Clone Detection & Coverage Protection:**
  - Reliable shallow clone detection via `git rev-parse --is-shallow-repository` in `is_shallow_repo()`.
  - Fail-safe history completeness: shallow clones refuse clean exit code `0`, marking `is_complete = False` and exiting with code `3` (`EXIT_EXECUTION_ERROR`) unless actionable findings are discovered (exit code `1`).
  - Actionable diagnostic reporting directing developers and CI workflows to configure `fetch-depth: 0` with `actions/checkout`.
  - Dynamic scope and limitation disclosure (`Partial history (shallow clone)`) across terminal reports, JSON reports, and GitHub Step Summaries.
- **Test Suite Expansion:**
  - Added 25 comprehensive unit and integration tests (`tests/test_history.py` and `tests/test_action.py`) covering all Git topologies (initial commit, deleted secrets, replaced secrets, merge commits, tags, orphan branches, duplicate blobs, oversized blobs, corrupt objects, shallow clone rejection, and secret redaction).

### Changed & Fixed
- **Python SAST Precision, Scope Handling & Robustness Hardening:**
  - **Exception Dataflow:** Fixed `ast.Try` taint propagation so reachable taints from `try`, `except`, and `else` blocks conservatively flow into `finalbody` rather than resetting to the pre-try state.
  - **Same-Line Sinks:** Replaced line-based deduplication with `(lineno, col_offset)` tracking and distinct fingerprints so multiple sinks on the same source line are all captured.
  - **False-Positive Elimination on `.raw()`:** Enforced database receiver tokens and SQL command keywords on `.raw()` methods, eliminating false positives on non-database methods such as `camera.raw(user_input)`.
  - **Refined Database Receivers:** Replaced generic `"client"` substring matching with specific `"db_client"` and `"sql_client"`, preventing false positives on HTTP/API client methods without SQL keywords.
  - **Walrus & Ternary Expressions:** Added taint propagation and variable assignment tracking for walrus operators (`ast.NamedExpr`) and ternary expressions (`ast.IfExp`).
  - **Loop Target Unpacking:** Supported tuple/list target unpacking in `for` and `async for` loops (`for k, v in request.form.items():`), propagating taint to all unpacked target names.
  - **Expanded Sources & Collection Methods:** Added `.getlist()`, `.keys()`, `.values()`, `.items()`, `.pop()`, `.popitem()`, `.setdefault()`, and Django `request.body` / `request.FILES` / `request.META` to taint sources.
  - **Branch Import Preservation:** Propagated module and function aliases declared inside `if` and `try` statements to the enclosing function/module scope.
  - **Multiline Evidence Formatting:** Replaced partial first-line excerpts with AST unparsed, whitespace-normalized snippets bounded to 120 characters with secret redaction.
  - **Case-Insensitive CLI Rule Disabling:** Normalized `--disable` arguments to uppercase so `--disable sast001` cleanly disables `SAST001`.
  - **Recursion Safety:** Safely handled `RecursionError` in `ScanContext.get_ast()` and `PythonASTSecurityAnalyzer.analyze()` on pathologically nested expressions without crashing scans.
- **Python SAST Incomplete Analysis Tracking & Fail-Safe Semantics:**
  - Replaced silent skipping of unparseable or deep Python ASTs with bounded per-file diagnostic tracking in `ScanContext` and `ScanResult.errors`.
  - Discloses coverage gaps when AST parsing fails (`RecursionError`, `SyntaxError`, `ValueError`, `TypeError`) or SAST traversal encounters `RecursionError`, without leaking source contents or embedded credentials.
  - Scan completeness enforcement: sets `ScanSummary.is_complete = False` when any eligible Python file cannot be fully analyzed, while preserving findings from all successfully inspected files.
  - Fail-safe CLI exit semantics: incomplete scans without threshold-breaching findings now exit with code `3` (`EXIT_EXECUTION_ERROR`); scans with threshold-breaching findings preserve exit code `1`; only fully completed scans with zero threshold breaches return `0`.
  - Terminal reporting transparency: displays an unmistakable `Scan Incomplete` banner even when findings are present, and never displays `Scan Clean` on incomplete scans.
  - GitHub Action integration: maps incomplete scans to `scan-result=error` when findings do not breach the configured severity threshold.


---

## [0.2.0] - 2026-10-21

### Added
- **Official Composite GitHub Action (`action.yml`):** Production-ready composite action allowing automated security scanning in GitHub Actions on pushes and pull requests across Ubuntu and Windows runners.
- **Automated Markdown Step Summaries:** Structured report formatting (`src/caulk/reporting/summary.py`) appending scan outcomes, file inventory metrics, severity breakdown tables, and threshold-breaching findings to `GITHUB_STEP_SUMMARY`.
- **Markdown Injection & Forgery Hardening:** Safe dynamic Markdown rendering helpers (`escape_markdown_table_cell`, `format_table_code_cell`, `format_markdown_code_span`, `format_markdown_fenced_code`) preventing table splitting, row breakout, heading injection, active HTML tags, or code-fence escaping from malicious repository paths, filenames, or error outputs.
- **Early Composite Input Pre-Validation:** Added early bash validation in `action.yml` prior to `actions/setup-python` execution to immediately reject unsupported Python versions (< 3.11) and invalid input parameters.
- **Credential Redaction in Job Summaries:** Evidence is omitted from summary tables, referencing file paths and line numbers instead of raw source code snippets to prevent credential leaks into build logs.
- **Action Pipeline Coordinator (`src/caulk/action.py`):** Dedicated execution engine for input validation, safe temporary JSON report generation in `RUNNER_TEMP`, subprocess coordination, and exit code propagation.
- **Configurable Action Inputs:** Validated inputs for `path`, `severity-threshold` (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`), `check-vulns` (boolean), and `python-version`.
- **Action Step Outputs:** Exposes `scan-result` (`passed`, `failed`, `error`), `findings-count`, and `report-path`.
- **CI Action Integration Suite:** Extended `.github/workflows/ci.yml` with automated composite action validation on clean and vulnerable test fixtures, status code checks, and secret leakage assertions.

---

## [0.1.0] - 2026-10-21

### Added
- **Core CLI:** `caulk-security scan`, `caulk-security rules list`, and `caulk-security init` built with Typer and Rich.
- **Packaging & Distribution:** PyPI distribution package name configured as `caulk-security` with `caulk-security` as the sole console entrypoint to resolve command collisions with the unrelated historical PyPI package named `caulk`.
- **Deterministic Rule Engine:** Safe discovery walker with path traversal protection, symlink boundary validation, binary checks, and maximum depth guards.
- **Finding Model:** Typed, versionable security finding model with normalized paths, severity rank comparison, and SHA-256 deduplication fingerprints.
- **Secret Detection Rules (8 rules):**
  - `SEC001`: Private Key Material Exposed (RSA, EC, DSA, OPENSSH, PGP)
  - `SEC002`: AWS Access Key ID Detected (`AKIA` / `ASIA`)
  - `SEC003`: GitHub Personal Access Token Detected (`ghp_`, `github_pat_`, `gho_`, `ghs_`)
  - `SEC004`: Google Cloud API Key Detected (`AIza`)
  - `SEC005`: Slack Incoming Webhook URL Detected
  - `SEC006`: Database Connection String with Embedded Credentials
  - `SEC007`: Hardcoded Secret Assigned to Credential Variable
  - `SEC008`: Sensitive Environment File Committed to Repository (`.env`)
- **Security Configuration Rules (4 rules):**
  - `CFG001`: Application Debug Mode Explicitly Enabled (Django, Flask)
  - `CFG002`: Insecure Wildcard CORS Configuration with Credentials
  - `CFG003`: Docker Container Runs as Default Root User
  - `CFG004`: Sensitive Credential or Key Copied in Dockerfile
- **Dependency Inventory & Advisory Rules (3 rules):**
  - `DEP001`: Wildcard or Completely Unpinned Dependency in Manifest
  - `DEP002`: Application Manifest Present Without Corresponding Lockfile
  - `DEP003`: Known Vulnerability in Dependency (optional OSV advisory integration)
- **Dependency Parsers:** Native static parsing for `requirements.txt`, `pyproject.toml`, `package.json`, and `package-lock.json` (v1, v2, v3).
- **Redaction Engine:** Comprehensive masking of sensitive tokens in terminal outputs, JSON reports, and diagnostic logs.

[0.8.0]: https://github.com/kunal-gswm/caulk/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/kunal-gswm/caulk/compare/v0.6.2...v0.7.0
[0.6.2]: https://github.com/kunal-gswm/caulk/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/kunal-gswm/caulk/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/kunal-gswm/caulk/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/kunal-gswm/caulk/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/kunal-gswm/caulk/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/kunal-gswm/caulk/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/kunal-gswm/caulk/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/kunal-gswm/caulk/releases/tag/v0.1.0
- **Reporting:** Structured Rich terminal panels and deterministic machine-readable JSON reports.
- **Testing & Quality Gates:** 78 unit and integration tests covering positive, negative, and false-positive cases with >85% code coverage.
- **CI Workflow:** Automated GitHub Actions pipeline running test matrices on Ubuntu and Windows across Python 3.11, 3.12, and 3.13.
