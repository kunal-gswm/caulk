# Detection Coverage & Rule Matrix

Caulk emphasizes high-confidence, deterministic detections. This document outlines the security rules implemented in the current version alongside planned capabilities.

---

## 1. Implemented MVP Rules

### A. Secret Exposure (`SECRET`)

| Rule ID | Title | Severity | Confidence | Target Files | Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `SEC001` | Private Key Material Exposed | `CRITICAL` | `CONFIRMED` | All files | Detects unencrypted private cryptographic keys (RSA, EC, DSA, OPENSSH, PGP) using deterministic ASN.1/PEM headers. |
| `SEC002` | AWS Access Key ID Detected | `CRITICAL` | `HIGH` | All files | Detects 20-character AWS Access Key IDs (`AKIA` / `ASIA` prefixes), excluding uniform dummy character runs. |
| `SEC003` | GitHub Personal Access Token Detected | `CRITICAL` | `HIGH` | All files | Detects personal access tokens, fine-grained tokens, and OAuth keys (`ghp_`, `github_pat_`, `gho_`, `ghs_`). |
| `SEC004` | Google Cloud API Key Detected | `MEDIUM` | `MEDIUM` | All files | Detects 39-character Google Cloud/Firebase API keys (`AIza` prefix). |
| `SEC005` | Slack Incoming Webhook URL / Token Detected | `CRITICAL` / `HIGH` | `HIGH` | All files | Detects unauthenticated incoming Slack webhook URLs (`https://hooks.slack.com/services/...`, `HIGH`) and structured Slack API/app tokens (`xoxb-`, `xoxp-`, `xoxa-`, `xoxr-` with numeric ID segments, and `xapp-`, `CRITICAL`). `SEC005` is the sole owner of Slack webhooks and Slack API/app tokens. |
| `SEC006` | Database Connection String with Credentials | `MEDIUM` | `MEDIUM` | All files | Detects database connection URIs (`postgres://`, `mysql://`, `mongodb://`, `redis://`) containing embedded non-placeholder credentials. |
| `SEC007` | Hardcoded Secret Assigned to Credential Variable | `MEDIUM` | `MEDIUM` | Source code & configs | Detects quoted/unquoted assignments to credential variables (including prefixed names like `db_password`, `jwt_secret`, `aws_secret_key`) with non-placeholder values. `.json` files under locale/translation directories (`i18n/`, `locales/`, `translations/`, `lang/`) are not checked by `SEC007` (by design), while source/config files under those directories are scanned normally. |
| `SEC008` | Sensitive Environment File Committed to Repository | `MEDIUM` | `MEDIUM` | `.env*` | Detects `.env`, `.env.local`, `.env.production` files containing plausible credential assignments. Does not flag `.env.example` or templates. |
| `SEC009` | Provider API or Package Registry Token Detected | `CRITICAL` | `HIGH` | All files | Detects high-signal Stripe live keys, PyPI API tokens, npm access tokens, OpenAI keys, and Anthropic keys. Yields on Slack spans owned by `SEC005`. |

**Rule Ownership & Deduplication (`SEC005` vs `SEC009`):**
- **Ownership:** `SEC005` owns Slack incoming webhooks and Slack API/app tokens (`xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`, `xapp-`). `SEC009` handles non-Slack provider-prefixed tokens and yields on Slack spans owned by `SEC005` so one credential produces one finding.
- **Severity & Confidence Resolution:** To preserve the highest severity previously emitted, `SEC005` reports `CRITICAL` (`HIGH` confidence) for `xox*`/`xapp` Slack API/app tokens in production paths and `HIGH` (`HIGH` confidence) for incoming webhook URLs, capped at `MEDIUM` severity (`LOW` confidence) in test/fixture/doc paths.
- **Supporting Rule Information:** Only the owning rule (`SEC005`) is emitted as a finding; `SEC009` does not emit a duplicate finding for Slack tokens, and `SEC005` serves as the single canonical rule ID for Slack credentials in triage, JSON, SARIF, and baselines.

#### Known Limitations (`SEC007` Variable-Name Allowlist)
- Provider-named assignments without an explicit `api_key`/`auth_token`/`secret_key`-style suffix (such as `SLACK_TOKEN = "..."`) and bare `SECRET = "..."` / `TOKEN = "..."` assignments in code files are **not** flagged by `SEC007`, because `is_sensitive_credential_name()` runs with `include_generic=False` and requires a matching suffix in `_CREDENTIAL_TWO_TOKEN_SUFFIXES` (or `password`/`passwd`).
- `.env` files behave differently: `SEC008` flags committed `.env` files containing plausible credential assignments (including `SLACK_TOKEN=...`).
- All findings emitted by `SEC007` and `SEC008` are `MEDIUM` severity.

Evidence (10 synthetic variants with random alphanumeric values):

| Variant | File | Caulk | Gitleaks `8.21.2` | `detect-secrets` `1.5.0` |
| :--- | :--- | :--- | :--- | :--- |
| `SLACK_TOKEN = "<24 chars>"` | `src/cfg.py` | — | `generic-api-key` | — |
| `SLACK_TOKEN = "<20 chars>"` | `src/cfg.py` | — | `generic-api-key` | — |
| `SLACK_TOKEN = "<32 chars>"` | `src/cfg.py` | — | `generic-api-key` | `Base64 High Entropy String` |
| `SLACK_TOKEN = "<40 chars>"` | `src/cfg.py` | — | `generic-api-key` | `Base64 High Entropy String` |
| `API_KEY = "<20 chars>"` | `src/cfg.py` | `SEC007` (`MEDIUM`) | `generic-api-key` | `Secret Keyword` |
| `SECRET = "<32 chars>"` | `src/cfg.py` | — | `generic-api-key` | `Base64 High Entropy String`, `Secret Keyword` |
| `AUTH_TOKEN = "<40 chars>"` | `src/cfg.py` | `SEC007` (`MEDIUM`) | `generic-api-key` | `Base64 High Entropy String` |
| `SLACK_TOKEN=<32 chars>` (unquoted) | `.env` | `SEC008` (`MEDIUM`) | `generic-api-key` | `Base64 High Entropy String` |
| `API_KEY: <32 chars>` (unquoted) | `config.yaml` | `SEC007` (`MEDIUM`) | `generic-api-key` | `Base64 High Entropy String`, `Secret Keyword` |
| `AUTH_TOKEN: "<32 chars>"` | `config.yaml` | `SEC007` (`MEDIUM`) | `generic-api-key` | `Base64 High Entropy String` |

### B. Security Configuration (`CONFIGURATION`)

| Rule ID | Title | Severity | Confidence | Target Files | Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `CFG001` | Application Debug Mode Explicitly Enabled | `HIGH` | `HIGH` | `*.py`, `*.json`, `*.toml` | Detects hardcoded `DEBUG = True` in Django settings or `app.run(debug=True)` in Flask without environment variable guards. |
| `CFG002` | Insecure Wildcard CORS Configuration with Credentials | `HIGH` | `HIGH` | `*.py`, `*.js`, `*.ts` | Detects `allow_origins=["*"]` or wildcard origin paired with `allow_credentials=True` in FastAPI, Flask-CORS, and Express. |
| `CFG003` | Docker Container Runs as Default Root User | `MEDIUM` | `HIGH` | `Dockerfile*` | Identifies Dockerfiles that omit a non-root `USER` instruction or explicitly set `USER root` before runtime entrypoints. |
| `CFG004` | Sensitive Credential or Key Copied in Dockerfile | `CRITICAL` | `HIGH` | `Dockerfile*` | Detects `COPY` or `ADD` statements that bake `.env`, `id_rsa`, or `credentials.json` directly into container image layers. |

### C. Dependency Manifests & Inventory (`DEPENDENCY`)

Caulk includes 5 built-in deterministic dependency and npm hygiene rules in the default rule registry (`DEP001`, `DEP002`, and `NPM001`–`NPM003`), which operate fully offline (see also [docs/javascript.md](javascript.md) and [docs/rules.md](rules.md)):

| Rule ID | Title | Severity | Confidence | Target Files | Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `DEP001` | Wildcard or Completely Unpinned Dependency Version | `LOW` | `HIGH` | `package.json`, `requirements.txt`, `pyproject.toml` | Identifies packages specified as `*` or `latest` or naked package names without version constraints. |
| `DEP002` | Application Manifest Present Without Corresponding Lockfile | `INFO` | `HIGH` | `package.json` (per directory) | Flags package directories containing `package.json` without a corresponding committed lockfile (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`). |
| `NPM001` | Suspicious npm Lifecycle Script | `MEDIUM` | `MEDIUM` | `package.json` | Detects `preinstall`/`install`/`postinstall` scripts that fetch or pipe remote code to a shell. |
| `NPM002` | Non-Registry npm Dependency Specifier | `MEDIUM` / `LOW` | `HIGH` | `package.json` | Flags git, HTTP, and external tarball dependency specs (`LOW` when commit-SHA-pinned). |
| `NPM003` | Insecure or Unverified npm Lockfile Package | `HIGH` / `MEDIUM` | `HIGH` | `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml` | Flags cleartext `http://` tarball URLs (`HIGH`, including `yarn.lock` and `pnpm-lock.yaml`) or missing `integrity` on `https://` registry tarballs (`MEDIUM`). |

#### Optional OSV Advisory Lookups (`DEP003`)

In addition to the 22 default built-in offline rules, Caulk can optionally query the public OSV.dev batch API (`/v1/querybatch` + `/v1/vulns/{id}` hydration) for verified security advisories against pinned lockfile dependencies (`package-lock.json`, `requirements.txt`, `uv.lock`, `poetry.lock`) when explicitly requested:

| Finding ID | Title | Severity | Confidence | Target Files | Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `DEP003` | Known Vulnerability in Dependency (OSV Advisory) | `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` | `CONFIRMED` | Lockfiles / Pinned manifests | Generated dynamically when outbound advisory queries are enabled via `--check-vulns` (or `enable_advisories = true` in `.caulk.toml`). Because it relies on opt-in network lookups, `DEP003` is not registered in the default built-in offline rule registry (`caulk-security rules list`). |

### D. Git History Secret Scanning (`HISTORICAL`) — Added in v0.3.0

Caulk includes a dedicated Git history inspection subsystem (`caulk-security history scan`) reusing the deterministic secret rules (`SEC001`–`SEC009`) across all reachable commits in the repository:

- **Attribution:** Maps findings directly to commit SHA, author name/email, author timestamp (ISO 8601), and commit message subject.
- **Deduplication:** Uses parent-blob comparison to report findings exclusively in the commit where the secret was introduced or modified.
- **Deleted & Replaced Secrets:** Detects secrets even if removed, renamed, or replaced with placeholders in subsequent commits.
- **5-Point Remediation:** Generates tailored, actionable 5-step guidance (historical exposure, deletion ineffectiveness, immediate provider rotation, access log auditing, and safe post-rotation history rewriting).

### E. Python Static Application Security Testing (`SAST`) — Added in v0.3.0

Caulk implements deterministic AST-based static analysis with intraprocedural taint tracking across Python source files:

| Rule ID | Title | Severity | Confidence | Target Files | Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `SAST001` | Python SQL Injection | `HIGH` | `HIGH` | `*.py` | Detects unsanitized dynamic values (from Flask/Django requests, `input()`, `sys.argv`) formatted via f-strings, concatenation (`+`), `%` formatting, or `.format()` and executed by database sinks (`cursor.execute()`, `.executemany()`, `.executescript()`, `.raw()`). Parameterized queries (`%s`, `?`, `:param`) and static queries are not flagged. |
| `SAST002` | Command Injection via Shell Execution | `HIGH` / `MEDIUM` | `HIGH` / `MEDIUM` | `*.py` | Detects dynamic untrusted values (`HIGH`) or unsanitized function parameters (`MEDIUM`) passed to always-shell sinks (`os.system()`, `os.popen()`, `subprocess.getoutput()`, `subprocess.getstatusoutput()`) or subprocess calls with `shell=True` (`subprocess.run()`, `Popen()`, `call()`, `check_call()`, `check_output()`). Resolves import aliases; suppresses `shlex.quote()` and safe argument lists without `shell=True`. |
| `SAST003` | Python Code Injection via `eval`/`exec` | `CRITICAL` / `MEDIUM` | `HIGH` / `MEDIUM` | `*.py` | Detects untrusted dynamic values passed to `eval()`, `exec()`, or `compile()` (`CRITICAL`, including `builtins` aliases), and non-constant arguments passed to `eval()`, `exec()`, or `compile()` (`MEDIUM` — dangerous-pattern advisories, not confirmed vulnerabilities; downgraded to `LOW` in test/fixture/example/doc paths, and in `lib/`/`libs/` vendored directories for non-tainted advisories only so vendored third-party libraries do not flood `MEDIUM` while tainted `CRITICAL` findings stay `CRITICAL`). Static constants, `ast.literal_eval()`, and module-rebound `eval`/`exec`/`compile` names are not flagged; nested `exec(compile(...))` emits a single finding. |
| `SAST004` | Unsafe Deserialization | `HIGH` / `MEDIUM` | `HIGH` / `MEDIUM` | `*.py` | Detects `yaml.load()` calls lacking `SafeLoader`/`CSafeLoader`/`BaseLoader` (`HIGH`), tainted payloads passed to `pickle`/`marshal` `load`/`loads` (`HIGH`), and non-constant arguments passed to `pickle`/`marshal` `load`/`loads` (`MEDIUM` — dangerous-pattern advisories, not confirmed vulnerabilities). |

#### Taint Tracking and Dataflow Model
- **Sources Tracked:** `input()`, `builtins.input()`, `sys.argv` / `argv[...]`, Flask request objects (`request.args`, `request.form`, `request.values`, `request.json`, `request.data`, `request.get_json()`, `request.headers`, `request.cookies`), and Django request objects (`request.GET`, `request.POST`, `request.COOKIES`, `request.body`, `request.FILES`, `request.META`).
- **Collection Methods:** Tracks taint across collection lookups including `.get()`, `.getlist()`, `.keys()`, `.values()`, `.items()`, `.pop()`, and dictionary subscripting (`req['field']`).
- **Expression Constructs:** Supports f-strings (`JoinedStr`), binary formatting (`+`, `%`), method formatting (`.format()`), string transformations (`strip`, `upper`, `lower`, `replace`, `join`), ternary expressions (`IfExp`), and walrus operators (`NamedExpr`).
- **Control Flow & Scopes:** Conservative branch merging across `if/else`, `for/while` loops (including tuple unpacking targets `for k, v in ...`), and `try/except/finally` exception handlers. Function definitions and class definitions maintain strict scope isolation. Module and function import aliases are tracked intraprocedurally.

#### Receiver and Sink Heuristics
- **Database Sinks:** Methods `execute`, `executemany`, `executescript`, and `raw` are evaluated with false-positive controls. Sinks executing queries containing explicit SQL command keywords (`SELECT`, `INSERT`, `UPDATE`, `DELETE`, `DROP`, `CREATE`, `ALTER`, `REPLACE`, `TRUNCATE`, `MERGE`, `GRANT`, `REVOKE`, `UNION`, `PRAGMA`, `EXEC`, `EXECUTE`, `CALL`, etc.) are detected regardless of receiver name. Dynamic query variables without literal segments require verified database handles (`cursor`, `cur`, `conn`, `connection`, `db`, `database`). Unrelated objects (e.g. `camera.raw`, `http_client.execute`, `task_runner.execute`) without SQL keywords are cleanly excluded.
- **Shell Sinks:** Subprocess sinks require statically truthy `shell=True` (or always-shell wrappers like `os.system`). Ordinary subprocess invocations passing argument lists without `shell=True` are recognized as safe and are not flagged.
- **Multiple Sinks & Formatting:** Multiple sink invocations on a single source line are deduplicated by `(lineno, col_offset)` with distinct deterministic fingerprints. Multiline sink calls report single-line reconstructed call expressions bounded to 120 characters with automatic secret redaction.

#### Explicit Analysis Limitations
- **Intraprocedural Scope:** Analysis operates intraprocedurally within individual files and function scopes. Taint across complex inter-module call graphs, dynamically dispatched methods, or class inheritance hierarchies is not tracked.
- **Dynamic Reflection:** Taint originating from or passed through `getattr()`, `setattr()`, `eval()`, `exec()`, or custom C-extension functions is outside the scope of AST static inspection.
- **Analysis Failures & Coverage Gap Disclosure:** If an eligible Python file cannot be parsed or analyzed due to `RecursionError`, `SyntaxError`, `ValueError`, or `TypeError`, Caulk safely isolates the failure, records structured per-file diagnostics identifying the affected file without leaking source code, preserves valid findings from all successfully analyzed files, and sets `is_complete=False` (failing closed with exit code 3 if no threshold breach is present). An uninspected file is never misrepresented as clean.


---

## 2. Web Security Inspector Rules (`WEB001`–`WEB022`) — Added in v0.5.0

| Rule ID | Title | Severity | Classification |
| :--- | :--- | :---: | :--- |
| `WEB001` | Site Served Over Unencrypted HTTP | `HIGH` | `verified_vulnerability` |
| `WEB002` | HTTP Counterpart Does Not Redirect to HTTPS | `MEDIUM` | `configuration_weakness` |
| `WEB003` | Redirect Downgrade / Excessive Redirect Chain | `HIGH`/`LOW` | `verified_vulnerability` / `configuration_weakness` |
| `WEB004` | Invalid, Untrusted, Expired, or Expiring TLS Certificate | `CRITICAL`/`MEDIUM` | `verified_vulnerability` / `configuration_weakness` |
| `WEB005` | Deprecated TLS Protocol Version (`TLSv1` / `TLSv1.1`) | `HIGH` | `configuration_weakness` |
| `WEB006` | Missing or Weak `Strict-Transport-Security` (HSTS) | `MEDIUM`/`LOW` | `configuration_weakness` |
| `WEB007` | Missing or Permissive `Content-Security-Policy` (CSP) | `MEDIUM`/`LOW` | `configuration_weakness` |
| `WEB008` | Missing Clickjacking Protection (`X-Frame-Options` / `frame-ancestors`) | `MEDIUM` | `configuration_weakness` |
| `WEB009` | Missing or Invalid `X-Content-Type-Options` | `LOW` | `configuration_weakness` |
| `WEB010` | Missing or Unsafe `Referrer-Policy` | `LOW` | `configuration_weakness` |
| `WEB011` | Missing `Permissions-Policy` | `INFO` | `configuration_weakness` |
| `WEB012` | Missing `Cross-Origin-Resource-Policy` | `INFO` | `configuration_weakness` |
| `WEB013` | Server Software Version Disclosed in Headers | `LOW` | `configuration_weakness` |
| `WEB014` | Server Error Response (`5xx`) / Stack Trace Indicator | `HIGH`/`MEDIUM` | `configuration_weakness` |
| `WEB015` | Insecure Cookie Configuration (`Secure`/`HttpOnly`/`SameSite`) | `HIGH`/`MEDIUM` | `configuration_weakness` |
| `WEB016` | Active or Passive Mixed Content on HTTPS Page | `HIGH`/`MEDIUM` | `verified_vulnerability` / `configuration_weakness` |
| `WEB017` | Permissive Wildcard or Reflected CORS Configuration | `HIGH`/`LOW` | `verified_vulnerability` / `configuration_weakness` |
| `WEB018` | Public Directory Listing Enabled | `MEDIUM` | `configuration_weakness` |
| `WEB019` | Publicly Exposed Config/Metadata File (`/.env`, `/.git/*`, `/config.json`) | `CRITICAL`–`MEDIUM` | `verified_vulnerability` |
| `WEB020` | Missing `security.txt` Disclosure Policy | `INFO` | `configuration_weakness` |
| `WEB021` | Sensitive Paths Listed in `robots.txt` | `INFO` | `configuration_weakness` |
| `WEB022` | Public JavaScript Source Map Exposed (`.js.map`) | `LOW` | `configuration_weakness` |

**Web Inspector Limitations:** The inspector performs unauthenticated, read-only (`GET`/`HEAD`) same-origin checks within configured page/depth/rate budgets. When an origin returns HTTP `5xx`, Caulk records `WEB014`, skips inconclusive application header/metadata checks, and marks the scan incomplete (`is_complete=False`). It cannot inspect authenticated flows, server source code, or server logs from a URL alone.

---

## 3. Offline Log Analyzer Rules (`LOG001`–`LOG007`) — Added in v0.5.0

All log findings apply to user-supplied Nginx/Apache access and error logs and are classified as `suspicious_indicator` (a suspicious request in a log does not by itself prove exploitation):

| Rule ID | Title | Severity | Classification |
| :--- | :--- | :---: | :--- |
| `LOG001` | Repeated Suspicious Requests from Single Client IP | `HIGH` | `suspicious_indicator` |
| `LOG002` | High Rate of HTTP `401`/`403`/`404`/`5xx` Responses | `MEDIUM` | `suspicious_indicator` |
| `LOG003` | Path Traversal Probe Pattern (`../`, `%2e%2e`, `/etc/passwd`, `win.ini`) | `MEDIUM` | `suspicious_indicator` |
| `LOG004` | SQL Injection-Like Request Pattern (`UNION SELECT`, `' OR 1=1`, `SLEEP(`) | `MEDIUM` | `suspicious_indicator` |
| `LOG005` | Unusual HTTP Method (`TRACE`, `TRACK`, `CONNECT`, `DEBUG`, `PROPFIND`) | `LOW` | `suspicious_indicator` |
| `LOG006` | Automated Scanner User-Agent (`sqlmap`, `nikto`, `gobuster`, `nuclei`, etc.) | `LOW` | `suspicious_indicator` |
| `LOG007` | Repeated Authentication Failures (Access or Error Logs) | `HIGH` | `suspicious_indicator` |

---

## 4. Finding Classifications & Incomplete Scan Semantics

- **Classifications:** Web and log findings include an optional `classification` field distinguishing `verified_vulnerability`, `configuration_weakness`, and `suspicious_indicator`.
- **Fail-Closed Completeness (`is_complete`):** If unreadable files, AST parse/recursion failures, shallow Git clones, missing Git objects, SSRF/DNS failures, HTTP `5xx` inconclusive responses, or unrecognized log formats prevent complete inspection, Caulk sets `summary.is_complete = False`, lists skipped checks in `checks_not_performed`, and exits with code `3` (`EXIT_EXECUTION_ERROR`) unless a higher-priority severity threshold breach (`exit 1`) occurred.

---

## 5. Planned Checks (Future Milestones)

1. **Lockfile Parsing Extensions:** Full dependency-tree version/integrity parsing for `yarn.lock` (v1/v2), `pnpm-lock.yaml`, and `Pipfile.lock` (beyond `NPM003`'s cleartext `http://` tarball URL check).
2. **Infrastructure-as-Code (IaC) Rules:** Terraform/OpenTofu misconfigurations and GitHub Actions workflow checks.
3. **Additional SAST Patterns:** Python SSRF heuristics on unchecked URL fetching.
