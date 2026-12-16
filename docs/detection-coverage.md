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
| `SEC004` | Google Cloud API Key Detected | `HIGH` | `HIGH` | All files | Detects 39-character Google Cloud/Firebase API keys (`AIza` prefix). |
| `SEC005` | Slack Incoming Webhook URL Detected | `HIGH` | `HIGH` | All files | Detects unauthenticated incoming Slack webhook URLs (`https://hooks.slack.com/services/...`). |
| `SEC006` | Database Connection String with Credentials | `HIGH` | `HIGH` | All files | Detects database connection URIs (`postgres://`, `mysql://`, `mongodb://`, `redis://`) containing embedded non-placeholder credentials. |
| `SEC007` | Hardcoded Secret Assigned to Credential Variable | `HIGH` | `MEDIUM` | Source code & configs | Detects quoted/unquoted assignments to credential variables (including prefixed names like `db_password`, `jwt_secret`, `aws_secret_key`) with non-placeholder values. |
| `SEC008` | Sensitive Environment File Committed to Repository | `HIGH` | `HIGH` | `.env*` | Detects `.env`, `.env.local`, `.env.production` files containing active assignments. Does not flag `.env.example` or templates. |
| `SEC009` | Provider API or Package Registry Token Detected | `CRITICAL` | `HIGH` | All files | Detects high-signal Stripe live keys, Slack tokens (`xox*`), PyPI API tokens, and npm access tokens. |

### B. Security Configuration (`CONFIGURATION`)

| Rule ID | Title | Severity | Confidence | Target Files | Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `CFG001` | Application Debug Mode Explicitly Enabled | `HIGH` | `HIGH` | `*.py`, `*.json`, `*.toml` | Detects hardcoded `DEBUG = True` in Django settings or `app.run(debug=True)` in Flask without environment variable guards. |
| `CFG002` | Insecure Wildcard CORS Configuration with Credentials | `HIGH` | `HIGH` | `*.py`, `*.js`, `*.ts` | Detects `allow_origins=["*"]` or wildcard origin paired with `allow_credentials=True` in FastAPI, Flask-CORS, and Express. |
| `CFG003` | Docker Container Runs as Default Root User | `MEDIUM` | `HIGH` | `Dockerfile*` | Identifies Dockerfiles that omit a non-root `USER` instruction or explicitly set `USER root` before runtime entrypoints. |
| `CFG004` | Sensitive Credential or Key Copied in Dockerfile | `CRITICAL` | `HIGH` | `Dockerfile*` | Detects `COPY` or `ADD` statements that bake `.env`, `id_rsa`, or `credentials.json` directly into container image layers. |

### C. Dependency Manifests & Inventory (`DEPENDENCY`)

Caulk includes 2 built-in deterministic dependency rules in the default rule registry (`DEP001` and `DEP002`), which operate fully offline:

| Rule ID | Title | Severity | Confidence | Target Files | Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `DEP001` | Wildcard or Completely Unpinned Dependency Version | `LOW` | `HIGH` | `package.json`, `requirements.txt`, `pyproject.toml` | Identifies packages specified as `*` or `latest` or naked package names without version constraints. |
| `DEP002` | Application Manifest Present Without Corresponding Lockfile | `INFO` | `HIGH` | `package.json` (per directory) | Flags package directories containing `package.json` without a corresponding committed lockfile (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`). |

#### Optional OSV Advisory Lookups (`DEP003`)

In addition to the 19 default built-in offline rules, Caulk can optionally query the public OSV.dev batch API (`/v1/querybatch` + `/v1/vulns/{id}` hydration) for verified security advisories against pinned lockfile dependencies (`package-lock.json`, `requirements.txt`, `uv.lock`, `poetry.lock`) when explicitly requested:

| Finding ID | Title | Severity | Confidence | Target Files | Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `DEP003` | Known Vulnerability in Dependency (OSV Advisory) | `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` | `CONFIRMED` | Lockfiles / Pinned manifests | Generated dynamically when outbound advisory queries are enabled via `--check-vulns` (or `enable_advisories = true` in `.caulk.toml`). Because it relies on opt-in network lookups, `DEP003` is not registered in the default built-in offline rule registry (`caulk-security rules list`). |

### D. Git History Secret Scanning (`HISTORICAL`) — Added in v0.3.0

Caulk includes a dedicated Git history inspection subsystem (`caulk-security history scan`) reusing the deterministic secret rules (`SEC001`–`SEC008`) across all reachable commits in the repository:

- **Attribution:** Maps findings directly to commit SHA, author name/email, author timestamp (ISO 8601), and commit message subject.
- **Deduplication:** Uses parent-blob comparison to report findings exclusively in the commit where the secret was introduced or modified.
- **Deleted & Replaced Secrets:** Detects secrets even if removed, renamed, or replaced with placeholders in subsequent commits.
- **5-Point Remediation:** Generates tailored, actionable 5-step guidance (historical exposure, deletion ineffectiveness, immediate provider rotation, access log auditing, and safe post-rotation history rewriting).

### E. Python Static Application Security Testing (`SAST`) — Added in v0.3.0

Caulk implements deterministic AST-based static analysis with intraprocedural taint tracking across Python source files:

| Rule ID | Title | Severity | Confidence | Target Files | Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `SAST001` | Python SQL Injection | `HIGH` | `HIGH` | `*.py` | Detects unsanitized dynamic values (from Flask/Django requests, `input()`, `sys.argv`) formatted via f-strings, concatenation (`+`), `%` formatting, or `.format()` and executed by database sinks (`cursor.execute()`, `.executemany()`, `.executescript()`, `.raw()`). Parameterized queries (`%s`, `?`, `:param`) and static queries are not flagged. |
| `SAST002` | Command Injection via Shell Execution | `HIGH` | `HIGH` | `*.py` | Detects dynamic untrusted values passed to always-shell sinks (`os.system()`, `os.popen()`, `subprocess.getoutput()`, `subprocess.getstatusoutput()`) or subprocess calls with `shell=True` (`subprocess.run()`, `Popen()`, `call()`, `check_call()`, `check_output()`). Resolves import aliases. Safe argument lists without `shell=True` are not flagged. |
| `SAST003` | Python Code Injection via `eval`/`exec` | `CRITICAL` | `HIGH` | `*.py` | Detects untrusted dynamic values passed to `eval()` or `exec()` (including `builtins.eval`/`exec` aliases). Static constants and `ast.literal_eval()` are not flagged. |
| `SAST004` | Unsafe Deserialization | `HIGH` | `HIGH` | `*.py` | Detects tainted payloads passed to `pickle`/`marshal` `load`/`loads`, and `yaml.load()` calls lacking `SafeLoader`/`CSafeLoader`/`BaseLoader`. |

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

## 2. Planned Checks (Future Milestones)

The following capabilities are architected for upcoming releases and will be added under the same deterministic rule interface:

1. **Lockfile Parsing Extensions:**
   - Full parser for `yarn.lock` (v1 and v2 Berry) and `pnpm-lock.yaml`.
   - Python `poetry.lock` and `Pipfile.lock` deep parsing.
2. **Advanced Infrastructure-as-Code (IaC) Rules:**
   - Terraform / OpenTofu security misconfiguration checks (unencrypted S3 buckets, open security groups `0.0.0.0/0`).
   - GitHub Actions workflow analysis (unpinned actions, dangerous `pull_request_target` triggers, secret exfiltration vectors).
3. **Targeted Semantic AST Checks:**
   - Server-Side Request Forgery (SSRF) heuristics on unchecked URL fetching.
   - Insecure deserialization checks (`pickle.loads`, `yaml.load` with unsafe loaders).
