# Caulk 0.8.0 Head-to-Head Comparison

Measurement-only comparison of **Caulk 0.8.0** (`caulk-security==0.8.0` from PyPI) against established open-source scanners on synthetic recall benchmarks and 15 previously unseen repositories (10 Python + 5 JS/TS), plus a separately labelled 5-repo biased comparison set.

- **Date:** 2026-12-23
- **Environment:** GitHub Actions `ubuntu-latest` (Python 3.12, Node/npm 11.21.3)
- **Workflow runs:**
  - Real repositories (20 matrix jobs): [run `51292143984`](https://github.com/kunal-gswm/caulk/actions/runs/51292143984)
  - Synthetic recall (40 Round 2 secrets, 9 Round 1 secrets, 10 SAST cases): [run `51295864984`](https://github.com/kunal-gswm/caulk/actions/runs/51295864984)
- **Safety & redaction constraints:** Caulk 0.8.0 was frozen (no source changes). No code from scanned repositories was executed. `trufflehog` ran with `--no-verification` (zero provider API calls). No secret values, raw code snippets, or identifying paths/variable names for true or unsure third-party findings are included in logs, artifacts, or this report.

---

## 1. Tools & Pinned Versions

| Category | Tool | Version | Invocation / Config | Notes / License |
| --- | --- | --- | --- | --- |
| Multi-category | **Caulk** | `caulk-security v0.8.0` | `caulk-security scan <repo> --no-config --offline` (and `--check-vulns --category dependency` for dep comparison) | Default rules; working tree |
| Secrets | **Gitleaks** | `8.21.2` | `gitleaks dir <repo> --no-banner --report-format json` | Default rules; working tree |
| Secrets | **TruffleHog** | `3.101.0` | `trufflehog filesystem <repo> --no-verification --json` | `--no-verification`; working tree |
| Secrets | **detect-secrets** | `1.5.0` | `detect-secrets scan --all-files` (in repo `cwd`) | Default plugins |
| Python SAST | **Bandit** | `1.8.3` | `bandit -r <repo> -f json -q` | Default rules (`B101` included) |
| SAST / Secrets | **Semgrep OSS** | `1.102.0` | `semgrep scan --config p/python --config p/secrets --json --quiet` | Engine: LGPL-2.1; Registry rules (`p/python`, `p/secrets` fetched 2026-12-23): **Semgrep Rules License v1.0** (source-available, restricts competing commercial use) |
| Dependencies | **OSV-Scanner** | `1.9.2` | `osv-scanner scan --recursive --format=json` | Queries OSV |
| Dependencies | **pip-audit** | `2.7.3` | `pip-audit -r <requirements*.txt> -f json` | Root `requirements*.txt` only (no repo code execution) |
| Dependencies | **npm audit** | `npm 11.21.3` | `npm audit --package-lock-only --json` | When `package-lock.json` or `npm-shrinkwrap.json` present |

---

## 2. Synthetic Recall Benchmarks

> **Caveat:** All planted cases below are **synthetic** and do not measure real-world false-alarm rates. Round 2 (`40` cases) uses `eval/recall_round2_generator.py --seed 2026` across 5 repo copies, which Caulk was previously tuned against; only the Round 1 and 10 SAST cases were not part of Round 2 tuning.

### 2.1 Round 2 Planted Secrets (40 secrets across 10 types, `--seed 2026`)

| Category | Planted | Caulk `main` (post-0.8.1) | Caulk `0.8.0` *(superseded)* | Gitleaks | TruffleHog (`--no-verif`) | detect-secrets | Semgrep (`p/secrets`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `js_ts_config` | 4 | 4 | 4 | 4 | 4 | 4 | 2 |
| `json_config` | 4 | 4 | 4 | 4 | 0 | 4 | 0 |
| `toml_config` | 4 | 4 | 4 | 4 | 0 | 4 | 0 |
| `yaml_config` | 4 | 4 | 4 | 4 | 0 | 4 | 0 |
| `properties_file` | 4 | 4 | 3 | 4 | 0 | 4 | 0 |
| `jupyter_notebook` | 4 | 4 | 4 | 0 | 0 | 1 | 0 |
| `dockerfile_env` | 4 | 4 | 4 | 3 | 0 | 4 | 0 |
| `concatenated_secret` | 4 | 4 | 2 | 0 | 0 | 4 | 0 |
| `low_entropy_password` | 4 | 4 | 4 | 0 | 0 | 4 | 0 |
| `db_url_markdown` | 4 | 4 | 4 | 0 | 4 | 0 | 0 |
| **Total** | **40** | **40 (100.0%)** *(not held-out; generator tuned against Caulk)* | **37 (92.5%)** | **23 (57.5%)** | **8 (20.0%)** | **33 (82.5%)** | **2 (5.0%)** |

> **Round 2 interpretation:** The Round 2 generator (`eval/recall_round2_generator.py`) was tuned against Caulk's own rules over several rounds, so Caulk's `40/40 (100.0%)` is **not** a held-out result. Likewise, the other tools' percentages (`57.5%` Gitleaks, `20.0%` TruffleHog `--no-verification`, `82.5%` `detect-secrets`, `5.0%` Semgrep) reflect which synthetic shapes and file formats the generator plants (such as notebooks, markdown DB URLs, and low-entropy passwords) as much as overall tool quality.

**Supersession note (`37/40` -> `40/40`):**
The earlier `37/40` (`92.5%`) result on `caulk-security==0.8.0` (kept above as superseded) was caused by two artifacts: (1) `eval/recall_round2_generator.py` previously used unsorted `rglob("*")` before `random.Random(2026)` directory selection, landing 3 of 40 cases under `ckan/i18n/*` / `netbox/translations/*`, and (2) `0.8.0` skipped all files in `i18n/`/`translations/` directories (`v0.8.1` narrowed this to `.po`/`.pot`/`.xlf`/`.xliff` and locale `.json`/`.yaml` UI phrases, restoring `40/40` on `--seed 2026` and `998/1,000` across 25 multi-seed runs).

### 2.2 Round 1 Synthetic Secrets (9 realistic cases + 1 non-realistic negative case)

| Case | Planted | Caulk `main` (post-0.8.1) | Caulk `0.8.0` *(superseded)* | Gitleaks | TruffleHog | detect-secrets | Semgrep *(v0.8.0 run)* |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `aws_key` (`AKIA...`) | 1 | 1 | 1 | 1 | 0 | 1 | 1 |
| `github_token` (`ghp_...`) | 1 | 1 | 1 | 1 | 1 | 1 | 0 |
| `pem_private_key` | 1 | 1 | 1 | 1 | 0 | 1 | 1 |
| `db_url` (`src/db.py`) | 1 | 1 | 1 | 0 | 1 | 0 | 0 |
| `annotated_settings` | 1 | 1 | 1 | 1 | 1 | 0 | 1 |
| `slack_token` (`xoxb-<12d>-<12d>-<24alnum>`) | 1 | 1 (`SEC005:CRITICAL`) | 0 | 1 (`slack-bot-token`) | 1 (`Slack`) | 1 (`Base64 High Entropy String`) | 0 |
| `ci_workflow_secret` | 1 | 1 | 1 | 1 | 1 | 1 | 0 |
| `docs_db_url` (`docs/README.md`) | 1 | 0 | 0 | 0 | 1 | 0 | 0 |
| `test_secret` (`tests/`) | 1 | 1 | 1 | 1 | 0 | 1 | 0 |
| **Total (9 realistic cases)** | **9** | **8 (88.9%)** | **7 (77.8%)** | **7 (77.8%)** | **6 (66.7%)** | **7 (77.8%)** | **3 (33.3%)** |
| `slack_token_non_realistic_alnum` *(non-realistic shape, negative case)* | 1 | 0 | 0 | 0 | 0 | 1 (`Base64 High Entropy String`) | — |

- **Why Caulk misses 1 of 9 in Round 1 (`8/9`):** The single miss is `docs_db_url` (`docs/README.md`: `postgres://app:<pw>@db.example.org/app`). `SEC006` filters connections where `is_placeholder_string(user)` is `True`, and `"app"` is in the placeholder list, so the URI is skipped.
- **Invalid `slack_token` case in the superseded `v0.8.0` run:** The earlier `v0.8.0` table claimed Caulk missed `slack_token` (`0`) while Gitleaks and `detect-secrets` caught it (`1`). In that run, `eval/head_to_head_runner.py` generated `xoxb-<12alnum>-<12alnum>-<24alnum>` using letters+digits in the numeric ID segments—an invalid Slack token format. Neither Gitleaks (`slack-bot-token`), `detect-secrets` (`SlackDetector`), nor TruffleHog (`Slack`) matched it as a Slack token; Gitleaks only matched `generic-api-key` (from `SLACK_TOKEN = "..."`) and `detect-secrets` matched `Base64 High Entropy String`. With realistic numeric ID segments (`xoxb-<12d>-<12d>-<24alnum>`), Caulk `main` (`SEC005:CRITICAL`), Gitleaks (`slack-bot-token`), and TruffleHog (`Slack`) all detect it, while the old alphanumeric shape is retained as `slack_token_non_realistic_alnum` (labelled non-realistic negative case).

### 2.3 Synthetic Python SAST (10 cases)

| Case | Pattern | Caulk 0.8.0 | Bandit 1.8.3 | Semgrep (`p/python`) | Expected by Caulk's Documented Rules? |
| --- | --- | ---: | ---: | ---: | --- |
| `sqli_fstring` | `conn.execute(f"SELECT ... {uid}")` | 1 | 1 | 1 | Yes (`SAST001`) |
| `sqli_percent` | `conn.execute("... %s" % name)` | 1 | 1 | 1 | Yes (`SAST001`) |
| `sqli_format` | `conn.execute("... {}".format(name))` | 1 | 1 | 1 | Yes (`SAST001`) |
| `sqli_concat` | `q = "SELECT ... " + uid; conn.execute(q)` | 1 | 1 | 0 | Yes (`SAST001`) |
| `sqli_sqlalchemy_text` | `session.execute(text(f"... {uid}"))` | 1 | 1 | 1 | Yes (`SAST001`) |
| `cmd_subprocess_shell` | `subprocess.check_output(f"... {host}", shell=True)` | 1 | 1 | 1 | Yes (`SAST002`) |
| `cmd_os_system` | `def run_host(host): os.system("ping -c 1 " + host)` | 0 | 1 | 0 | **Yes** (`SAST002` documents `os.system()` with dynamic values) |
| `unsafe_yaml` | `yaml.load(raw, Loader=yaml.Loader)` | 1 | 1 | 1 | Yes (`SAST004`) |
| `unsafe_pickle` | `def load_blob(data): pickle.loads(data)` | 0 | 1 | 0 | **Partial** (`SAST004` requires traced untrusted web input for `pickle.loads`, unlike `yaml.load`) |
| `unsafe_eval` | `eval(request.args.get("expr"))` | 1 | 1 | 1 | Yes (`SAST003`) |
| **Total** | — | **8 (80.0%)** | **10 (100.0%)** | **7 (70.0%)** | — |

---

## 3. Unseen Real Repositories (15 Repos: 10 Python + 5 JS/TS)

Pinned commits are listed in `eval/head_to_head_repos.md`. All tools ran with zero per-tool tuning and zero crashes (`err=None` across all 15 repos).

### 3.1 Aggregate Totals, Severity Distribution & Runtime (15 Unseen Repos)

| Tool | Total Findings | Total Runtime (s) | Severity Breakdown (as defined by tool) | Categories |
| --- | ---: | ---: | --- | --- |
| **Caulk** (`--offline`) | 445 | 67.05 | `CRITICAL`: 1, `HIGH`: 2, `MEDIUM`: 31, `LOW`: 392, `INFO`: 19 | `secrets`: 362, `dependency`: 70, `config`: 10, `sast`: 3 |
| **Caulk** (`--check-vulns`) | 537 | 70.80 | `CRITICAL`: 106, `HIGH`: 361, `MEDIUM`: 0, `LOW`: 51, `INFO`: 19 | `dependency`: 537 |
| **Gitleaks** | 108 | 24.17 | `HIGH`: 108 | `secrets`: 108 |
| **TruffleHog** (`--no-verif`) | 123 | 58.84 | `MEDIUM`: 123 (unverified) | `secrets`: 123 |
| **detect-secrets** | 920 | 197.15 | `MEDIUM`: 920 | `secrets`: 920 |
| **Bandit** | 39,756 | 89.33 | `HIGH`: 71, `MEDIUM`: 635, `LOW`: 39,050 (`B101` alone = 37,958) | `sast`: 39,756 |
| **Semgrep** (`p/python`, `p/secrets`) | 125 | 235.91 | `ERROR`: 27, `WARNING`: 93, `INFO`: 5 | `sast`: 110, `secrets`: 15 |
| **OSV-Scanner** | 1,125 | 43.41 | `HIGH`: 1,125 | `dependency`: 1,125 |
| **pip-audit** | 1 | 46.80 | `HIGH`: 1 | `dependency`: 1 |
| **npm audit** | 111 | 56.61 | `CRITICAL`: 4, `HIGH`: 40, `MODERATE`: 63, `LOW`: 4 | `dependency`: 111 |

### 3.2 Default CI Gate Comparison (15 Unseen Repos)

Default gates applied: **Caulk** `HIGH+`, **Gitleaks** any finding, **TruffleHog** any finding, **Bandit** `HIGH`, **Semgrep** any `ERROR`/`WARNING`, **OSV-Scanner** any finding.

| Repository | Caulk (`HIGH+`) | Gitleaks (any) | TruffleHog (any) | Bandit (`HIGH`) | Semgrep (`E/W`) | OSV-Scanner (any) | Blind Labels (Sample Only) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `locustio/locust` | PASS (0) | FAIL (1) | FAIL (9) | FAIL (4) | FAIL (2) | FAIL (138) | `not labelled` |
| `Tautulli/Tautulli` | PASS (0) | FAIL (36) | FAIL (16) | FAIL (53) | FAIL (76) | FAIL (31) | `0 true, 1 false, 1 unsure` |
| `nicolargo/glances` | PASS (0) | PASS (0) | FAIL (22) | PASS (0) | FAIL (1) | FAIL (14) | `0 true, 9 false` |
| `fastapi-admin/fastapi-admin` | FAIL (1) | PASS (0) | PASS (0) | PASS (0) | FAIL (1) | FAIL (72) | `0 true, 1 false` (Caulk `HIGH+` = `false`) |
| `benavlabs/FastAPI-boilerplate` | PASS (0) | FAIL (6) | FAIL (4) | FAIL (2) | FAIL (2) | PASS (0) | `0 true, 10 false, 1 unsure` |
| `fastapi-practices/fastapi-best-architecture` | PASS (0) | FAIL (2) | PASS (0) | FAIL (1) | FAIL (12) | FAIL (5) | **`1 true`** (Gitleaks + Caulk `MEDIUM`), `1 false` |
| `nsidnev/fastapi-realworld-example-app` | PASS (0) | PASS (0) | FAIL (2) | PASS (0) | PASS (0) | FAIL (165) | `0 true, 1 false` |
| `wooey/Wooey` | PASS (0) | PASS (0) | PASS (0) | FAIL (2) | FAIL (3) | FAIL (109) | `not labelled` |
| `mozilla/addons-server` | FAIL (2) | FAIL (20) | FAIL (7) | FAIL (4) | FAIL (10) | FAIL (17) | `0 true, 15 false, 1 unsure` (Caulk `HIGH+` = `0/2 true`) |
| `graphite-project/graphite-web` | PASS (0) | PASS (0) | PASS (0) | FAIL (5) | FAIL (4) | FAIL (133) | `not labelled` |
| `mongo-express/mongo-express` | PASS (0) | FAIL (1) | FAIL (18) | PASS (0) | PASS (0) | FAIL (44) | `not labelled` |
| `parse-community/parse-server` | PASS (0) | FAIL (17) | FAIL (9) | PASS (0) | FAIL (8) | FAIL (128) | `0 true, 26 false` |
| `hagopj13/node-express-boilerplate` | PASS (0) | FAIL (3) | PASS (0) | PASS (0) | PASS (0) | FAIL (213) | `0 true, 3 false` |
| `documenso/documenso` | PASS (0) | FAIL (22) | FAIL (36) | PASS (0) | FAIL (1) | FAIL (35) | `0 true, 3 false` |
| `vercel/commerce` | PASS (0) | PASS (0) | PASS (0) | PASS (0) | PASS (0) | FAIL (21) | `0 true, 1 false` (`detect-secrets` item; OSV `not labelled`) |
| **Failing Repos (/15)** | **2 / 15** | **8 / 15** | **9 / 15** | **7 / 15** | **10 / 15** | **14 / 15** | — |

> **Note:** The "Blind Labels (Sample Only)" column reflects only the `75`-item stratified sample from Section 4 (plus manual inspection of all `3` Caulk `HIGH+` findings). Dependency advisories (`OSV-Scanner`), `Bandit HIGH`, and `Semgrep` findings were not in the 75-item draw, so a `0 true` sample entry does not prove every failing tool's findings on that repo were false alarms.

- **Caulk `HIGH+` failures (3 findings across 2 repos):** All `3` were inspected and labelled **false** (`0/3` true): `1` `CFG002` (`HIGH`) in an example app, `1` `SEC001` (`CRITICAL`) in a local-development config key, and `1` `SAST002` (`HIGH`) in a documentation build helper script.
- **Other tool failures vs. blind labels:** Only `2` Gitleaks items (`1` true, `1` false) and `1` TruffleHog item (`0` true, `1` false) appeared in the 75-item blind sample; no Bandit `HIGH`, Semgrep, or OSV-Scanner items were in the 75-item draw.

### 3.3 Overlap Analysis (15 Unseen Repos, Exact `(repo, category, path, line)`)

| Comparable Category | Caulk-Only Locations | Other-Tool-Only Locations | Shared (Caulk + ≥1 Other) |
| --- | ---: | ---: | ---: |
| **Secrets** (`caulk` vs `gitleaks`, `trufflehog`, `detect-secrets`, `semgrep`) | 207 | 876 | 155 |
| **SAST / Injection** (`caulk` vs `bandit`, `semgrep`) | 2 | 39,671 | 1 |

---

## 4. Blind Labelling Results (75-Item Stratified Sample, `random.Random(42)`)

25 `caulk_only`, 25 `other_only`, and 25 `shared` locations from the 15 unseen repos were shuffled without tool names or rule IDs, labelled `true` / `false` / `unsure` from code context, and then unblinded.

### 4.1 By Overlap Bucket

| Bucket | Sampled | True | False | Unsure | Precision Range `[T/N, (T+U)/N]` |
| --- | ---: | ---: | ---: | ---: | --- |
| `shared` | 25 | 1 | 22 | 2 | **4.0% – 12.0%** |
| `caulk_only` | 25 | 0 | 25 | 0 | **0.0% – 0.0%** |
| `other_only` | 25 | 0 | 24 | 1 | **0.0% – 4.0%** |

### 4.2 Stratified by Caulk Severity Tier (75-Item Sample)

| Caulk Severity Tier | Items | True | False | Unsure | Notes |
| --- | ---: | ---: | ---: | ---: | --- |
| `CRITICAL` | 0 | 0 | 0 | 0 | — |
| `HIGH` | 0 | 0 | 0 | 0 | — |
| `MEDIUM` | 6 | 1 | 3 | 2 | `1` True (`SEC007`, also flagged by Gitleaks `HIGH` & `detect-secrets`); `2` Unsure (`SEC007`, also flagged by `detect-secrets`) |
| `LOW` | 44 | 0 | 44 | 0 | All test-suite, docs, or compose noise |
| `INFO` | 0 | 0 | 0 | 0 | — |
| *Not found by Caulk* | 25 | 0 | 24 | 1 | `23` Bandit `B101` (`LOW`), `1` Bandit `B608` (`MEDIUM`, `unsure`), `1` TruffleHog SRI hash (`false`) |

---

## 5. Docs vs. Code Verification (`DEP001`–`DEP003` & `--check-vulns`)

Verified against `src/caulk/rules/dependencies.py` and fixture scans using `caulk-security==0.8.0`:

| File | `README.md` / `docs/` / Site Claim | Code (`dependencies.py`) & Fixture Reality | Mismatch? |
| --- | --- | --- | --- |
| `requirements.txt` | `DEP001` + `DEP003` (`--check-vulns`) | `DEP001` (`LOW`) + `DEP003` (`8` advisories on `requests==2.28.0`); note `*.requirements.txt` is parsed by `DEP003` but not `DEP001` | Minor (`*.requirements.txt` asymmetry) |
| `pyproject.toml` | `README.md` lists in offline inventory; `docs/detection-coverage.md` lists under `DEP001`; `DEP003` table says "Lockfiles / Pinned manifests" | `DEP001` (`LOW`) **and** `DEP003` (`8` advisories on pinned `requests==2.28.0`) | Minor (`docs/detection-coverage.md:46` omits `pyproject.toml` from its parenthetical list) |
| `uv.lock` | `DEP003` (`--check-vulns`) | `DEP003` (`8` advisories); no `DEP001`/`DEP002` | Matches |
| `poetry.lock` | `DEP003` (`--check-vulns`) | `DEP003` (`8` advisories); no `DEP001`/`DEP002` | Matches (`DEP001` remediation text mentions `poetry.lock` even though `DEP002` only checks `package.json`) |
| `package-lock.json` | `DEP002` + `DEP003` (`--check-vulns`) | `DEP003` (`4` advisories on `lodash@4.17.20`); `npm-shrinkwrap.json` also parsed | Matches |
| `yarn.lock` | `DEP002` presence + `NPM003` `http://` only (no `DEP003`) | `0` `DEP001` / `0` `DEP003` findings on fixture | Matches |
| `pnpm-lock.yaml` | `DEP002` presence + `NPM003` `http://` only (no `DEP003`) | `0` `DEP001` / `0` `DEP003` findings on fixture | Matches |

---

## 6. Biased-Toward-Caulk Comparison Set (5 Tuned Repos from `holdout_round6.md`)

> **Label: BIASED TOWARD CAULK.** Caulk was previously tuned using `eval/holdout_round6.md`; these numbers must not be used for headline precision or noise claims.

| Tool | Total Findings (5 Repos) | Total Runtime (s) | Severity Breakdown |
| --- | ---: | ---: | --- |
| **Caulk** (`--offline`) | 460 | 123.35 | `CRITICAL`: 1, `HIGH`: 3, `MEDIUM`: 44, `LOW`: 369, `INFO`: 43 |
| **Caulk** (`--check-vulns`) | 323 | 33.55 | `CRITICAL`: 75, `HIGH`: 145, `MEDIUM`: 1, `LOW`: 59, `INFO`: 43 |
| **Gitleaks** | 78 | 49.25 | `HIGH`: 78 |
| **TruffleHog** (`--no-verif`) | 67 | 28.88 | `MEDIUM`: 67 |
| **detect-secrets** | 26,063 | 514.27 | `MEDIUM`: 26,063 |
| **Bandit** | 43,597 | 123.45 | `HIGH`: 29, `MEDIUM`: 371, `LOW`: 43,197 |
| **Semgrep** (`p/python`, `p/secrets`) | 209 | 369.77 | `ERROR`: 135, `WARNING`: 73, `INFO`: 1 |
| **OSV-Scanner** | 1,418 | 16.26 | `HIGH`: 1,418 |
| **pip-audit** | 291 | 128.68 | `HIGH`: 291 |

---

## 7. Where Caulk Adds Nothing vs. Where Caulk Adds Something

### Where Caulk Adds Nothing
- **Python SAST breadth:** Bandit (`10/10` synthetic, `1,798` non-`B101` real findings) and Semgrep (`p/python`, `110` SAST findings on unseen repos) cover far more bug classes than Caulk's 4 SAST rules (`3` SAST findings across 15 unseen repos).
- **Dependency CVE coverage:** `osv-scanner` (`1,125` advisories vs. Caulk's `537` total dep findings) covers `yarn.lock` and `pnpm-lock.yaml` (which Caulk does not parse for `DEP003`; Caulk does parse `uv.lock` and `poetry.lock`) and runs faster (`43.4s` vs `70.8s`).
- **Standalone secret precision over Gitleaks:** On the 75-item blind sample, Caulk's `207` Caulk-only secret findings had `0/25` true positives, and Caulk missed `xoxb-` Slack bot tokens that Gitleaks and `detect-secrets` caught.

### Where Caulk Adds Something
- **Default-quiet CI gate:** Under default configs, Caulk's `HIGH+` gate failed only `2/15` unseen repos (`0/3` true), whereas Gitleaks failed `8/15`, TruffleHog `9/15`, Bandit `HIGH` `7/15`, Semgrep `E/W` `10/15`, and OSV-Scanner `14/15`.
- **Format gaps in other secret scanners:** On synthetic Round 2 cases, Caulk detected `.ipynb` notebooks (`4/4`, missed by all 4 other scanners) and markdown DB URLs (`4/4`, caught only by Caulk and TruffleHog).
- **Dependency & npm hygiene checks (`DEP001`/`DEP002`, `NPM001`–`NPM003`):** Unpinned Python requirements (`51` findings) and missing lockfiles (`19` findings) are not reported by `osv-scanner` or `pip-audit`.

---

## 8. Statistical Limits & Critique

**Statistical limits:** The blind-labelled sample has `N = 75` items (`25` per overlap bucket) with only **`1` confirmed true positive** (`2`–`3` `unsure`). By the rule of three (`3 / N` upper 95% confidence bound when `0` events are observed), `0/25` true positives in `caulk_only` and `other_only` only bounds the true-positive rate below **`12.0%`** (not `0%`), and `1/25` in `shared` (`4.0%`) has a wide binomial confidence interval (`0.1%`–`20.4%`). In addition, Caulk was previously tuned on the Round 2 synthetic generator (`eval/recall_round2_generator.py`), so Round 2 recall (`37/40`) is not an independent benchmark.

**What a fair critic would also note:**
1. Default configs penalize Bandit (`B101` test asserts) and `detect-secrets` (no baseline).
2. Shallow `--depth 1` working-tree scans exclude Git history (`scan-history`, `gitleaks git`, `trufflehog git`).
3. Single-rater labelling from 5-line snippets leaves `3` items `unsure` where full-function context was absent.
