# Caulk 0.8.0 Head-to-Head Comparison

Measurement-only comparison of **Caulk 0.8.0** (`caulk-security==0.8.0` from PyPI) against established open-source scanners on synthetic recall benchmarks and 15 previously unseen repositories (10 Python + 5 JS/TS), plus a separately labelled 5-repo biased comparison set.

- **Date:** 2026-12-23
- **Environment:** GitHub Actions `ubuntu-latest` (Python 3.12, Node/npm 11.21.3)
- **Workflow runs:**
  - Real repositories (20 matrix jobs): [run `51292143984`](https://github.com/kunal-gswm/caulk/actions/runs/51292143984)
  - Synthetic recall (40 Round 2 secrets, 9 Round 1 secrets, 10 SAST cases): [run `51295864984`](https://github.com/kunal-gswm/caulk/actions/runs/51295864984)
- **Safety constraints:** Caulk 0.8.0 was frozen (no source changes). No code from scanned repositories was executed. `trufflehog` ran with `--no-verification` (zero provider API calls). No secret values or raw code snippets were stored in logs, artifacts, or this report.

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

| Category | Planted | Caulk 0.8.0 | Gitleaks | TruffleHog (`--no-verif`) | detect-secrets | Semgrep (`p/secrets`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `js_ts_config` | 4 | 4 | 4 | 4 | 4 | 2 |
| `json_config` | 4 | 4 | 4 | 0 | 4 | 0 |
| `toml_config` | 4 | 4 | 4 | 0 | 4 | 0 |
| `yaml_config` | 4 | 4 | 4 | 0 | 4 | 0 |
| `properties_file` | 4 | 3 | 4 | 0 | 4 | 0 |
| `jupyter_notebook` | 4 | 4 | 0 | 0 | 0 | 0 |
| `dockerfile_env` | 4 | 4 | 3 | 0 | 4 | 0 |
| `concatenated_secret` | 4 | 2 | 0 | 0 | 4 | 0 |
| `low_entropy_password` | 4 | 4 | 0 | 0 | 4 | 0 |
| `db_url_markdown` | 4 | 4 | 0 | 4 | 0 | 0 |
| **Total** | **40** | **37 (92.5%)** | **23 (57.5%)** | **8 (20.0%)** | **32 (80.0%)** | **2 (5.0%)** |

### 2.2 Round 1 Synthetic Secrets (9 cases)

| Case | Planted | Caulk 0.8.0 | Gitleaks | TruffleHog | detect-secrets | Semgrep |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `aws_key` (`AKIA...`) | 1 | 1 | 1 | 0 | 1 | 1 |
| `github_token` (`ghp_...`) | 1 | 1 | 1 | 1 | 1 | 0 |
| `pem_private_key` | 1 | 1 | 1 | 0 | 1 | 1 |
| `db_url` (`src/db.py`) | 1 | 1 | 0 | 1 | 0 | 0 |
| `annotated_settings` | 1 | 1 | 1 | 1 | 0 | 1 |
| `slack_token` (`xoxb-...`) | 1 | 0 | 1 | 0 | 1 | 0 |
| `ci_workflow_secret` | 1 | 1 | 1 | 1 | 1 | 0 |
| `docs_db_url` (`docs/README.md`) | 1 | 0 | 0 | 1 | 0 | 0 |
| `test_secret` (`tests/`) | 1 | 1 | 1 | 0 | 1 | 0 |
| **Total** | **9** | **7 (77.8%)** | **7 (77.8%)** | **5 (55.6%)** | **6 (66.7%)** | **3 (33.3%)** |

### 2.3 Synthetic Python SAST (10 cases)

| Case | Planted | Caulk 0.8.0 | Bandit 1.8.3 | Semgrep (`p/python`) |
| --- | ---: | ---: | ---: | ---: |
| `sqli_fstring` | 1 | 1 | 1 | 1 |
| `sqli_percent` | 1 | 1 | 1 | 1 |
| `sqli_format` | 1 | 1 | 1 | 1 |
| `sqli_concat` | 1 | 1 | 1 | 0 |
| `sqli_sqlalchemy_text` | 1 | 1 | 1 | 1 |
| `cmd_subprocess_shell` | 1 | 1 | 1 | 1 |
| `cmd_os_system` | 1 | 0 | 1 | 0 |
| `unsafe_yaml` | 1 | 1 | 1 | 1 |
| `unsafe_pickle` | 1 | 0 | 1 | 0 |
| `unsafe_eval` | 1 | 1 | 1 | 1 |
| **Total** | **10** | **8 (80.0%)** | **10 (100.0%)** | **7 (70.0%)** |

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

### 3.2 Per-Repo Finding Counts & Runtimes (15 Unseen Repos)

| Repository | Caulk (off) | Caulk (deps) | Gitleaks | TruffleHog | detect-secrets | Bandit | Semgrep | OSV-Scanner | pip-audit | npm audit |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `locustio/locust` | 7 (1.8s) | 49 (6.3s) | 1 (0.9s) | 9 (3.1s) | 34 (5.2s) | 304 (2.1s) | 2 (7.2s) | 138 (4.8s) | 0 | 0 |
| `Tautulli/Tautulli` | 14 (19.6s) | 24 (6.2s) | 36 (3.7s) | 16 (4.4s) | 67 (36.6s) | 3,805 (39.3s) | 77 (99.3s) | 31 (4.8s) | 0 (12.1s) | 0 |
| `nicolargo/glances` | 20 (9.1s) | 15 (3.8s) | 0 (3.5s) | 22 (4.5s) | 73 (29.7s) | 8,050 (9.8s) | 1 (19.3s) | 14 (2.1s) | 0 (6.3s) | 0 |
| `fastapi-admin/fastapi-admin` | 8 (0.4s) | 48 (3.9s) | 0 (0.1s) | 0 (3.0s) | 1 (0.6s) | 1 (0.4s) | 1 (3.1s) | 72 (1.2s) | 0 | 0 |
| `benavlabs/FastAPI-boilerplate` | 85 (2.2s) | 34 (3.5s) | 6 (0.6s) | 4 (3.3s) | 129 (4.8s) | 2,630 (2.8s) | 2 (8.6s) | 0 (0.2s) | 0 | 0 |
| `fastapi-practices/fastapi-best-architecture` | 7 (1.5s) | 4 (0.8s) | 2 (2.8s) | 0 (4.2s) | 21 (2.4s) | 24 (1.5s) | 12 (7.0s) | 5 (0.5s) | 1 (18.9s) | 0 |
| `nsidnev/fastapi-realworld-example-app` | 2 (0.4s) | 165 (17.3s) | 0 (0.1s) | 2 (2.8s) | 21 (0.7s) | 91 (0.4s) | 0 (3.2s) | 165 (12.9s) | 0 | 0 |
| `wooey/Wooey` | 13 (1.1s) | 14 (0.7s) | 0 (0.3s) | 0 (4.0s) | 8 (2.3s) | 38 (1.3s) | 3 (6.5s) | 109 (1.0s) | 0 | 0 |
| `mozilla/addons-server` | 8 (17.0s) | 16 (5.2s) | 20 (3.8s) | 7 (6.2s) | 79 (37.2s) | 24,737 (27.6s) | 14 (45.7s) | 17 (1.3s) | 0 | 12 (1.5s) |
| `graphite-project/graphite-web` | 16 (3.1s) | 15 (0.5s) | 0 (0.7s) | 0 (3.5s) | 17 (8.8s) | 76 (3.2s) | 4 (11.9s) | 133 (1.5s) | 0 (9.6s) | 0 |
| `mongo-express/mongo-express` | 13 (0.6s) | 0 (0.8s) | 1 (1.1s) | 18 (4.5s) | 46 (5.7s) | 0 (0.2s) | 0 (3.4s) | 44 (1.4s) | 0 | 0 |
| `parse-community/parse-server` | 191 (2.9s) | 87 (12.8s) | 17 (1.4s) | 9 (3.4s) | 199 (16.5s) | 0 (0.1s) | 8 (4.7s) | 128 (2.4s) | 0 | 80 (51.2s) |
| `hagopj13/node-express-boilerplate` | 17 (0.3s) | 0 (0.3s) | 3 (0.0s) | 0 (3.0s) | 19 (0.5s) | 0 (0.2s) | 0 (2.5s) | 213 (5.2s) | 0 | 0 |
| `documenso/documenso` | 44 (6.6s) | 63 (7.6s) | 22 (5.3s) | 36 (5.3s) | 85 (45.5s) | 0 (0.2s) | 1 (10.9s) | 35 (2.2s) | 0 | 19 (3.9s) |
| `vercel/commerce` | 0 (0.3s) | 3 (0.9s) | 0 (0.0s) | 0 (3.4s) | 121 (0.7s) | 0 (0.2s) | 0 (2.7s) | 21 (2.0s) | 0 | 0 |

### 3.3 Overlap Analysis (15 Unseen Repos, Exact `(repo, category, path, line)`)

| Comparable Category | Caulk-Only Locations | Other-Tool-Only Locations | Shared (Caulk + ≥1 Other) |
| --- | ---: | ---: | ---: |
| **Secrets** (`caulk` vs `gitleaks`, `trufflehog`, `detect-secrets`, `semgrep`) | 207 | 876 | 155 |
| **SAST / Injection** (`caulk` vs `bandit`, `semgrep`) | 2 | 39,671 | 1 |

For **Dependencies**, `osv-scanner` (`1,125`) found roughly double the CVE advisories of `caulk --check-vulns` (`537`, which includes `51` `LOW`/`INFO` hygiene items), largely because `osv-scanner` resolves `poetry.lock`, `pnpm-lock.yaml`, `yarn.lock`, and `uv.lock` across more ecosystems. `pip-audit -r requirements*.txt` found only `1` advisory because most modern Python repos in the sample use `pyproject.toml` / lockfiles rather than root `requirements*.txt`.

---

## 4. Blind Labelling Results (75-Item Stratified Sample, `random.Random(42)`)

25 `caulk_only`, 25 `other_only`, and 25 `shared` locations from the 15 unseen repos were shuffled together without tool names or rule IDs, labelled `true` / `false` / `unsure` from code context, and then unblinded.

### 4.1 By Overlap Bucket

| Bucket | Sampled | True | False | Unsure | Precision Range `[T/N, (T+U)/N]` |
| --- | ---: | ---: | ---: | ---: | --- |
| `shared` | 25 | 1 | 22 | 2 | **4.0% – 12.0%** |
| `caulk_only` | 25 | 0 | 25 | 0 | **0.0% – 0.0%** |
| `other_only` | 25 | 0 | 24 | 1 | **0.0% – 4.0%** |

### 4.2 By Tool (on the 75-Item Sample)

| Tool | Items in Sample | True | False | Unsure | Precision Range |
| --- | ---: | ---: | ---: | ---: | --- |
| **Caulk** (`caulk_only` + `shared`) | 50 | 1 | 47 | 2 | **2.0% – 6.0%** |
| **detect-secrets** | 25 | 1 | 22 | 2 | **4.0% – 12.0%** |
| **Bandit** | 24 | 0 | 23 | 1 | **0.0% – 4.2%** |
| **Gitleaks** | 2 | 1 | 1 | 0 | **50.0% – 50.0%** |
| **TruffleHog** | 1 | 0 | 1 | 0 | **0.0% – 0.0%** |

**What the true / unsure items were:**
- **1 True (`shared`):** `fastapi-practices/fastapi-best-architecture` `deploy/backend/docker-compose/.env.server:17` (`TOKEN_SECRET_KEY`, found by `caulk` `SEC007` [`MEDIUM`], `gitleaks` `generic-api-key` [`HIGH`], and `detect-secrets`).
- **2 Unsure (`shared`):** `mozilla/addons-server` `settings.py:133` (dev-default secret key) and `benavlabs/FastAPI-boilerplate` `backend/src/modules/user/service.py:95` (hardcoded password in seed/example helper). Both flagged by `caulk` (`MEDIUM`) and `detect-secrets`.
- **1 Unsure (`other_only`):** `Tautulli/Tautulli` `plexpy/libraries.py:1087` (`bandit` `B608` SQL string construction, full function not inspected).
- Every `caulk_only` item (25/25) was a test-suite password/mock token, `README` example, or `docker-compose.yml` `guest:guest`. Every `bandit` `other_only` item except one (23/24) was `B101` (`assert_used` in tests). The single `trufflehog` item in the sample was a `sha512-...` SRI hash in `pnpm-lock.yaml`.

---

## 5. Biased-Toward-Caulk Comparison Set (5 Tuned Repos from `holdout_round6.md`)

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

## 6. Where Caulk Adds Nothing vs. Where Caulk Adds Something

### Where Caulk Adds Nothing
- **Python SAST breadth:** Bandit (10/10 synthetic, `1,798` non-`B101` real findings) and Semgrep (`p/python`, `110` SAST findings on unseen repos) cover far more Python bug classes (e.g., `pickle`, `os.system`, weak hashes, logger leaks) than Caulk's 4 SAST rules (`3` SAST findings across 15 unseen repos).
- **Dependency CVE coverage:** `osv-scanner` (`1,125` advisories vs. Caulk's `537` total dep findings) covers more lockfile formats (`poetry.lock`, `pnpm-lock.yaml`, `yarn.lock`, `uv.lock`) with lower overhead.
- **Standalone secret precision over Gitleaks:** On the 75-item blind sample, Caulk's `207` Caulk-only secret findings had `0/25` true positives (all test/doc/compose noise), and Caulk missed `xoxb-` Slack bot tokens that Gitleaks and `detect-secrets` caught.

### Where Caulk Adds Something
- **Single-binary baseline + default-quiet CI gate:** Unlike Bandit (`37,958` `B101` test-assert findings out of the box) or `detect-secrets` (`920` unseen / `26,063` biased `MEDIUM` findings), Caulk's path-aware severity tiers keep default `HIGH`+`CRITICAL` gates quiet (`3` `HIGH`+`CRITICAL` across all 15 unseen repos in `--offline` mode) while retaining `LOW`/`MEDIUM` visibility.
- **Format gaps in other secret scanners:** On synthetic Round 2 cases, Caulk detected `.ipynb` notebooks (`4/4`, missed by all 4 other scanners) and markdown DB URLs (`4/4`, caught only by Caulk and TruffleHog).
- **Dependency & npm hygiene checks (`DEP001`/`DEP002`, `NPM001`–`NPM003`):** Unpinned Python requirements (`51` findings) and missing lockfiles (`19` findings) are not reported by `osv-scanner` or `pip-audit`.

---

## 7. What a Fair Critic Would Say About This Method

1. **Small blind sample (`75` items):** 25 items per bucket gives wide confidence intervals and only `1`–`2` items for lower-volume tools like `gitleaks` and `trufflehog` in the random draw.
2. **Default configs penalize Bandit and `detect-secrets`:** Running `bandit -r .` without `-x tests -s B101` and `detect-secrets scan --all-files` without a baseline inflates their raw counts with known-noisy defaults.
3. **Working-tree-only comparison:** Running `gitleaks dir` and `trufflehog filesystem` on `--depth 1` checkouts excludes Git commit history (`caulk-security scan-history`, `gitleaks git`, `trufflehog git`).
4. **Synthetic recall bias:** Round 2 (`40` secrets) was constructed using Caulk's own `eval/recall_round2_generator.py`, which favors Caulk (`37/40`) over tools not tuned on those templates.
5. **Human single-rater labelling:** All 75 items were labelled by one reviewer from 5-line snippets (`3` marked `unsure` where full-function context was absent).
