# Agent Output Performance & Payload Measurements

Measured across the **35 holdout repositories** (`eval/head_to_head_repos.md` + `eval/holdout_round6.md` + `eval/holdout_round7.md`) on `ubuntu-latest` (counts and repo indices only; zero repo names, paths, or secret values).

## 1. `--format agent` Formatter vs. Scan Time (35 Repos)

- **35-repo `--format agent` formatter latency (`8216b02` with scanner AST reuse):**
  - Default (`MEDIUM+`, `max_findings=100`): **`p95 = 428.66 ms`**, **`max = 826.57 ms`** (`repo_idx = 31`, `533` findings)
  - `--include-low` (`max_findings=0`): **`p95 = 323.84 ms`**, **`max = 2,409.63 ms`** (`repo_idx = 31`, `533` findings)
- **`repo_idx = 31` breakdown:**
  - Total `CaulkScanner.scan()` time: **`46,488.09 ms`**
  - `--format agent` (default) time: **`826.57 ms`** (**`1.8%`** of total scan time; down from `4,891.85 ms` before reusing scanner-parsed Python ASTs)
  - `--format agent --include-low` time: **`2,409.63 ms`** (down from `4,760.61 ms`)
  - Unique finding files: `179` (`144` `.py` files parsed and **`144 / 144`** reused from the scanner; `13` YAML/JSON/TOML files). Cold-cache standalone `finding_id`/anchor breakdown on `repo_idx = 31`: `read_ms = 7.70 ms`, `ast_parse_ms = 4,284.80 ms`, `py_idx_build_ms = 6,109.07 ms`, `struct_idx_ms = 5.77 ms`.

## 2. Payload Sizes: Default vs. `--include-low` vs. `--format json` (35 Repos)

| Format / Mode | Total Bytes | Mean Bytes | Median Bytes | Max Bytes |
| :--- | ---: | ---: | ---: | ---: |
| `--format agent` (default `MEDIUM+`, `max_findings=100`) | 804,824 B | 22,995 B | 22,941 B | 66,001 B |
| `--format agent --include-low` (`max_findings=100`) | 2,028,264 B | 57,950 B | 39,614 B | 141,505 B |
| `--format json` (untruncated baseline) | 4,629,553 B | 132,273 B | 33,724 B | 796,280 B |

Default `--format agent` reduces total payload size across the 35 repositories by **`82.6%`** compared to `--format json` (`804,824 B` vs `4,629,553 B`). Note that `--format agent` caps findings (`max_findings=100`) and omits `LOW`/`INFO` findings by default, so this reduction is **information dropped, not compression**.

## 3. Scoped (`--files`) vs. Full Scan Timing (5 Repos, `ubuntu-latest`)

| Repo Index | Full Scan (ms) | Scoped `--files` (ms) | Files Scanned |
| :---: | ---: | ---: | ---: |
| `0` | 2,661.02 | 18.03 | 3 |
| `1` | 31,299.59 | 43.20 | 5 |
| `2` | 9,722.22 | 225.79 | 5 |
| `3` | 267.52 | 14.61 | 5 |
| `4` | 2,790.71 | 74.63 | 5 |

## 4. Worst-Case Synthetic 5,000-Finding Benchmarks (Local, without `--cov`)

- `5,000` findings in `1` YAML file: **`41.978s` -> `0.174s`** (after single-pass per-file key-path caching)
- `5,000` findings in `500` YAML files: **`0.992s` -> `0.639s`**
- `5,000` findings in `1` `.py` file: **`0.489s`** (after $O(1)$ line-indexed scope/call lookup + lazy `ast.unparse`)
- `5,000` findings in `500` `.py` files: **`1.295s`**
