# Strict PR Mode Upper-Bound Measurement (Phase 1 of PR 4)

- **Methodology:** Upper-bound simulation treating every line in the **35 holdout repos** (`eval/head_to_head_repos.md` + `eval/holdout_round6.md` + `eval/holdout_round7.md`) as PR-added, measured on `origin/main` (`7858f93`).
- **Scope:** Findings for `SEC001`, `SEC002`, `SEC003`, `SEC005`, and `SEC009` that are currently below the `HIGH` gate (`LOW` or `MEDIUM`) due to path-based downgrades or test/doc `MEDIUM` caps.
- **Redaction:** Zero secret values, repo names, or file paths are included; repo indices (`0`–`34`) and structural signals only.
- **Measurement Caveats:**
  - `"Real"` vs. placeholder/test-fixture classification was judged from non-secret structural signals (path class, certificate co-occurrence, placeholder keywords, unique-char count, Shannon entropy) and was **not verified** against live provider APIs or full file semantics.
  - The `3` `SEC009` `sk-proj-`-style findings in `repo 19` (`test` `.py` files, high entropy, no placeholder keyword) are **undetermined** without live verification and are not counted as confirmed real secrets.
  - Because the 35-repo holdout set has no ground-truth leaked provider tokens in test/doc paths, it **cannot measure the benefit** (true-positive catch rate) of strict PR mode—only its upper-bound false-alarm cost.

## 1. Escalated Findings by Rule and Path Class

| Rule | Total Escalated | `test` | `doc` | `example` | `vendor` | `i18n` | `other` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `SEC001` | 28 | 23 | 1 | 0 | 2 | 0 | 2 |
| `SEC002` | 12 | 12 | 0 | 0 | 0 | 0 | 0 |
| `SEC003` | 1 | 0 | 1 | 0 | 0 | 0 | 0 |
| `SEC005` | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `SEC009` | 6 | 6 | 0 | 0 | 0 | 0 | 0 |
| **Total** | **47** | **41** | **2** | **0** | **2** | **0** | **2** |

## 2. Hand-Checked Sample (`random.Random(42)`, up to 25 per rule)

Classification criteria (judged from non-secret structural signals, path class, PEM type/body length, certificate co-occurrence, placeholder/test keywords, unique-character count, and Shannon entropy):
- **`SEC001` (`25` sampled of `28`):**
  - `25 / 25` classified as **test fixture / test certificate / vendored sample** (0 real secrets): `22` in `test` paths (`path_has_test_kw=True`), `2` in `vendor` `.js` (`repo=32`, `val_has_placeholder_kw=True`, `file_has_snakeoil_or_test=True`), `1` in `other` (`repo=11`, `path_has_test_kw=True`). Many co-occur with `BEGIN CERTIFICATE` or explicit `snakeoil`/`test key`/`example` markers.
- **`SEC002` (`12` of `12`):**
  - `12 / 12` classified as **documentation example / test placeholder** (0 real secrets): all `12` are in `test` paths (`path_has_test_kw=True`) and have `val_has_placeholder_kw=True` (`unique_chars` `11`–`16`, entropy `3.45`–`4.08`).
- **`SEC003` (`1` of `1`):**
  - `1 / 1` classified as **documentation example / placeholder** (0 real secrets): `repo=31`, `doc` `.md`, `ghp_` token with `val_has_placeholder_kw=True`.
- **`SEC005` (`0` of `0`):**
  - No escalated findings.
- **`SEC009` (`6` of `6`, all in `repo=19` `test` `.py`):**
  - `3 / 6` classified as **documentation example / placeholder**: `sk-ant-o...` / `sk-ant-t...` with `val_has_placeholder_kw=True`, low entropy (`2.61`–`3.46`), `10`–`13` unique chars.
  - `3 / 6` classified as **undetermined** (test-path `.py` files containing `sk-proj-...`-shaped tokens with `raw_len=39`, `entropy=4.68`, `unique_chars=29`, `val_has_placeholder_kw=False`; unverified).

## 3. Precision & Newly Failing Repos (`22` of `35` repos currently clean at `HIGH+`)

| Rule | Checked | Real Secrets | Precision | Repos Newly Failing `HIGH` Gate | False-Alarm Gate Failures |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `SEC001` | 25 | 0 | **0.0%** (`0 / 25`) | **6** (`repos 1, 11, 13, 17, 25, 32`) | **6 / 6** |
| `SEC002` | 12 | 0 | **0.0%** (`0 / 12`) | **1** (`repo 31`) | **1 / 1** |
| `SEC003` | 1 | 0 | **0.0%** (`0 / 1`) | **1** (`repo 31`) | **1 / 1** |
| `SEC005` | 0 | 0 | N/A (`0 / 0`) | **0** | **0 / 0** |
| `SEC009` | 6 | 0 | **0.0%** (`0 / 6`) | **0** (`repo 19` already failed) | **0 / 0** |

## 4. `SEC001` in Test/Fixture Paths

- Total `SEC001` findings in `test`/`example` paths: **23** (`23` `test`, `0` `example`).
- Co-occurring with `BEGIN CERTIFICATE` or `snakeoil`/`self-signed`/`test key`/`example`/`fixture`/`dummy`/`localhost`: **17 / 23**.
- Short body (`< 100` chars): **0 / 23**.
- Real keys: **0 / 23** (all are test keys, test certificates, or test fixtures).

## 5. Recommendations (Per Rule)

| Rule | Recommendation | Rationale |
| :--- | :--- | :--- |
| `SEC001` | **OUT** | `0 / 25` precision; would newly fail `6` clean repos on test certs/keys and vendored JS fixtures (resolves RFC §9 Open Question #3). |
| `SEC002` | **OUT** | `0 / 12` precision; all 12 are placeholder-containing `AKIA`/`ASIA` strings in test files (`1` false-alarm repo failure). |
| `SEC003` | **OUT** | `0 / 1` precision; the single finding is a `ghp_` placeholder in a `.md` doc (`1` false-alarm repo failure). |
| `SEC005` | **IN** | `0` false-alarm escalations across all 35 repos; safe to escalate on PR-added lines. |
| `SEC009` | **OUT** | `0 / 6` real secrets (`3` placeholders, `3` plausible test-fixture tokens in `test` `.py`). Keep test-path `MEDIUM` cap. |
