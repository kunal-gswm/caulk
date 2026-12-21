# Caulk Baseline Design Note

Caulk baselines let teams adopt Caulk on an existing repository without failing CI on pre-existing findings, while continuing to fail on new or escalated findings.

## 1. Baseline File (`.caulk-baseline.json`)

Committed at the repository root (or passed explicitly via `--baseline PATH`).

Top-level schema (`schema_version: 1`, `fingerprint_version: 1`):

- `schema_version`: integer (`1`)
- `fingerprint_version`: integer (`1`)
- `caulk_version`: string (version that created the baseline)
- `salt`: 64-character hex string (`secrets.token_bytes(32)`), generated once at creation and **never regenerated on load or update**
- `entries`: list of objects, each containing:
  - `fingerprint`: 64-character hex HMAC-SHA256 digest
  - `rule_id`: string
  - `path`: POSIX-normalized repository-relative path (no absolute paths, no `..`)
  - `severity`: severity at creation time (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`)
  - `caulk_version`: string

Raw matched secrets or source expressions are **never** stored in `.caulk-baseline.json` and **never** emitted in any report format (JSON, SARIF, PDF, terminal, or GitHub Step Summary).

## 2. Fingerprinting & Occurrence Matching

Each finding carries an internal `content` field (the raw matched secret value for secret rules, or the whitespace-normalized AST expression for SAST rules) that is excluded from all serialized outputs.

1. Normalize `content` by stripping surrounding whitespace and compute `content_hash = SHA-256(content)`.
2. Group findings by `(rule_id, posix_path, content_hash)` and sort each group deterministically by `(line_number, column)`.
3. Assign a 0-based `occurrence` index within the group.
4. Compute the fingerprint as:
   ```
   HMAC-SHA256(
       key = bytes.fromhex(salt),
       msg = canonical_json([rule_id, posix_path, content_hash, occurrence])
   )
   ```
   Line numbers are intentionally excluded from the fingerprint so edits above a finding do not break the baseline.

Matching is **count-based** via the occurrence index:
- Moving a finding to a different line in the same file preserves its baseline match.
- Renaming a file changes `posix_path`, so the finding becomes **NEW** and the old entry becomes **fixed**.
- Changing the matched content changes `content_hash`, so the finding becomes **NEW**.
- Adding or removing one duplicate in the same file only affects the trailing occurrence index and never suppresses a different finding.

### Security Caveat on the Salt

The per-repo `salt` prevents trivial cross-repository hash lookups, but **the salt is committed in `.caulk-baseline.json` and is not secret**. Short or low-entropy secrets can still be brute-forced offline from the baseline file.

## 3. Severity Escalation & Stale Entries

- Severity is excluded from the fingerprint.
- If a matched finding's current severity is `<=` the recorded severity, it is **suppressed by baseline** and does not fail the gate.
- If a matched finding's current severity is `>` the recorded severity, it is reported as **NEW** with the note `escalated since baseline` and evaluated against the failure threshold as usual.
- Baseline entries with no matching finding in the current scan are reported as **fixed** (never an error), unless the scan was incomplete and the entry's file was skipped or unscanned—in which case it is reported as **not verified (scan incomplete)**.

## 4. CLI & Incomplete Scan Precedence

- `caulk-security baseline create [TARGET]`: scans the repository and writes `.caulk-baseline.json` (or `--output PATH`). **Refuses creation (exit code 3)** if the scan is incomplete (`is_complete=False` or errors present).
- `caulk-security scan --baseline PATH`: loads the specified baseline. When `--baseline` is omitted, `scan` auto-loads `.caulk-baseline.json` from the target directory if present (unless `--no-baseline` is passed).
- **Integrity validation:** duplicate fingerprints, invalid severities, absolute or `..` paths, wrong salt length, unsupported schema/fingerprint versions, missing required fields, malformed JSON, or exceeding the 5 MB file size cap fail closed with **exit code 2** (never silently ignored).
- **Incomplete scan precedence:** matching Caulk's existing CLI precedence (`cli.py`), if **new** (non-baselined) findings breach `--severity-threshold`, exit code **1** takes precedence over incomplete scan status; otherwise an incomplete scan exits with **3** even if all visible findings were baselined.

## 5. GitHub Action / PR Trust Model

In pull request contexts (`pull_request`, `pull_request_target`, or `GITHUB_BASE_REF` set), Caulk **never** auto-loads `.caulk-baseline.json` from the PR head:

- The Action reads `.caulk-baseline.json` from the **base branch** (`git show <base_ref>:.caulk-baseline.json`).
- A PR that edits `.caulk-baseline.json` cannot suppress its own new findings.
- If the base branch has no baseline, the scan runs with `--no-baseline`.
- If the base branch baseline is corrupt or invalid, the Action fails with **exit code 2** and never silently ignores it.
