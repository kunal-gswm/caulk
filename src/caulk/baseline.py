"""Baseline file creation, validation, and HMAC-SHA256 fingerprinting for Caulk."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from collections import defaultdict
from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath
from typing import Any

from caulk import __version__
from caulk.models import Finding, Severity, normalize_repo_path

BASELINE_FILENAME = ".caulk-baseline.json"
BASELINE_SCHEMA_VERSION = 1
BASELINE_FINGERPRINT_VERSION = 1
BASELINE_SALT_BYTES = 32
MAX_BASELINE_FILE_BYTES = 5 * 1024 * 1024  # 5 MB cap


class BaselineError(ValueError):
    """Raised when a baseline file is missing, unreadable, malformed, or fails validation."""


@dataclass(frozen=True)
class BaselineEntry:
    """Single baselined finding entry."""

    fingerprint: str
    rule_id: str
    path: str
    severity: Severity
    caulk_version: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "rule_id": self.rule_id,
            "path": self.path,
            "severity": self.severity.value,
            "caulk_version": self.caulk_version,
        }


@dataclass(frozen=True)
class BaselineFile:
    """Validated Caulk baseline file."""

    schema_version: int
    fingerprint_version: int
    caulk_version: str
    salt: str
    entries: tuple[BaselineEntry, ...]

    @property
    def salt_bytes(self) -> bytes:
        return bytes.fromhex(self.salt)

    def entries_by_fingerprint(self) -> dict[str, BaselineEntry]:
        return {entry.fingerprint: entry for entry in self.entries}

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "fingerprint_version": self.fingerprint_version,
            "caulk_version": self.caulk_version,
            "salt": self.salt,
            "entries": [entry.to_dict() for entry in self.entries],
        }

    @classmethod
    def from_findings(
        cls,
        findings: list[Finding],
        *,
        caulk_version: str = __version__,
        salt: str | None = None,
    ) -> BaselineFile:
        """Build a BaselineFile from scan findings, preserving an existing salt if provided."""
        resolved_salt = salt if salt is not None else secrets.token_bytes(BASELINE_SALT_BYTES).hex()
        salt_bytes = _validate_salt_hex(resolved_salt)
        fingerprinted = assign_baseline_fingerprints(findings, salt_bytes)
        entries: list[BaselineEntry] = []
        seen_fps: set[str] = set()
        for finding, fp in fingerprinted:
            if fp in seen_fps:
                continue
            seen_fps.add(fp)
            norm_path = normalize_repo_path(finding.file_path) or "."
            entries.append(
                BaselineEntry(
                    fingerprint=fp,
                    rule_id=finding.rule_id,
                    path=norm_path,
                    severity=finding.severity,
                    caulk_version=caulk_version,
                )
            )
        entries.sort(key=lambda e: (e.path, e.rule_id, e.fingerprint))
        return cls(
            schema_version=BASELINE_SCHEMA_VERSION,
            fingerprint_version=BASELINE_FINGERPRINT_VERSION,
            caulk_version=caulk_version,
            salt=resolved_salt,
            entries=tuple(entries),
        )


@dataclass(frozen=True)
class BaselineOutcome:
    """Result of applying a baseline to a list of scan findings."""

    active_findings: list[Finding]
    baselined_count: int
    escalated_count: int
    fixed_entries: tuple[BaselineEntry, ...]


def _is_exact_int(value: Any) -> bool:
    return type(value) is int


def _validate_hex_string(value: Any, *, expected_bytes: int, field_name: str) -> bytes:
    if not isinstance(value, str):
        raise BaselineError(f"Baseline field '{field_name}' must be a hex string.")
    expected_len = expected_bytes * 2
    if len(value) != expected_len:
        raise BaselineError(
            f"Baseline field '{field_name}' must be {expected_len} hex characters, got {len(value)}."
        )
    try:
        raw = bytes.fromhex(value)
    except ValueError as err:
        raise BaselineError(f"Baseline field '{field_name}' contains invalid hex.") from err
    if len(raw) != expected_bytes:
        raise BaselineError(
            f"Baseline field '{field_name}' decoded to {len(raw)} bytes, expected {expected_bytes}."
        )
    return raw


def _validate_salt_hex(salt: Any) -> bytes:
    return _validate_hex_string(salt, expected_bytes=BASELINE_SALT_BYTES, field_name="salt")


def validate_baseline_path(path_value: Any) -> str:
    """Validate that a baseline entry path is a safe, relative POSIX path without '..'."""
    if not isinstance(path_value, str) or not path_value.strip():
        raise BaselineError("Baseline entry 'path' must be a non-empty string.")
    if "\\" in path_value:
        raise BaselineError(f"Baseline entry 'path' must use POSIX forward slashes: {path_value!r}")
    if path_value.startswith("/"):
        raise BaselineError(f"Baseline entry 'path' must be relative, not absolute: {path_value!r}")
    if len(path_value) >= 2 and path_value[1] == ":" and path_value[0].isalpha():
        raise BaselineError(
            f"Baseline entry 'path' must not contain a drive letter: {path_value!r}"
        )
    posix = PurePosixPath(path_value)
    if posix.is_absolute():
        raise BaselineError(f"Baseline entry 'path' must be relative: {path_value!r}")
    if ".." in posix.parts:
        raise BaselineError(
            f"Baseline entry 'path' must not contain parent traversal ('..'): {path_value!r}"
        )
    return path_value


def compute_content_hash(content: str) -> str:
    """Return SHA-256 hex digest of content with surrounding whitespace stripped."""
    normalized = content.strip()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def compute_baseline_fingerprint(
    *,
    rule_id: str,
    file_path: str,
    content_hash: str,
    occurrence: int,
    salt_bytes: bytes,
) -> str:
    """Compute HMAC-SHA256 fingerprint using canonical JSON of the finding identity tuple."""
    posix_path = normalize_repo_path(file_path) or "."
    msg = json.dumps(
        [rule_id, posix_path, content_hash, occurrence],
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hmac.new(salt_bytes, msg, hashlib.sha256).hexdigest()


def assign_baseline_fingerprints(
    findings: list[Finding],
    salt_bytes: bytes,
) -> list[tuple[Finding, str]]:
    """Assign deterministic occurrence-indexed HMAC-SHA256 fingerprints to findings."""
    grouped: dict[tuple[str, str, str], list[tuple[int, Finding]]] = defaultdict(list)
    for orig_idx, finding in enumerate(findings):
        posix_path = normalize_repo_path(finding.file_path) or "."
        raw_content = finding.content if finding.content else finding.evidence
        c_hash = compute_content_hash(raw_content)
        grouped[(finding.rule_id, posix_path, c_hash)].append((orig_idx, finding))

    fps_by_orig_idx: dict[int, str] = {}
    for (rule_id, posix_path, c_hash), items in grouped.items():
        items_sorted = sorted(
            items,
            key=lambda item: (
                item[1].line_number if item[1].line_number is not None else 0,
                item[1].column,
                item[0],
            ),
        )
        for occurrence, (orig_idx, _finding) in enumerate(items_sorted):
            fps_by_orig_idx[orig_idx] = compute_baseline_fingerprint(
                rule_id=rule_id,
                file_path=posix_path,
                content_hash=c_hash,
                occurrence=occurrence,
                salt_bytes=salt_bytes,
            )

    return [(finding, fps_by_orig_idx[idx]) for idx, finding in enumerate(findings)]


def apply_baseline(findings: list[Finding], baseline: BaselineFile) -> BaselineOutcome:
    """Filter findings against a validated baseline, detecting escalations and fixed entries."""
    by_fp = baseline.entries_by_fingerprint()
    matched_fps: set[str] = set()
    active_findings: list[Finding] = []
    baselined_count = 0
    escalated_count = 0

    for finding, fp in assign_baseline_fingerprints(findings, baseline.salt_bytes):
        entry = by_fp.get(fp)
        if entry is None:
            active_findings.append(finding)
            continue

        matched_fps.add(fp)
        if finding.severity <= entry.severity:
            baselined_count += 1
        else:
            escalated_count += 1
            note = "escalated since baseline"
            new_cls = f"{finding.classification}; {note}" if finding.classification else note
            active_findings.append(replace(finding, classification=new_cls))

    fixed_entries = tuple(
        entry for entry in baseline.entries if entry.fingerprint not in matched_fps
    )
    return BaselineOutcome(
        active_findings=active_findings,
        baselined_count=baselined_count,
        escalated_count=escalated_count,
        fixed_entries=fixed_entries,
    )


def load_baseline(path: Path | str) -> BaselineFile:
    """Load and strictly validate a baseline JSON file."""
    baseline_path = Path(path)
    if not baseline_path.exists():
        raise BaselineError(f"Baseline file not found: {baseline_path}")
    if not baseline_path.is_file():
        raise BaselineError(f"Baseline path is not a regular file: {baseline_path}")

    try:
        file_size = baseline_path.stat().st_size
    except OSError as err:
        raise BaselineError(f"Cannot stat baseline file '{baseline_path}': {err}") from err
    if file_size > MAX_BASELINE_FILE_BYTES:
        raise BaselineError(
            f"Baseline file '{baseline_path}' exceeds maximum allowed size of "
            f"{MAX_BASELINE_FILE_BYTES} bytes ({file_size} bytes)."
        )

    try:
        raw_text = baseline_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as err:
        raise BaselineError(f"Failed to read baseline file '{baseline_path}': {err}") from err

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as err:
        raise BaselineError(f"Invalid JSON in baseline file '{baseline_path}': {err}") from err

    if not isinstance(data, dict):
        raise BaselineError("Baseline file root must be a JSON object.")

    required_top = {
        "schema_version",
        "fingerprint_version",
        "caulk_version",
        "salt",
        "entries",
    }
    missing_top = sorted(required_top - set(data.keys()))
    if missing_top:
        raise BaselineError(f"Baseline file missing required fields: {', '.join(missing_top)}")

    schema_version = data["schema_version"]
    if not _is_exact_int(schema_version) or schema_version != BASELINE_SCHEMA_VERSION:
        raise BaselineError(
            f"Unsupported baseline schema_version: {schema_version!r} "
            f"(expected {BASELINE_SCHEMA_VERSION})."
        )

    fp_version = data["fingerprint_version"]
    if not _is_exact_int(fp_version) or fp_version != BASELINE_FINGERPRINT_VERSION:
        raise BaselineError(
            f"Unsupported baseline fingerprint_version: {fp_version!r} "
            f"(expected {BASELINE_FINGERPRINT_VERSION})."
        )

    caulk_version = data["caulk_version"]
    if not isinstance(caulk_version, str) or not caulk_version.strip():
        raise BaselineError("Baseline field 'caulk_version' must be a non-empty string.")

    salt = data["salt"]
    _validate_salt_hex(salt)

    raw_entries = data["entries"]
    if not isinstance(raw_entries, list):
        raise BaselineError("Baseline field 'entries' must be a JSON array.")

    required_entry = {"fingerprint", "rule_id", "path", "severity", "caulk_version"}
    entries: list[BaselineEntry] = []
    seen_fps: set[str] = set()

    for idx, item in enumerate(raw_entries):
        if not isinstance(item, dict):
            raise BaselineError(f"Baseline entry at index {idx} must be a JSON object.")
        missing_entry = sorted(required_entry - set(item.keys()))
        if missing_entry:
            raise BaselineError(
                f"Baseline entry at index {idx} missing required fields: {', '.join(missing_entry)}"
            )

        fp = item["fingerprint"]
        _validate_hex_string(fp, expected_bytes=32, field_name=f"entries[{idx}].fingerprint")
        if fp in seen_fps:
            raise BaselineError(f"Duplicate fingerprint in baseline file: {fp}")
        seen_fps.add(fp)

        rule_id = item["rule_id"]
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise BaselineError(f"Baseline entry at index {idx} has invalid 'rule_id'.")

        entry_path = validate_baseline_path(item["path"])

        raw_sev = item["severity"]
        if not isinstance(raw_sev, str):
            raise BaselineError(f"Baseline entry at index {idx} has invalid 'severity'.")
        try:
            severity = Severity.from_string(raw_sev)
        except ValueError as err:
            raise BaselineError(
                f"Baseline entry at index {idx} has invalid severity {raw_sev!r}."
            ) from err

        entry_version = item["caulk_version"]
        if not isinstance(entry_version, str) or not entry_version.strip():
            raise BaselineError(f"Baseline entry at index {idx} has invalid 'caulk_version'.")

        entries.append(
            BaselineEntry(
                fingerprint=fp,
                rule_id=rule_id.strip(),
                path=entry_path,
                severity=severity,
                caulk_version=entry_version.strip(),
            )
        )

    return BaselineFile(
        schema_version=schema_version,
        fingerprint_version=fp_version,
        caulk_version=caulk_version.strip(),
        salt=salt,
        entries=tuple(entries),
    )


def save_baseline(baseline: BaselineFile, path: Path | str) -> None:
    """Write a BaselineFile deterministically as UTF-8 JSON."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(baseline.to_dict(), indent=2, ensure_ascii=False) + "\n"
    target.write_text(serialized, encoding="utf-8")
