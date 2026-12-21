"""Deterministic npm manifest and lockfile hygiene rules (NPM001-NPM003)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from caulk.discovery import DiscoveredFile
from caulk.models import (
    Confidence,
    Finding,
    FindingCategory,
    Severity,
    compute_fingerprint,
)
from caulk.rules.base import Rule, ScanContext

_LIFECYCLE_HOOKS = frozenset(
    {"preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly"}
)
_REMOTE_EXEC_RE = re.compile(
    r"(?:\b(?:curl|wget|iwr|invoke-webrequest)\b|"
    r"https?://|"
    r"\b(?:bash|sh|zsh|powershell|pwsh)\s+-c\b|"
    r"\bnode\s+-e\b|"
    r"\bpython[23]?\s+-c\b)",
    re.IGNORECASE,
)

_GIT_OR_URL_SPEC_RE = re.compile(
    r"^(?:git\+https?://|git\+ssh://|git://|github:|gitlab:|bitbucket:|https?://)",
    re.IGNORECASE,
)
_SHA_FRAGMENT_RE = re.compile(r"#([0-9a-fA-F]{7,40})$")


def _find_json_key_line(lines: list[str], key: str) -> int:
    """Best-effort 1-based line lookup for a JSON key."""
    needle = f'"{key}"'
    for idx, line in enumerate(lines, start=1):
        if needle in line:
            return idx
    return 1


class NpmLifecycleScriptRule(Rule):
    """Detects npm lifecycle scripts that fetch or execute remote/inline code."""

    rule_id = "NPM001"
    title = "Suspicious npm Lifecycle Script"
    description = (
        "An npm lifecycle hook in package.json (such as preinstall or postinstall) "
        "fetches remote content or invokes an inline shell/interpreter command."
    )
    severity = Severity.MEDIUM
    confidence = Confidence.MEDIUM
    category = FindingCategory.DEPENDENCY
    impact = (
        "npm lifecycle hooks execute automatically during package installation, making remote "
        "downloads or inline shell execution a common supply-chain attack vector."
    )
    remediation = (
        "1. Remove remote downloads and inline shell execution from npm lifecycle scripts.\n"
        "2. Use explicit build steps or pinned, verified tooling instead of install-time scripts."
    )
    references = [
        "https://docs.npmjs.com/cli/v10/using-npm/scripts#life-cycle-scripts",
        "https://cwe.mitre.org/data/definitions/94.html",
    ]

    def applies_to_file(self, file: DiscoveredFile) -> bool:
        return Path(file.rel_path).name.lower() == "package.json"

    def scan_file(self, file: DiscoveredFile, context: ScanContext) -> list[Finding]:
        text = context.read_text(file)
        try:
            data = json.loads(text)
        except Exception:
            return []
        if not isinstance(data, dict):
            return []
        scripts = data.get("scripts")
        if not isinstance(scripts, dict):
            return []

        lines = context.get_lines(file)
        findings: list[Finding] = []
        for hook_name, cmd in scripts.items():
            if hook_name not in _LIFECYCLE_HOOKS or not isinstance(cmd, str):
                continue
            if not _REMOTE_EXEC_RE.search(cmd):
                continue
            line_num = _find_json_key_line(lines, hook_name)
            findings.append(
                self.create_finding(
                    file_path=file.rel_path,
                    line_number=line_num,
                    evidence=f"Lifecycle script '{hook_name}' executes remote/inline command: {cmd[:120]}",
                    content=f"npm-script:{hook_name}:{cmd.strip()}",
                    fingerprint=compute_fingerprint(
                        rule_id=self.rule_id,
                        file_path=file.rel_path,
                        line_number=line_num,
                        identity_hint=f"script:{hook_name}",
                    ),
                )
            )
        return findings


class NpmNonRegistryDependencyRule(Rule):
    """Detects git, HTTP, or tarball URL dependency specs in package.json."""

    rule_id = "NPM002"
    title = "Non-Registry npm Dependency Specification"
    description = (
        "A dependency in package.json references a git repository, HTTP URL, or direct tarball "
        "instead of a registry semver version."
    )
    severity = Severity.MEDIUM
    confidence = Confidence.HIGH
    category = FindingCategory.DEPENDENCY
    impact = (
        "Unpinned git or URL dependencies bypass npm registry immutability and provenance, "
        "allowing upstream branch/tag mutations or MITM tampering on cleartext HTTP URLs."
    )
    remediation = (
        "1. Replace git/URL dependencies with published registry packages and exact semver versions.\n"
        "2. If a git dependency is unavoidable, pin it to a full 40-character commit SHA."
    )
    references = [
        "https://docs.npmjs.com/cli/v10/configuring-npm/package-json#dependencies",
        "https://cwe.mitre.org/data/definitions/494.html",
    ]

    def applies_to_file(self, file: DiscoveredFile) -> bool:
        return Path(file.rel_path).name.lower() == "package.json"

    def scan_file(self, file: DiscoveredFile, context: ScanContext) -> list[Finding]:
        text = context.read_text(file)
        try:
            data = json.loads(text)
        except Exception:
            return []
        if not isinstance(data, dict):
            return []

        lines = context.get_lines(file)
        findings: list[Finding] = []
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            for pkg_name, raw_spec in deps.items():
                if not isinstance(raw_spec, str):
                    continue
                spec = raw_spec.strip()
                lower = spec.lower()
                if lower.startswith(("file:", "workspace:", "npm:", "link:")):
                    continue
                if not _GIT_OR_URL_SPEC_RE.match(spec) and not lower.endswith((".tgz", ".tar.gz")):
                    continue

                is_http = lower.startswith(("http://", "git+http://"))
                is_sha_pinned = (not is_http) and bool(_SHA_FRAGMENT_RE.search(spec))
                sev = Severity.LOW if is_sha_pinned else Severity.MEDIUM
                line_num = _find_json_key_line(lines, str(pkg_name))
                findings.append(
                    self.create_finding(
                        file_path=file.rel_path,
                        line_number=line_num,
                        severity=sev,
                        evidence=f"Non-registry dependency '{pkg_name}' in {section}: {spec}",
                        content=f"npm-spec:{section}:{pkg_name}:{spec}",
                        fingerprint=compute_fingerprint(
                            rule_id=self.rule_id,
                            file_path=file.rel_path,
                            line_number=line_num,
                            identity_hint=f"{section}:{pkg_name}",
                        ),
                    )
                )
        return findings


_YARN_PNPM_HTTP_RE = re.compile(
    r"""(?:resolved|tarball)\s*[:=]?\s*['"]?(http://[^\s'"#},]+)""",
    re.IGNORECASE,
)


class NpmLockfileIntegrityRule(Rule):
    """Detects cleartext HTTP resolved URLs or missing integrity hashes in npm lockfiles."""

    rule_id = "NPM003"
    title = "Insecure or Unverified npm Lockfile Entry"
    description = (
        "A lockfile entry (package-lock.json, npm-shrinkwrap.json, yarn.lock, or pnpm-lock.yaml) "
        "uses a cleartext http:// resolved tarball URL or omits its cryptographic integrity hash."
    )
    severity = Severity.HIGH
    confidence = Confidence.HIGH
    category = FindingCategory.DEPENDENCY
    impact = (
        "Cleartext http:// tarball downloads allow network-level package substitution, and "
        "missing integrity hashes disable subresource verification during npm install."
    )
    remediation = (
        "1. Regenerate the lockfile using an HTTPS npm registry (npm install --package-lock-only).\n"
        "2. Ensure every resolved registry dependency has an https:// URL and sha512 integrity hash."
    )
    references = [
        "https://docs.npmjs.com/cli/v10/configuring-npm/package-lock-json",
        "https://cwe.mitre.org/data/definitions/353.html",
    ]

    def applies_to_file(self, file: DiscoveredFile) -> bool:
        return Path(file.rel_path).name.lower() in (
            "package-lock.json",
            "npm-shrinkwrap.json",
            "yarn.lock",
            "pnpm-lock.yaml",
        )

    def _scan_yarn_or_pnpm(self, file: DiscoveredFile, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        for line_num, line in enumerate(context.get_lines(file), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            match = _YARN_PNPM_HTTP_RE.search(line)
            if not match:
                continue
            url = match.group(1)
            findings.append(
                self.create_finding(
                    file_path=file.rel_path,
                    line_number=line_num,
                    severity=Severity.HIGH,
                    evidence=f"Lockfile uses cleartext http:// tarball URL: {url}",
                    content=f"npm-lock-http:{url}",
                    fingerprint=compute_fingerprint(
                        rule_id=self.rule_id,
                        file_path=file.rel_path,
                        line_number=line_num,
                        identity_hint=f"line:{line_num}:{url}",
                    ),
                )
            )
        return findings

    def _check_entry(
        self,
        *,
        file: DiscoveredFile,
        lines: list[str],
        pkg_key: str,
        resolved: str,
        integrity: str,
        findings: list[Finding],
    ) -> None:
        lower = resolved.lower()
        if not resolved or lower.startswith("file:"):
            return
        is_http = lower.startswith(("http://", "git+http://"))
        is_non_registry = (
            lower.startswith(("git+", "git://", "github:", "gitlab:", "bitbucket:", "ssh://"))
            or "codeload.github.com/" in lower
        )
        missing_integrity = (not is_non_registry) and (not integrity)
        if not is_http and not missing_integrity:
            return

        if is_http and missing_integrity:
            reason_str = "cleartext http:// resolved URL and missing integrity hash"
        elif is_http:
            reason_str = "cleartext http:// resolved URL"
        else:
            reason_str = "missing integrity hash"
        sev = Severity.HIGH if is_http else Severity.MEDIUM
        line_num = _find_json_key_line(lines, pkg_key)
        findings.append(
            self.create_finding(
                file_path=file.rel_path,
                line_number=line_num,
                severity=sev,
                evidence=f"Lockfile entry '{pkg_key}' has {reason_str} ({resolved})",
                content=f"npm-lock:{pkg_key}:{resolved}:{integrity}",
                fingerprint=compute_fingerprint(
                    rule_id=self.rule_id,
                    file_path=file.rel_path,
                    line_number=line_num,
                    identity_hint=f"lock:{pkg_key}",
                ),
            )
        )

    def _walk_v1_deps(
        self,
        deps: dict[str, Any],
        file: DiscoveredFile,
        lines: list[str],
        findings: list[Finding],
    ) -> None:
        for pkg_name, info in deps.items():
            if not isinstance(info, dict):
                continue
            version = str(info.get("version") or "")
            if version.lower().startswith(("file:", "link:")):
                continue
            resolved = str(info.get("resolved") or "").strip()
            integrity = str(info.get("integrity") or "").strip()
            self._check_entry(
                file=file,
                lines=lines,
                pkg_key=str(pkg_name),
                resolved=resolved,
                integrity=integrity,
                findings=findings,
            )
            nested = info.get("dependencies")
            if isinstance(nested, dict):
                self._walk_v1_deps(nested, file, lines, findings)

    def scan_file(self, file: DiscoveredFile, context: ScanContext) -> list[Finding]:
        if Path(file.rel_path).name.lower() in ("yarn.lock", "pnpm-lock.yaml"):
            return self._scan_yarn_or_pnpm(file, context)

        text = context.read_text(file)
        try:
            data = json.loads(text)
        except Exception:
            return []
        if not isinstance(data, dict):
            return []

        lines = context.get_lines(file)
        findings: list[Finding] = []

        packages = data.get("packages")
        if isinstance(packages, dict) and packages:
            for pkg_key, pkg_info in packages.items():
                if not pkg_key or not isinstance(pkg_info, dict):
                    continue
                if pkg_info.get("link") is True:
                    continue
                resolved = str(pkg_info.get("resolved") or "").strip()
                integrity = str(pkg_info.get("integrity") or "").strip()
                self._check_entry(
                    file=file,
                    lines=lines,
                    pkg_key=str(pkg_key),
                    resolved=resolved,
                    integrity=integrity,
                    findings=findings,
                )
            return findings

        v1_deps = data.get("dependencies")
        if isinstance(v1_deps, dict):
            self._walk_v1_deps(v1_deps, file, lines, findings)

        return findings
