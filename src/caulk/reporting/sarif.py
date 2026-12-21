"""SARIF 2.1.0 report generation for Caulk security scan results.

Produces Static Analysis Results Interchange Format (SARIF) v2.1.0 JSON
compatible with GitHub Code Scanning and standard DevSecOps pipelines.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from caulk.models import ScanResult, Severity

_SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"

_SEVERITY_TO_SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def generate_sarif_report(result: ScanResult, indent: int = 2) -> str:
    """Serialize a ScanResult into a SARIF 2.1.0 JSON string."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    sarif_results: list[dict[str, Any]] = []

    for finding in result.findings:
        if finding.rule_id not in rules_by_id:
            rules_by_id[finding.rule_id] = {
                "id": finding.rule_id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.description},
                "help": {"text": finding.remediation},
                "properties": {
                    "category": finding.category.value,
                    "security-severity": _severity_score(finding.severity),
                },
            }

        artifact_loc: dict[str, Any] = {
            "uri": finding.file_path or ".",
        }
        if not (finding.file_path or "").startswith(("http://", "https://")):
            artifact_loc["uriBaseId"] = "%SRCROOT%"
        physical_loc: dict[str, Any] = {"artifactLocation": artifact_loc}
        if finding.line_number is not None and finding.line_number > 0:
            physical_loc["region"] = {"startLine": finding.line_number}

        message_text = finding.description
        if finding.classification:
            message_text = f"{message_text} ({finding.classification})"
        if finding.evidence:
            message_text = f"{message_text} Evidence: {finding.evidence}"

        sarif_results.append(
            {
                "ruleId": finding.rule_id,
                "level": _SEVERITY_TO_SARIF_LEVEL.get(finding.severity, "warning"),
                "message": {"text": message_text},
                "locations": [{"physicalLocation": physical_loc}],
                "partialFingerprints": {
                    "caulkFingerprint/v1": finding.fingerprint,
                },
            }
        )

    notifications: list[dict[str, Any]] = [
        {"level": "error", "message": {"text": err}} for err in result.errors
    ]
    for note in result.summary.checks_not_performed:
        notifications.append({"level": "note", "message": {"text": note}})

    invocations: list[dict[str, Any]] = [
        {
            "executionSuccessful": result.summary.is_complete,
            "toolExecutionNotifications": notifications,
            "properties": {
                "activeExcludes": list(result.summary.active_excludes),
                "disabledRules": list(result.summary.disabled_rules),
                "inlineSuppressions": result.summary.inline_suppressions,
                "baselinedCount": result.summary.baselined_count,
                "baselineFixedCount": result.summary.baseline_fixed_count,
                "baselineUnverifiedCount": result.summary.baseline_unverified_count,
                "downgraded_by_path": dict(result.summary.downgraded_by_path),
            },
        }
    ]

    sarif_doc: dict[str, Any] = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Caulk",
                        "semanticVersion": result.caulk_version,
                        "informationUri": "https://github.com/kunal-gswm/caulk",
                        "rules": [rules_by_id[k] for k in sorted(rules_by_id)],
                    }
                },
                "invocations": invocations,
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=indent)


def _severity_score(severity: Severity) -> str:
    scores = {
        Severity.CRITICAL: "9.5",
        Severity.HIGH: "7.5",
        Severity.MEDIUM: "5.0",
        Severity.LOW: "2.5",
        Severity.INFO: "1.0",
    }
    return scores.get(severity, "5.0")


def write_sarif_report(result: ScanResult, output_path: Path) -> None:
    """Write a SARIF 2.1.0 report to disk safely."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(generate_sarif_report(result) + "\n", encoding="utf-8")
