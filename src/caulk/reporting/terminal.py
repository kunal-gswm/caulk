"""Rich terminal output for Caulk security scan results.

Presents findings in an approachable format for developers, answering:
1. What is wrong?
2. Where is the problem?
3. Why does it matter?
4. What should the developer do to fix it?
"""

from __future__ import annotations

from dataclasses import dataclass

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from caulk.models import Finding, ScanResult, Severity, summarize_scan_errors

SEVERITY_STYLES = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "bold cyan",
    Severity.INFO: "bold blue",
}


@dataclass
class GroupedFinding:
    """Findings grouped by rule, title, and evidence for compact terminal display."""

    representative: Finding
    locations: list[str]
    occurrences: int


def group_findings_for_display(findings: list[Finding]) -> list[GroupedFinding]:
    """Group repeated findings sharing (rule_id, title, evidence) while preserving order."""
    groups: dict[tuple[str, str, str], GroupedFinding] = {}
    for finding in findings:
        location = finding.file_path
        if finding.line_number:
            location = f"{finding.file_path}:{finding.line_number}"
        key = (finding.rule_id, finding.title, finding.evidence)
        existing = groups.get(key)
        if existing is None:
            groups[key] = GroupedFinding(
                representative=finding,
                locations=[location],
                occurrences=1,
            )
        else:
            existing.occurrences += 1
            if location not in existing.locations:
                existing.locations.append(location)
    return list(groups.values())


def render_terminal_report(
    result: ScanResult,
    console: Console | None = None,
    *,
    verbose: bool = False,
    limit: int | None = None,
    min_severity: Severity | None = None,
    summary_only: bool = False,
    severity_threshold: Severity = Severity.HIGH,
) -> None:
    """Render a comprehensive scan report to the Rich terminal."""
    con = console or Console()

    # Header
    con.print()
    con.print(
        Panel(
            Text.assemble(
                ("CAULK ", "bold cyan"),
                (f"v{result.caulk_version} ", "dim"),
                ("— Deterministic Security Scanner\n", "bold white"),
                ("Scanning target: ", "dim"),
                (result.target_path, "yellow"),
            ),
            border_style="cyan",
            expand=False,
        )
    )

    # Discovered ecosystems & summary metadata
    if result.summary.scan_mode == "git_history":
        con.print(
            f"[dim]Commits inspected:[/dim] [bold]{result.summary.commits_scanned}[/bold]  "
            f"[dim]Blobs inspected:[/dim] [bold]{result.summary.blobs_scanned}[/bold]  "
            f"[dim]Blobs cached:[/dim] [bold]{result.summary.blobs_cached}[/bold]  "
            f"[dim]Duration:[/dim] [bold]{result.summary.duration_seconds}s[/bold]"
        )
        if result.summary.files_skipped > 0:
            con.print(
                f"[dim]Blobs skipped:[/dim] [bold]{result.summary.files_skipped}[/bold] "
                f"({result.summary.blobs_skipped_binary} binary, {result.summary.blobs_skipped_oversized} oversized)"
            )
        if result.summary.scan_scope:
            if result.summary.scan_scope.get("full_history") is False:
                scope_parts = []
                if result.summary.scan_scope.get("is_shallow"):
                    scope_parts.append("shallow clone")
                if result.summary.scan_scope.get("max_depth"):
                    scope_parts.append(f"max-depth: {result.summary.scan_scope['max_depth']}")
                if result.summary.scan_scope.get("since"):
                    scope_parts.append(f"since: {result.summary.scan_scope['since']}")
                if result.summary.scan_scope.get("ref"):
                    scope_parts.append(f"ref: {result.summary.scan_scope['ref']}")
                con.print(
                    f"[dim]Scan scope:[/dim] [yellow]Partial history ({', '.join(scope_parts)})[/yellow]"
                )
            else:
                con.print("[dim]Scan scope:[/dim] [green]All reachable history[/green]")
        if result.summary.refs_scanned:
            refs_str = ", ".join(result.summary.refs_scanned)
            con.print(f"[dim]Refs inspected:[/dim] [bold cyan]{refs_str}[/bold cyan]")
    elif result.summary.scan_mode == "web":
        scope = result.summary.scan_scope
        unique_rules = len({f.rule_id for f in result.findings})
        affected_urls = len({f.file_path for f in result.findings})
        con.print(
            f"[dim]Pages inspected:[/dim] [bold]{scope.get('pages_inspected', result.summary.files_scanned)}[/bold]  "
            f"[dim]Requests made:[/dim] [bold]{scope.get('requests_made', 0)}[/bold]  "
            f"[dim]Unique rules:[/dim] [bold]{unique_rules}[/bold]  "
            f"[dim]Affected pages:[/dim] [bold]{affected_urls}[/bold]  "
            f"[dim]TLS inspected:[/dim] [bold cyan]{scope.get('tls_inspected', False)}[/bold cyan]  "
            f"[dim]Duration:[/dim] [bold]{result.summary.duration_seconds}s[/bold]"
        )
    elif result.summary.scan_mode == "logs":
        scope = result.summary.scan_scope
        con.print(
            f"[dim]Log entries parsed:[/dim] [bold]{scope.get('parsed_entries', 0)}[/bold]  "
            f"[dim]Unparsed lines:[/dim] [bold]{scope.get('unparsed_lines', 0)}[/bold]  "
            f"[dim]Duration:[/dim] [bold]{result.summary.duration_seconds}s[/bold]"
        )
    else:
        ecosystems_str = ", ".join(result.summary.ecosystems_detected) or "generic"
        con.print(
            f"[dim]Files inspected:[/dim] [bold]{result.summary.files_scanned}[/bold]  "
            f"[dim]Files skipped:[/dim] [bold]{result.summary.files_skipped}[/bold]  "
            f"[dim]Ecosystems:[/dim] [bold cyan]{ecosystems_str}[/bold cyan]  "
            f"[dim]Duration:[/dim] [bold]{result.summary.duration_seconds}s[/bold]"
        )

    excludes_str = (
        ", ".join(result.summary.active_excludes) if result.summary.active_excludes else "none"
    )
    disabled_str = (
        ", ".join(result.summary.disabled_rules) if result.summary.disabled_rules else "none"
    )
    downgraded_str = (
        ", ".join(f"{rid}={cnt}" for rid, cnt in sorted(result.summary.downgraded_by_path.items()))
        if result.summary.downgraded_by_path
        else "none"
    )
    con.print(
        f"[dim]Active excludes:[/dim] {excludes_str}  "
        f"[dim]Disabled rules:[/dim] {disabled_str}  "
        f"[dim]Inline suppressions:[/dim] [bold]{result.summary.inline_suppressions}[/bold]  "
        f"[dim]Suppressed by baseline:[/dim] [bold]{result.summary.baselined_count}[/bold]  "
        f"[dim]Downgraded by path:[/dim] {downgraded_str}"
    )
    con.print()

    # Incompleteness warning panel
    if not result.summary.is_complete:
        if not result.findings:
            con.print(
                Panel(
                    Text(
                        "No security issues detected in the inspected portion of the repository, but the scan was INCOMPLETE.\n\n"
                        "Coverage gaps, skipped oversized objects, or execution errors prevented complete inspection. "
                        "This repository cannot be considered clean.",
                        style="yellow",
                    ),
                    title="[bold yellow]Scan Incomplete[/bold yellow]",
                    border_style="yellow",
                )
            )
        else:
            con.print(
                Panel(
                    Text(
                        "The scan was INCOMPLETE.\n\n"
                        "Coverage gaps, skipped oversized objects, or execution errors prevented complete inspection. "
                        "Additional vulnerabilities may exist in uninspected portions.",
                        style="yellow",
                    ),
                    title="[bold yellow]Scan Incomplete[/bold yellow]",
                    border_style="yellow",
                )
            )
        con.print()

    # Findings
    if not result.findings:
        if result.summary.is_complete:
            con.print(
                Panel(
                    Text(
                        "No security issues detected by the active deterministic rules.\n\n"
                        "Note: A clean scan does not prove an application is secure. "
                        "Caulk inspects known static patterns and manifests, but cannot verify dynamic runtime behavior.",
                        style="green",
                    ),
                    title="[bold green]Scan Clean[/bold green]",
                    border_style="green",
                )
            )
    else:
        display_findings = result.findings
        hidden_by_sev = 0
        if min_severity is not None:
            display_findings = [f for f in result.findings if f.severity >= min_severity]
            hidden_by_sev = len(result.findings) - len(display_findings)

        unique_rules_count = len({f.rule_id for f in display_findings})
        affected_targets_count = len({f.file_path for f in display_findings})

        if summary_only:
            con.print(
                f"[bold]Summary:[/bold] {len(display_findings)} finding(s) across "
                f"{unique_rules_count} unique rule(s) and {affected_targets_count} target(s)."
            )
            if hidden_by_sev > 0 and min_severity is not None:
                con.print(
                    f"[dim]Display filtered to >= {min_severity.value} ({hidden_by_sev} lower-severity finding(s) omitted; full results preserved in JSON/SARIF).[/dim]"
                )
            con.print()
            _render_rule_summary_table(con, display_findings)
            con.print()
        elif verbose:
            items = display_findings[:limit] if limit is not None else display_findings
            con.print(f"[bold]Findings ({len(display_findings)}):[/bold]")
            if hidden_by_sev > 0 and min_severity is not None:
                con.print(
                    f"[dim]Display filtered to >= {min_severity.value} ({hidden_by_sev} lower-severity finding(s) omitted).[/dim]"
                )
            con.print()
            for idx, finding in enumerate(items, start=1):
                _render_finding_card(con, idx, finding)
            if limit is not None and len(display_findings) > limit:
                con.print(
                    f"[dim]Showing {len(items)} of {len(display_findings)} findings (increase --limit to view more).[/dim]"
                )
                con.print()
        else:
            grouped = group_findings_for_display(display_findings)
            shown_groups = grouped[:limit] if limit is not None else grouped
            if len(grouped) < len(display_findings):
                con.print(
                    f"[bold]Findings ({len(display_findings)} total across {unique_rules_count} unique rule(s) and {affected_targets_count} target(s)):[/bold]"
                )
            else:
                con.print(f"[bold]Findings ({len(display_findings)}):[/bold]")
            if hidden_by_sev > 0 and min_severity is not None:
                con.print(
                    f"[dim]Display filtered to >= {min_severity.value} ({hidden_by_sev} lower-severity finding(s) omitted; full results preserved in JSON/SARIF).[/dim]"
                )
            con.print()
            for idx, grp in enumerate(shown_groups, start=1):
                _render_finding_card(
                    con,
                    idx,
                    grp.representative,
                    locations=grp.locations,
                    occurrences=grp.occurrences,
                )
            if limit is not None and len(grouped) > limit:
                con.print(
                    f"[dim]Showing {len(shown_groups)} of {len(grouped)} finding group(s) (increase --limit or use --verbose to view all).[/dim]"
                )
                con.print()

    # Summary table
    _render_summary_table(con, result)

    if result.summary.baseline_fixed_count > 0:
        con.print(f"[green]Fixed since baseline ({result.summary.baseline_fixed_count}):[/green]")
        for fixed_entry in result.summary.baseline_fixed[:20]:
            con.print(
                f"  [green]• fixed[/green] [{fixed_entry.get('severity', '')}] "
                f"{fixed_entry.get('rule_id', '')} in {fixed_entry.get('path', '')}"
            )
        if result.summary.baseline_fixed_count > 20:
            con.print(
                f"  [dim]... and {result.summary.baseline_fixed_count - 20} more fixed entry/entries.[/dim]"
            )
        con.print()

    if result.summary.baseline_unverified_count > 0:
        con.print(
            f"[yellow]Baseline entries not verified (scan incomplete) ({result.summary.baseline_unverified_count}):[/yellow]"
        )
        for unv_entry in result.summary.baseline_unverified[:20]:
            con.print(
                f"  [yellow]• not verified (scan incomplete)[/yellow] [{unv_entry.get('severity', '')}] "
                f"{unv_entry.get('rule_id', '')} in {unv_entry.get('path', '')}"
            )
        if result.summary.baseline_unverified_count > 20:
            con.print(
                f"  [dim]... and {result.summary.baseline_unverified_count - 20} more unverified entry/entries.[/dim]"
            )
        con.print()

    advisory_count = sum(
        1
        for f in result.findings
        if f.severity <= Severity.MEDIUM and f.severity < severity_threshold
    )
    if advisory_count > 0:
        con.print(
            f"[dim]{advisory_count} advisory finding(s) (MEDIUM and below) did not fail the {severity_threshold.value} gate.[/dim]"
        )

    # Informational notes on checks not performed
    if result.summary.checks_not_performed:
        con.print()
        for note in result.summary.checks_not_performed:
            con.print(f"[dim]• {note}[/dim]")

    if result.errors:
        con.print()
        con.print("[bold red]Scan Warnings / Non-fatal Errors:[/bold red]")
        for err in summarize_scan_errors(result.errors):
            con.print(f"  [red]! {err}[/red]")

    con.print()


def _render_rule_summary_table(con: Console, findings: list[Finding]) -> None:
    """Render a compact table grouping findings by rule ID."""
    table = Table(title="Triggered Rules Summary", show_header=True, header_style="bold")
    table.add_column("Rule ID", style="bold cyan", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Count", justify="right")
    table.add_column("Targets", justify="right")
    table.add_column("Title")

    by_rule: dict[str, list[Finding]] = {}
    for f in findings:
        by_rule.setdefault(f.rule_id, []).append(f)

    sorted_rules = sorted(
        by_rule.items(),
        key=lambda kv: (-max(x.severity.rank for x in kv[1]), kv[0]),
    )
    for rule_id, rule_findings in sorted_rules:
        rep = rule_findings[0]
        sev_style = SEVERITY_STYLES.get(rep.severity, "white")
        target_count = len({x.file_path for x in rule_findings})
        table.add_row(
            rule_id,
            f"[{sev_style}]{rep.severity.value}[/{sev_style}]",
            str(len(rule_findings)),
            str(target_count),
            rep.title,
        )
    con.print(table)


def _render_finding_card(
    con: Console,
    index: int,
    finding: Finding,
    *,
    locations: list[str] | None = None,
    occurrences: int = 1,
) -> None:
    """Render an individual or grouped finding card structured around developer questions."""
    sev_style = SEVERITY_STYLES.get(finding.severity, "bold white")

    # Header with Severity, Category, and Rule ID
    title_text = Text()
    title_text.append(f" {finding.severity.value} ", style=sev_style)
    if finding.is_historical:
        title_text.append(" [HISTORICAL] ", style="bold magenta")
    else:
        title_text.append(f" [{finding.category.value}] ", style="bold white")
    title_text.append(f"{finding.title} ", style="bold white")
    title_text.append(f"({finding.rule_id})", style="dim")
    if occurrences > 1:
        title_text.append(f" [x{occurrences} occurrences]", style="bold yellow")

    default_loc = (
        f"{finding.file_path}:{finding.line_number}" if finding.line_number else finding.file_path
    )
    all_locs = locations or [default_loc]

    body_text = Text()

    # 1. Where
    if len(all_locs) == 1:
        body_text.append("Where: ", style="bold cyan")
        body_text.append(f"{all_locs[0]}\n", style="yellow")
    else:
        body_text.append(f"Affected ({len(all_locs)} locations):\n", style="bold cyan")
        for loc in all_locs[:5]:
            body_text.append(f"  • {loc}\n", style="yellow")
        if len(all_locs) > 5:
            body_text.append(
                f"  ... and {len(all_locs) - 5} more (re-run with --verbose to list all)\n",
                style="dim",
            )
    if finding.classification:
        body_text.append("Class: ", style="bold cyan")
        body_text.append(f"{finding.classification}\n", style="magenta")

    # Commit metadata for historical findings
    if finding.commit_sha:
        body_text.append("Commit: ", style="bold cyan")
        short_sha = finding.commit_sha[:8]
        body_text.append(f"{short_sha} ({finding.commit_sha})\n", style="yellow")
        if finding.commit_author:
            body_text.append("Author: ", style="bold cyan")
            body_text.append(f"{finding.commit_author}\n", style="white")
        if finding.commit_timestamp:
            body_text.append("Date:   ", style="bold cyan")
            body_text.append(f"{finding.commit_timestamp}\n", style="white")
        if finding.commit_subject:
            body_text.append("Subject:", style="bold cyan")
            body_text.append(f" {finding.commit_subject}\n", style="dim white")
        body_text.append("\n")

    # Confidence
    body_text.append("Confidence: ", style="bold cyan")
    body_text.append(f"{finding.confidence.value}\n\n", style="italic")

    # 2. What
    body_text.append("What was found:\n", style="bold cyan")
    body_text.append(f"{finding.description}\n\n", style="white")

    # Evidence
    if finding.evidence:
        body_text.append("Evidence:\n", style="bold cyan")
        for line in finding.evidence.splitlines():
            body_text.append(f"  {line}\n", style="dim red")
        body_text.append("\n")

    # 3. Why
    body_text.append("Why it matters:\n", style="bold cyan")
    body_text.append(f"{finding.impact}\n\n", style="white")

    # 4. Remediation
    body_text.append("What to do:\n", style="bold green")
    body_text.append(f"{finding.remediation}\n", style="green")

    # References
    if finding.references:
        body_text.append("\nReferences:\n", style="bold dim")
        for ref in finding.references:
            body_text.append(f"  • {ref}\n", style="dim blue underline")

    con.print(
        Panel(
            body_text,
            title=title_text,
            title_align="left",
            border_style=sev_style.split()[-1] if "on" not in sev_style else "red",
            expand=True,
        )
    )
    con.print()


def _render_summary_table(con: Console, result: ScanResult) -> None:
    """Render table of severity counts."""
    table = Table(title="Finding Severity Summary", show_header=True, header_style="bold")
    table.add_column("Severity Level", style="bold")
    table.add_column("Count", justify="right")

    for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO):
        count = result.summary.severity_counts.get(sev.value, 0)
        style = SEVERITY_STYLES.get(sev, "white")
        table.add_row(f"[{style}]{sev.value}[/{style}]", str(count))

    con.print(table)
