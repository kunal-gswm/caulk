"""Command-line interface for Caulk.

Deterministic exit codes:
  0: Scan succeeded, no findings breach the configured failure threshold.
  1: Scan succeeded, findings breach the configured failure threshold.
  2: Invalid CLI usage, bad arguments, or invalid configuration file.
  3: Scan execution error (e.g. unreadable directory or unhandled runtime failure).
"""

from __future__ import annotations

import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.markup import escape as escape_markup
from rich.table import Table

from caulk import __version__
from caulk.baseline import (
    BASELINE_FILENAME,
    BaselineError,
    BaselineFile,
    load_baseline,
    save_baseline,
)
from caulk.config import DEFAULT_EXCLUDED_PATTERNS, CaulkConfig, write_default_config
from caulk.discovery import ScopePathError, ShallowRepoError
from caulk.history.git import is_git_installed, is_git_repo, parse_blob_size, validate_git_ref
from caulk.history.scanner import GitHistoryScanner
from caulk.logs.analyzer import LogAnalyzer
from caulk.models import FindingCategory, ScanResult, Severity
from caulk.reporting.agent import (
    AGENT_SCHEMA_VERSION,
    SUPPORTED_AGENT_SCHEMA_VERSIONS,
    generate_agent_report,
    get_agent_schema_json,
    write_agent_report,
)
from caulk.reporting.json_report import generate_json_report, write_json_report
from caulk.reporting.pdf_report import (
    PdfDependencyError,
    default_pdf_path,
    render_pdf_terminal_summary,
    should_auto_generate_pdf,
    write_pdf_report,
)
from caulk.reporting.sarif import generate_sarif_report, write_sarif_report
from caulk.reporting.terminal import render_terminal_report
from caulk.rule_metadata import get_rule_metadata
from caulk.rules.registry import registry
from caulk.scanner import CaulkScanner
from caulk.web.safety import UnsafeTargetError
from caulk.web.scanner import WebScanConfig, WebSecurityScanner

# Standard Exit Codes
EXIT_SUCCESS_CLEAN = 0
EXIT_FINDINGS_BREACH_THRESHOLD = 1
EXIT_USAGE_ERROR = 2
EXIT_EXECUTION_ERROR = 3

app = typer.Typer(
    name="caulk-security",
    help="Deterministic, open-source security checker for repository code and dependencies.",
    no_args_is_help=True,
    add_completion=False,
)

rules_app = typer.Typer(
    name="rules",
    help="Inspect and list Caulk's built-in deterministic rules.",
    no_args_is_help=True,
)
app.add_typer(rules_app, name="rules")

history_app = typer.Typer(
    name="history",
    help="Scan Git repository history for exposed secrets.",
    no_args_is_help=True,
)
app.add_typer(history_app, name="history")

web_app = typer.Typer(
    name="web",
    help="Inspect live HTTP/HTTPS endpoints for security misconfigurations.",
    no_args_is_help=True,
)
app.add_typer(web_app, name="web")

logs_app = typer.Typer(
    name="logs",
    help="Analyze web server access and error logs offline for suspicious indicators.",
    no_args_is_help=True,
)
app.add_typer(logs_app, name="logs")

baseline_app = typer.Typer(
    name="baseline",
    help="Create and manage baseline files for adopting Caulk on existing repositories.",
    no_args_is_help=True,
)
app.add_typer(baseline_app, name="baseline")

console = Console()
err_console = Console(stderr=True)


def _emit_report_and_exit(
    result: ScanResult,
    format: OutputFormat,
    output: Path | None,
    fail_threshold: Severity,
    *,
    announce_saved: bool = True,
    verbose: bool = False,
    limit: int | None = None,
    min_display_severity: Severity | None = None,
    summary_only: bool = False,
    no_pdf: bool = False,
    pdf_path: Path | None = None,
    allow_incomplete: bool = False,
    include_low: bool = False,
    max_findings: int = 100,
    schema_version: str = AGENT_SCHEMA_VERSION,
) -> None:
    """Emit scan report in requested format and exit with deterministic code."""
    if format == OutputFormat.AGENT:
        agent_str = generate_agent_report(
            result,
            include_low=include_low,
            max_findings=max_findings,
            schema_version=schema_version,
        )
        if output:
            try:
                write_agent_report(
                    result,
                    output,
                    include_low=include_low,
                    max_findings=max_findings,
                    schema_version=schema_version,
                )
            except Exception as err:
                err_console.print(f"[bold red]Error writing output file:[/bold red] {err}")
                raise typer.Exit(code=EXIT_EXECUTION_ERROR) from err
        else:
            sys.stdout.write(agent_str + "\n")
            sys.stdout.flush()
    elif format == OutputFormat.JSON:
        json_str = generate_json_report(result)
        if output:
            try:
                write_json_report(result, output)
            except Exception as err:
                err_console.print(f"[bold red]Error writing output file:[/bold red] {err}")
                raise typer.Exit(code=EXIT_EXECUTION_ERROR) from err
        else:
            sys.stdout.write(json_str + "\n")
            sys.stdout.flush()
    elif format == OutputFormat.SARIF:
        sarif_str = generate_sarif_report(result)
        if output:
            try:
                write_sarif_report(result, output)
            except Exception as err:
                err_console.print(f"[bold red]Error writing output file:[/bold red] {err}")
                raise typer.Exit(code=EXIT_EXECUTION_ERROR) from err
        else:
            sys.stdout.write(sarif_str + "\n")
            sys.stdout.flush()
    elif format == OutputFormat.PDF:
        target_pdf = pdf_path or output or default_pdf_path()
        try:
            write_pdf_report(result, target_pdf)
        except (PdfDependencyError, OSError) as err:
            err_console.print(
                f"[bold red]Error generating PDF report:[/bold red] {escape_markup(str(err))}"
            )
            raise typer.Exit(code=EXIT_EXECUTION_ERROR) from err
        render_pdf_terminal_summary(result, target_pdf, console=console)
    else:
        pdf_handled = False
        if pdf_path is not None:
            try:
                write_pdf_report(result, pdf_path)
            except (PdfDependencyError, OSError) as err:
                err_console.print(
                    f"[bold red]Error generating PDF report:[/bold red] {escape_markup(str(err))}"
                )
                raise typer.Exit(code=EXIT_EXECUTION_ERROR) from err
            render_pdf_terminal_summary(result, pdf_path, console=console)
            pdf_handled = True
        elif should_auto_generate_pdf(
            result,
            output_format=format.value,
            no_pdf=no_pdf,
            explicit_pdf=pdf_path,
            verbose=verbose,
            limit=limit,
            min_severity=min_display_severity,
            summary_only=summary_only,
        ):
            auto_pdf = default_pdf_path()
            try:
                write_pdf_report(result, auto_pdf)
            except (PdfDependencyError, OSError) as err:
                err_console.print(
                    f"[yellow]Automatic PDF skipped:[/yellow] {escape_markup(str(err))}"
                )
            else:
                render_pdf_terminal_summary(result, auto_pdf, console=console)
                pdf_handled = True

        if not pdf_handled:
            render_terminal_report(
                result,
                console=console,
                verbose=verbose,
                limit=limit,
                min_severity=min_display_severity,
                summary_only=summary_only,
                severity_threshold=fail_threshold,
            )
        if output:
            try:
                write_json_report(result, output)
                if announce_saved:
                    console.print(f"[green]Report saved to:[/green] {output}")
            except Exception as err:
                err_console.print(f"[bold red]Error writing output file:[/bold red] {err}")
                raise typer.Exit(code=EXIT_EXECUTION_ERROR) from err

    if result.has_findings_above(fail_threshold):
        raise typer.Exit(code=EXIT_FINDINGS_BREACH_THRESHOLD)

    if (not result.summary.is_complete or result.errors) and not (
        allow_incomplete or result.summary.allow_incomplete
    ):
        raise typer.Exit(code=EXIT_EXECUTION_ERROR)

    raise typer.Exit(code=EXIT_SUCCESS_CLEAN)


class OutputFormat(StrEnum):
    TEXT = "text"
    JSON = "json"
    SARIF = "sarif"
    PDF = "pdf"
    AGENT = "agent"


def version_callback(value: bool) -> None:
    if value:
        console.print(f"caulk-security v{__version__}")
        raise typer.Exit(code=EXIT_SUCCESS_CLEAN)


@app.callback()
def main(
    version: Annotated[
        bool | None,
        typer.Option(
            "--version",
            "-v",
            help="Show the version and exit.",
            callback=version_callback,
            is_eager=True,
        ),
    ] = None,
) -> None:
    """Caulk deterministic application security checker."""
    pass


@app.command(name="scan")
def scan_command(
    target: Annotated[
        Path,
        typer.Argument(
            help="Path to repository or project directory to scan.",
            exists=False,  # Checked explicitly for clean error handling
        ),
    ] = Path("."),
    format: Annotated[
        OutputFormat,
        typer.Option(
            "--format",
            "-f",
            help="Output report format (text or json).",
        ),
    ] = OutputFormat.TEXT,
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            "-o",
            help="Path to write the report file (e.g. caulk-report.json).",
        ),
    ] = None,
    threshold: Annotated[
        str | None,
        typer.Option(
            "--severity-threshold",
            "-t",
            help="Severity threshold to trigger non-zero exit code (CRITICAL, HIGH, MEDIUM, LOW, INFO).",
        ),
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option(
            "--config",
            "-c",
            help="Path to .caulk.toml configuration file.",
        ),
    ] = None,
    no_config: Annotated[
        bool,
        typer.Option(
            "--no-config",
            help="Ignore repository .caulk.toml and use built-in defaults.",
        ),
    ] = False,
    check_vulns: Annotated[
        bool,
        typer.Option(
            "--check-vulns",
            help="Enable outbound network query to OSV database for dependency vulnerabilities.",
        ),
    ] = False,
    offline: Annotated[
        bool,
        typer.Option(
            "--offline",
            help="Force strictly offline scan (overrides any configuration enabling network).",
        ),
    ] = False,
    exclude: Annotated[
        list[str] | None,
        typer.Option(
            "--exclude",
            "-e",
            help="Additional glob patterns or directory names to exclude.",
        ),
    ] = None,
    category: Annotated[
        list[str] | None,
        typer.Option(
            "--category",
            "-C",
            help="Filter scan rules by category (SECRET, CONFIGURATION, DEPENDENCY, SAST).",
        ),
    ] = None,
    disable: Annotated[
        list[str] | None,
        typer.Option(
            "--disable",
            "-d",
            help="Rule IDs to disable for this scan (e.g. SAST001).",
        ),
    ] = None,
    pr_base_ref: Annotated[
        str | None,
        typer.Option(
            "--pr-base-ref",
            help="Git base ref for PR context; inline suppressions added since this ref are ignored.",
        ),
    ] = None,
    no_inline_suppressions: Annotated[
        bool,
        typer.Option(
            "--no-inline-suppressions",
            help="Ignore all inline caulk: ignore suppression comments.",
        ),
    ] = False,
    baseline: Annotated[
        Path | None,
        typer.Option(
            "--baseline",
            "-b",
            help="Path to .caulk-baseline.json file (defaults to target/.caulk-baseline.json if present).",
        ),
    ] = None,
    no_baseline: Annotated[
        bool,
        typer.Option(
            "--no-baseline",
            help="Ignore any .caulk-baseline.json file in the target directory.",
        ),
    ] = False,
    allow_incomplete: Annotated[
        bool,
        typer.Option(
            "--allow-incomplete",
            help="Exit based on findings only even when the scan is incomplete (still marks is_complete=false).",
        ),
    ] = False,
    schema_version: Annotated[
        str,
        typer.Option(
            "--schema-version",
            help="Agent output schema version (supported: 1.0).",
        ),
    ] = AGENT_SCHEMA_VERSION,
    include_low: Annotated[
        bool,
        typer.Option(
            "--include-low",
            help="Include LOW and INFO findings in --format agent findings array.",
        ),
    ] = False,
    max_findings: Annotated[
        int,
        typer.Option(
            "--max-findings",
            help="Maximum findings in --format agent output (0 = unlimited).",
        ),
    ] = 100,
    files: Annotated[
        list[str] | None,
        typer.Option(
            "--files",
            help="Scan only the specified repo-relative file paths (repeatable).",
        ),
    ] = None,
    staged: Annotated[
        bool,
        typer.Option(
            "--staged",
            help="Scan only Git staged (index) file contents.",
        ),
    ] = False,
    since: Annotated[
        str | None,
        typer.Option(
            "--since",
            help="Scan only files changed since the given Git ref.",
        ),
    ] = None,
) -> None:
    """Scan a project directory for security vulnerabilities and misconfigurations."""
    if schema_version not in SUPPORTED_AGENT_SCHEMA_VERSIONS:
        err_console.print(
            f"[bold red]Error:[/bold red] Unsupported --schema-version '{schema_version}'. "
            f"Supported: {', '.join(SUPPORTED_AGENT_SCHEMA_VERSIONS)}"
        )
        raise typer.Exit(code=EXIT_USAGE_ERROR)
    if max_findings < 0:
        err_console.print("[bold red]Error:[/bold red] --max-findings must be >= 0.")
        raise typer.Exit(code=EXIT_USAGE_ERROR)

    scope_flags = int(bool(files)) + int(staged) + int(since is not None)
    if scope_flags > 1:
        err_console.print(
            "[bold red]Error:[/bold red] --files, --staged, and --since are mutually exclusive."
        )
        raise typer.Exit(code=EXIT_USAGE_ERROR)

    if files:
        scope_mode = "files"
    elif staged:
        scope_mode = "staged"
    elif since is not None:
        scope_mode = "since"
    else:
        scope_mode = "full"

    # 1. Validate target directory
    target_resolved = target.resolve()
    if not target_resolved.exists():
        err_console.print(f"[bold red]Error:[/bold red] Target path does not exist: {target}")
        raise typer.Exit(code=EXIT_USAGE_ERROR)
    if not target_resolved.is_dir():
        err_console.print(f"[bold red]Error:[/bold red] Target path is not a directory: {target}")
        raise typer.Exit(code=EXIT_USAGE_ERROR)

    # 2. Load configuration
    try:
        if config is not None:
            caulk_config = CaulkConfig.load(config_path=config, base_dir=target_resolved)
        elif no_config:
            caulk_config = CaulkConfig(exclude_patterns=list(DEFAULT_EXCLUDED_PATTERNS))
        else:
            caulk_config = CaulkConfig.load(config_path=None, base_dir=target_resolved)
    except Exception as err:
        err_console.print(f"[bold red]Configuration Error:[/bold red] {err}")
        raise typer.Exit(code=EXIT_USAGE_ERROR) from err

    # 3. Apply CLI overrides
    if threshold:
        try:
            caulk_config.fail_threshold = Severity.from_string(threshold)
        except ValueError as err:
            err_console.print(f"[bold red]Error:[/bold red] {err}")
            raise typer.Exit(code=EXIT_USAGE_ERROR) from err

    if check_vulns and not offline:
        caulk_config.enable_advisories = True
    elif offline:
        caulk_config.enable_advisories = False

    if exclude:
        caulk_config.exclude_patterns.extend(exclude)

    if disable:
        caulk_config.disabled_rules.update(d.strip().upper() for d in disable if d.strip())

    cat_filter: list[FindingCategory] | None = None
    if category:
        cat_filter = []
        for cat_str in category:
            try:
                cat_filter.append(FindingCategory.from_string(cat_str))
            except ValueError as err:
                err_console.print(f"[bold red]Error:[/bold red] {err}")
                raise typer.Exit(code=EXIT_USAGE_ERROR) from err

    # 3b. Load baseline if provided or auto-discovered
    if baseline is not None and no_baseline:
        err_console.print(
            "[bold red]Error:[/bold red] Cannot combine --baseline and --no-baseline."
        )
        raise typer.Exit(code=EXIT_USAGE_ERROR)

    loaded_baseline: BaselineFile | None = None
    baseline_candidate: Path | None = None
    if baseline is not None:
        baseline_candidate = baseline
    elif not no_baseline:
        default_baseline = target_resolved / BASELINE_FILENAME
        if default_baseline.exists():
            baseline_candidate = default_baseline

    if baseline_candidate is not None:
        try:
            loaded_baseline = load_baseline(baseline_candidate)
        except BaselineError as err:
            err_console.print(f"[bold red]Baseline Error:[/bold red] {err}")
            raise typer.Exit(code=EXIT_USAGE_ERROR) from err

    if allow_incomplete:
        caulk_config.allow_incomplete = True

    # 4. Execute scan
    try:
        scanner = CaulkScanner(
            config=caulk_config,
            categories=cat_filter,
            pr_base_ref=pr_base_ref,
            no_inline_suppressions=no_inline_suppressions,
            baseline=loaded_baseline,
        )
        result = scanner.scan(
            target_resolved,
            scope_mode=scope_mode,
            scope_paths=files,
            scope_base_ref=since,
        )
    except ScopePathError as err:
        err_console.print(f"[bold red]Scope Error:[/bold red] {err}")
        raise typer.Exit(code=EXIT_USAGE_ERROR) from err
    except ShallowRepoError as err:
        err_console.print(f"[bold red]Shallow Repository Error:[/bold red] {err}")
        raise typer.Exit(code=EXIT_EXECUTION_ERROR) from err
    except Exception as err:
        err_console.print(f"[bold red]Scanner Execution Error:[/bold red] {err}")
        raise typer.Exit(code=EXIT_EXECUTION_ERROR) from err

    # 5. Output reporting & exit code logic
    _emit_report_and_exit(
        result=result,
        format=format,
        output=output,
        fail_threshold=caulk_config.fail_threshold,
        announce_saved=True,
        allow_incomplete=caulk_config.allow_incomplete,
        include_low=include_low,
        max_findings=max_findings,
        schema_version=schema_version,
    )


def _emit_rules(format: OutputFormat, category: str | None) -> None:
    """Shared implementation for `caulk-security rules` and `caulk-security rules list`."""
    cat_filter: list[FindingCategory] | None = None
    if category:
        try:
            cat_filter = [FindingCategory.from_string(category)]
        except ValueError as err:
            err_console.print(f"[bold red]Error:[/bold red] {err}")
            raise typer.Exit(code=EXIT_USAGE_ERROR) from err

    rules = registry.filter_rules(categories=cat_filter)

    if format == OutputFormat.JSON:
        import json

        data = []
        for r in rules:
            meta = get_rule_metadata(r.rule_id)
            data.append(
                {
                    "rule_id": r.rule_id,
                    "title": r.title,
                    "description": r.description,
                    "severity": r.severity.value,
                    "confidence": r.confidence.value,
                    "category": r.category.value,
                    "file_patterns": r.file_patterns,
                    "references": r.references,
                    "why": meta.why if meta else "",
                    "triage_hints": list(meta.triage_hints) if meta else [],
                    "fix_hint": meta.fix_hint if meta else "",
                }
            )
        sys.stdout.write(json.dumps(data, indent=2) + "\n")
        sys.stdout.flush()
        return

    table = Table(title=f"Caulk Security Rules ({len(rules)} active)", show_header=True)
    table.add_column("Rule ID", style="bold cyan")
    table.add_column("Category", style="yellow")
    table.add_column("Severity", style="bold")
    table.add_column("Confidence", style="italic")
    table.add_column("Title", style="white")

    for r in rules:
        table.add_row(
            r.rule_id,
            r.category.value,
            r.severity.value,
            r.confidence.value,
            r.title,
        )

    console.print(table)


@rules_app.callback(invoke_without_command=True)
def rules_callback(
    ctx: typer.Context,
    format: Annotated[
        OutputFormat,
        typer.Option(
            "--format",
            "-f",
            help="Output report format (text or json).",
        ),
    ] = OutputFormat.TEXT,
    category: Annotated[
        str | None,
        typer.Option(
            "--category",
            "-c",
            help="Filter rules by category (SECRET, CONFIGURATION, DEPENDENCY, SAST).",
        ),
    ] = None,
) -> None:
    """List all available deterministic security rules."""
    if ctx.invoked_subcommand is not None:
        return
    _emit_rules(format=format, category=category)


@rules_app.command(name="list")
def list_rules_command(
    format: Annotated[
        OutputFormat,
        typer.Option(
            "--format",
            "-f",
            help="Output report format (text or json).",
        ),
    ] = OutputFormat.TEXT,
    category: Annotated[
        str | None,
        typer.Option(
            "--category",
            "-c",
            help="Filter rules by category (SECRET, CONFIGURATION, DEPENDENCY, SAST).",
        ),
    ] = None,
) -> None:
    """List all available deterministic security rules."""
    _emit_rules(format=format, category=category)


@app.command(name="explain")
def explain_command(
    rule_id: Annotated[
        str,
        typer.Argument(help="Rule identifier to explain (e.g., SAST001, SEC005, DEP003)."),
    ],
    format: Annotated[
        OutputFormat,
        typer.Option(
            "--format",
            "-f",
            help="Output format (text or json).",
        ),
    ] = OutputFormat.TEXT,
) -> None:
    """Explain a Caulk security rule with static why, triage hints, and fix guidance."""
    norm_id = rule_id.strip().upper()
    meta = get_rule_metadata(norm_id)
    if meta is None:
        err_console.print(f"[bold red]Error:[/bold red] Unknown rule ID '{rule_id}'.")
        raise typer.Exit(code=EXIT_USAGE_ERROR)

    rule = registry.get(norm_id)
    references = list(rule.references) if rule is not None else []

    if format == OutputFormat.JSON:
        import json

        payload = {
            **meta.to_dict(),
            "references": references,
        }
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        sys.stdout.flush()
        return

    console.print(f"[bold cyan]{meta.rule_id}[/bold cyan] — {meta.title}")
    console.print(
        f"Category: [yellow]{meta.category}[/yellow]  Default Severity: [bold]{meta.default_severity}[/bold]"
    )
    console.print(f"\n[bold]Why:[/bold]\n  {meta.why}")
    console.print("\n[bold]Triage Hints:[/bold]")
    for hint in meta.triage_hints:
        console.print(f"  - {hint}")
    console.print(f"\n[bold]Fix Hint:[/bold]\n  {meta.fix_hint}")
    if references:
        console.print("\n[bold]References:[/bold]")
        for ref in references:
            console.print(f"  - {ref}")


@app.command(name="schema")
def schema_command(
    schema_version: Annotated[
        str,
        typer.Option(
            "--schema-version",
            help=f"Agent output JSON Schema version (supported: {', '.join(SUPPORTED_AGENT_SCHEMA_VERSIONS)}).",
        ),
    ] = AGENT_SCHEMA_VERSION,
) -> None:
    """Print the packaged JSON Schema for --format agent output."""
    if schema_version not in SUPPORTED_AGENT_SCHEMA_VERSIONS:
        err_console.print(
            f"[bold red]Error:[/bold red] Unsupported --schema-version '{schema_version}'. "
            f"Supported: {', '.join(SUPPORTED_AGENT_SCHEMA_VERSIONS)}."
        )
        raise typer.Exit(code=EXIT_USAGE_ERROR)
    text = get_agent_schema_json(schema_version)
    if not text.endswith("\n"):
        text += "\n"
    sys.stdout.write(text)
    sys.stdout.flush()


@app.command(name="init")
def init_command(
    target: Annotated[
        Path,
        typer.Option(
            "--path",
            "-p",
            help="Destination path for configuration file.",
        ),
    ] = Path(".caulk.toml"),
    force: Annotated[
        bool,
        typer.Option(
            "--force",
            "-f",
            help="Overwrite existing configuration file without prompting.",
        ),
    ] = False,
) -> None:
    """Initialize a default .caulk.toml configuration file."""
    if target.exists() and not force:
        err_console.print(
            f"[bold yellow]Configuration already exists at:[/bold yellow] {target}\n"
            "Use [bold]--force[/bold] to overwrite."
        )
        raise typer.Exit(code=EXIT_USAGE_ERROR)

    try:
        write_default_config(target, overwrite=True)
        console.print(f"[bold green]Initialized Caulk configuration at:[/bold green] {target}")
    except Exception as err:
        err_console.print(f"[bold red]Error creating configuration:[/bold red] {err}")
        raise typer.Exit(code=EXIT_EXECUTION_ERROR) from err


@history_app.command(name="scan")
def history_scan_command(
    target: Annotated[
        Path,
        typer.Argument(
            help="Path to Git repository root.",
            exists=False,
        ),
    ] = Path("."),
    format: Annotated[
        OutputFormat,
        typer.Option(
            "--format",
            "-f",
            help="Output report format (text or json).",
        ),
    ] = OutputFormat.TEXT,
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            "-o",
            help="Path to write the report file (e.g. caulk-history-report.json).",
        ),
    ] = None,
    threshold: Annotated[
        str | None,
        typer.Option(
            "--severity-threshold",
            "-s",
            help="Severity threshold to trigger non-zero exit code (CRITICAL, HIGH, MEDIUM, LOW, INFO).",
        ),
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option(
            "--config",
            "-c",
            help="Path to .caulk.toml configuration file.",
        ),
    ] = None,
    no_config: Annotated[
        bool,
        typer.Option(
            "--no-config",
            help="Ignore repository .caulk.toml and use built-in defaults.",
        ),
    ] = False,
    max_depth: Annotated[
        int | None,
        typer.Option(
            "--max-depth",
            help="Maximum commit depth to traverse.",
        ),
    ] = None,
    since: Annotated[
        str | None,
        typer.Option(
            "--since",
            help="Scan commits more recent than a specific date or ref.",
        ),
    ] = None,
    ref: Annotated[
        str | None,
        typer.Option(
            "--ref",
            help="Scan a specific ref or branch instead of all local refs.",
        ),
    ] = None,
    max_blob_size: Annotated[
        str,
        typer.Option(
            "--max-blob-size",
            help="Maximum blob size to inspect (e.g. 2MB, 500KB, 1048576).",
        ),
    ] = "2MB",
    exclude: Annotated[
        list[str] | None,
        typer.Option(
            "--exclude",
            "-e",
            help="Additional glob patterns or directory names to exclude.",
        ),
    ] = None,
    no_progress: Annotated[
        bool,
        typer.Option(
            "--no-progress",
            help="Disable interactive progress display.",
        ),
    ] = False,
    allow_incomplete: Annotated[
        bool,
        typer.Option(
            "--allow-incomplete",
            help="Exit based on findings only even when the scan is incomplete (still marks is_complete=false).",
        ),
    ] = False,
) -> None:
    """Scan Git repository history for exposed secrets and credentials."""
    target_resolved = target.resolve()
    if not target_resolved.exists():
        err_console.print(f"[bold red]Error:[/bold red] Target path does not exist: {target}")
        raise typer.Exit(code=EXIT_USAGE_ERROR)
    if not target_resolved.is_dir():
        err_console.print(f"[bold red]Error:[/bold red] Target path is not a directory: {target}")
        raise typer.Exit(code=EXIT_USAGE_ERROR)

    if not is_git_installed():
        err_console.print(
            "[bold red]Error:[/bold red] Git executable is not installed or not found in PATH."
        )
        raise typer.Exit(code=EXIT_USAGE_ERROR)

    if not is_git_repo(target_resolved):
        err_console.print(
            f"[bold red]Error:[/bold red] Target path is not a valid Git repository: {target}"
        )
        raise typer.Exit(code=EXIT_USAGE_ERROR)

    if ref is not None:
        try:
            validate_git_ref(ref)
        except ValueError as err:
            err_console.print(f"[bold red]Error:[/bold red] {err}")
            raise typer.Exit(code=EXIT_USAGE_ERROR) from err

    try:
        if config is not None:
            caulk_config = CaulkConfig.load(config_path=config, base_dir=target_resolved)
        elif no_config:
            caulk_config = CaulkConfig(exclude_patterns=list(DEFAULT_EXCLUDED_PATTERNS))
        else:
            caulk_config = CaulkConfig.load(config_path=None, base_dir=target_resolved)
    except Exception as err:
        err_console.print(f"[bold red]Configuration Error:[/bold red] {err}")
        raise typer.Exit(code=EXIT_USAGE_ERROR) from err

    if threshold is not None:
        try:
            fail_threshold = Severity.from_string(threshold)
        except ValueError as err:
            err_console.print(f"[bold red]Error:[/bold red] {err}")
            raise typer.Exit(code=EXIT_USAGE_ERROR) from err
    elif caulk_config.config_file_path is not None:
        fail_threshold = caulk_config.fail_threshold
    else:
        fail_threshold = Severity.LOW

    try:
        blob_size_bytes = parse_blob_size(max_blob_size)
    except Exception as err:
        err_console.print(f"[bold red]Error parsing --max-blob-size:[/bold red] {err}")
        raise typer.Exit(code=EXIT_USAGE_ERROR) from err

    if allow_incomplete:
        caulk_config.allow_incomplete = True

    def _on_progress(commits: int, findings_count: int) -> None:
        if not no_progress and format == OutputFormat.TEXT and sys.stderr.isatty():
            sys.stderr.write(
                f"\rScanning history: {commits} commits, {findings_count} finding(s)..."
            )
            sys.stderr.flush()

    try:
        scanner = GitHistoryScanner(
            repo_path=target_resolved,
            config=caulk_config,
            max_blob_size=blob_size_bytes,
            max_depth=max_depth,
            since=since,
            ref=ref,
            extra_exclusions=exclude,
        )
        result = scanner.scan(progress_callback=None if no_progress else _on_progress)
    except Exception as err:
        err_console.print(f"[bold red]History Scanner Execution Error:[/bold red] {err}")
        raise typer.Exit(code=EXIT_EXECUTION_ERROR) from err
    finally:
        if not no_progress and format == OutputFormat.TEXT and sys.stderr.isatty():
            sys.stderr.write("\r" + " " * 70 + "\r")
            sys.stderr.flush()

    _emit_report_and_exit(
        result=result,
        format=format,
        output=output,
        fail_threshold=fail_threshold,
        announce_saved=False,
        allow_incomplete=caulk_config.allow_incomplete,
    )


@web_app.command("scan")
def web_scan(
    url: Annotated[
        str,
        typer.Argument(help="Target http:// or https:// URL to inspect."),
    ],
    format: Annotated[
        OutputFormat,
        typer.Option("--format", "-f", help="Report output format."),
    ] = OutputFormat.TEXT,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write report output to a file."),
    ] = None,
    threshold: Annotated[
        str,
        typer.Option(
            "--severity-threshold",
            "-s",
            help="Minimum severity level that causes a failing exit code (CRITICAL, HIGH, MEDIUM, LOW, INFO).",
        ),
    ] = "HIGH",
    max_pages: Annotated[
        int,
        typer.Option("--max-pages", min=1, max=200, help="Maximum same-origin pages to crawl."),
    ] = 25,
    max_depth: Annotated[
        int,
        typer.Option(
            "--max-depth", min=0, max=10, help="Maximum link crawl depth from target URL."
        ),
    ] = 2,
    timeout: Annotated[
        float,
        typer.Option(
            "--timeout", min=0.5, max=60.0, help="Connection and read timeout in seconds."
        ),
    ] = 10.0,
    rate_limit: Annotated[
        float,
        typer.Option(
            "--rate-limit",
            min=0.0,
            max=100.0,
            help="Maximum requests per second (0 disables rate-limit delay).",
        ),
    ] = 5.0,
    verbose: Annotated[
        bool,
        typer.Option(
            "--verbose",
            "-V",
            help="Show complete ungrouped findings and all affected URLs in terminal output.",
        ),
    ] = False,
    limit: Annotated[
        int | None,
        typer.Option(
            "--limit",
            min=1,
            help="Maximum number of finding groups or cards to display in terminal output.",
        ),
    ] = None,
    min_severity: Annotated[
        str | None,
        typer.Option(
            "--severity",
            help="Filter terminal display to findings at or above this severity (CRITICAL, HIGH, MEDIUM, LOW, INFO).",
        ),
    ] = None,
    summary_only: Annotated[
        bool,
        typer.Option(
            "--summary",
            help="Display a compact rule and severity summary in terminal output without individual cards.",
        ),
    ] = False,
    no_pdf: Annotated[
        bool,
        typer.Option(
            "--no-pdf",
            help="Disable automatic PDF report generation when terminal output exceeds ~2x terminal height.",
        ),
    ] = False,
    pdf_output: Annotated[
        Path | None,
        typer.Option(
            "--pdf",
            help="Explicitly write a PDF security report to the specified file path.",
        ),
    ] = None,
) -> None:
    """Inspect a website URL for HTTP, TLS, and browser-facing security issues."""
    if no_pdf and (pdf_output is not None or format == OutputFormat.PDF):
        err_console.print(
            "[bold red]Error:[/bold red] Cannot combine --no-pdf with --pdf or --format pdf."
        )
        raise typer.Exit(code=EXIT_USAGE_ERROR)

    try:
        fail_threshold = Severity.from_string(threshold)
    except ValueError as err:
        err_console.print(f"[bold red]Error:[/bold red] {err}")
        raise typer.Exit(code=EXIT_USAGE_ERROR) from err

    display_severity: Severity | None = None
    if min_severity is not None:
        try:
            display_severity = Severity.from_string(min_severity)
        except ValueError as err:
            err_console.print(f"[bold red]Error:[/bold red] {err}")
            raise typer.Exit(code=EXIT_USAGE_ERROR) from err

    cfg = WebScanConfig(
        max_pages=max_pages,
        max_depth=max_depth,
        timeout=timeout,
        rate_limit=rate_limit,
    )
    scanner = WebSecurityScanner(config=cfg)
    try:
        result = scanner.scan(url)
    except UnsafeTargetError as err:
        err_console.print(f"[bold red]Blocked Unsafe Target:[/bold red] {err}")
        raise typer.Exit(code=EXIT_USAGE_ERROR) from err
    except Exception as err:
        err_console.print(f"[bold red]Web Inspector Execution Error:[/bold red] {err}")
        raise typer.Exit(code=EXIT_EXECUTION_ERROR) from err

    _emit_report_and_exit(
        result=result,
        format=format,
        output=output,
        fail_threshold=fail_threshold,
        announce_saved=False,
        verbose=verbose,
        limit=limit,
        min_display_severity=display_severity,
        summary_only=summary_only,
        no_pdf=no_pdf,
        pdf_path=pdf_output,
    )


@logs_app.command("analyze")
def logs_analyze(
    file: Annotated[
        Path,
        typer.Argument(help="Path to Nginx or Apache access/error log file."),
    ],
    format: Annotated[
        OutputFormat,
        typer.Option("--format", "-f", help="Report output format."),
    ] = OutputFormat.TEXT,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write report output to a file."),
    ] = None,
    threshold: Annotated[
        str,
        typer.Option(
            "--severity-threshold",
            "-s",
            help="Minimum severity level that causes a failing exit code (CRITICAL, HIGH, MEDIUM, LOW, INFO).",
        ),
    ] = "HIGH",
) -> None:
    """Analyze Nginx or Apache access/error logs offline for suspicious indicators."""
    try:
        fail_threshold = Severity.from_string(threshold)
    except ValueError as err:
        err_console.print(f"[bold red]Error:[/bold red] {err}")
        raise typer.Exit(code=EXIT_USAGE_ERROR) from err

    if not file.exists() or not file.is_file():
        err_console.print(f"[bold red]Error:[/bold red] Log file not found: {file}")
        raise typer.Exit(code=EXIT_USAGE_ERROR)

    analyzer = LogAnalyzer()
    try:
        result = analyzer.analyze_file(file)
    except Exception as err:
        err_console.print(f"[bold red]Log Analyzer Execution Error:[/bold red] {err}")
        raise typer.Exit(code=EXIT_EXECUTION_ERROR) from err

    _emit_report_and_exit(
        result=result,
        format=format,
        output=output,
        fail_threshold=fail_threshold,
        announce_saved=False,
    )


@baseline_app.command(name="create")
def baseline_create_command(
    target: Annotated[
        Path,
        typer.Argument(
            help="Path to repository or project directory to baseline.",
            exists=False,
        ),
    ] = Path("."),
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            "-o",
            help="Destination path for baseline file (defaults to target/.caulk-baseline.json).",
        ),
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option(
            "--config",
            "-c",
            help="Path to .caulk.toml configuration file.",
        ),
    ] = None,
    no_config: Annotated[
        bool,
        typer.Option(
            "--no-config",
            help="Ignore repository .caulk.toml and use built-in defaults.",
        ),
    ] = False,
    check_vulns: Annotated[
        bool,
        typer.Option(
            "--check-vulns",
            help="Enable outbound network query to OSV database for dependency vulnerabilities.",
        ),
    ] = False,
    offline: Annotated[
        bool,
        typer.Option(
            "--offline",
            help="Force strictly offline scan (overrides any configuration enabling network).",
        ),
    ] = False,
    exclude: Annotated[
        list[str] | None,
        typer.Option(
            "--exclude",
            "-e",
            help="Additional glob patterns or directory names to exclude.",
        ),
    ] = None,
    category: Annotated[
        list[str] | None,
        typer.Option(
            "--category",
            "-C",
            help="Filter scan rules by category (SECRET, CONFIGURATION, DEPENDENCY, SAST).",
        ),
    ] = None,
    disable: Annotated[
        list[str] | None,
        typer.Option(
            "--disable",
            "-d",
            help="Rule IDs to disable for this scan (e.g. SAST001).",
        ),
    ] = None,
) -> None:
    """Scan a repository and write a salted HMAC-SHA256 baseline file."""
    target_resolved = target.resolve()
    if not target_resolved.exists():
        err_console.print(f"[bold red]Error:[/bold red] Target path does not exist: {target}")
        raise typer.Exit(code=EXIT_USAGE_ERROR)
    if not target_resolved.is_dir():
        err_console.print(f"[bold red]Error:[/bold red] Target path is not a directory: {target}")
        raise typer.Exit(code=EXIT_USAGE_ERROR)

    try:
        if config is not None:
            caulk_config = CaulkConfig.load(config_path=config, base_dir=target_resolved)
        elif no_config:
            caulk_config = CaulkConfig(exclude_patterns=list(DEFAULT_EXCLUDED_PATTERNS))
        else:
            caulk_config = CaulkConfig.load(config_path=None, base_dir=target_resolved)
    except Exception as err:
        err_console.print(f"[bold red]Configuration Error:[/bold red] {err}")
        raise typer.Exit(code=EXIT_USAGE_ERROR) from err

    if check_vulns and not offline:
        caulk_config.enable_advisories = True
    elif offline:
        caulk_config.enable_advisories = False

    if exclude:
        caulk_config.exclude_patterns.extend(exclude)

    if disable:
        caulk_config.disabled_rules.update(d.strip().upper() for d in disable if d.strip())

    cat_filter: list[FindingCategory] | None = None
    if category:
        cat_filter = []
        for cat_str in category:
            try:
                cat_filter.append(FindingCategory.from_string(cat_str))
            except ValueError as err:
                err_console.print(f"[bold red]Error:[/bold red] {err}")
                raise typer.Exit(code=EXIT_USAGE_ERROR) from err

    out_path = output.resolve() if output is not None else (target_resolved / BASELINE_FILENAME)
    existing_salt: str | None = None
    if out_path.exists():
        try:
            existing_baseline = load_baseline(out_path)
            existing_salt = existing_baseline.salt
        except BaselineError as err:
            err_console.print(
                f"[bold red]Baseline Error:[/bold red] Existing baseline at '{out_path}' is invalid: {err}"
            )
            raise typer.Exit(code=EXIT_USAGE_ERROR) from err

    try:
        scanner = CaulkScanner(
            config=caulk_config,
            categories=cat_filter,
        )
        result = scanner.scan(target_resolved)
    except Exception as err:
        err_console.print(f"[bold red]Scanner Execution Error:[/bold red] {err}")
        raise typer.Exit(code=EXIT_EXECUTION_ERROR) from err

    if not result.summary.is_complete or result.errors:
        err_console.print(
            "[bold red]Error:[/bold red] Refusing to create baseline from an incomplete scan. "
            "Resolve coverage gaps or errors before creating a baseline."
        )
        for err_msg in result.errors:
            err_console.print(f"  [red]! {err_msg}[/red]")
        raise typer.Exit(code=EXIT_EXECUTION_ERROR)

    baseline_file = BaselineFile.from_findings(
        result.findings,
        caulk_version=__version__,
        salt=existing_salt,
    )
    try:
        save_baseline(baseline_file, out_path)
    except OSError as err:
        err_console.print(f"[bold red]Error writing baseline file:[/bold red] {err}")
        raise typer.Exit(code=EXIT_EXECUTION_ERROR) from err

    console.print(
        f"[green]Baseline created:[/green] {out_path} ({len(baseline_file.entries)} entry/entries)"
    )
    raise typer.Exit(code=EXIT_SUCCESS_CLEAN)


if __name__ == "__main__":
    app()
