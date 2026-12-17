"""PDF security report generation and automatic terminal-overflow trigger logic."""

from __future__ import annotations

import shutil
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

from caulk.models import ScanResult, Severity
from caulk.reporting.terminal import group_findings_for_display

_AUTO_PDF_THRESHOLD_MULTIPLIER = 2.0


class PdfDependencyError(RuntimeError):
    """Raised when optional PDF generation dependency (fpdf2) is not installed."""


def _safe_pdf_text(text: str, *, max_unbroken_token: int = 95) -> str:
    """Normalize text for FPDF core Latin-1 fonts and break ultra-long unbroken tokens."""
    replacements = {
        "\u2014": "--",
        "\u2013": "-",
        "\u2022": "*",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2192": "->",
        "\u2705": "[PASS]",
        "\u26a0": "[WARN]",
    }
    cleaned = text
    for src, dst in replacements.items():
        cleaned = cleaned.replace(src, dst)
    cleaned = cleaned.encode("latin-1", errors="replace").decode("latin-1")

    # Break ultra-long unbroken strings (>95 chars) across lines so multi_cell never overflows
    # while leaving normal URLs completely intact without mid-URL spaces.
    out_lines: list[str] = []
    for line in cleaned.splitlines() or [""]:
        words = line.split(" ")
        wrapped_words: list[str] = []
        for word in words:
            if len(word) <= max_unbroken_token:
                wrapped_words.append(word)
            else:
                chunks = [
                    word[i : i + max_unbroken_token]
                    for i in range(0, len(word), max_unbroken_token)
                ]
                wrapped_words.append("\n  ".join(chunks))
        out_lines.append(" ".join(wrapped_words))
    return "\n".join(out_lines)


def estimate_terminal_lines(
    result: ScanResult,
    *,
    verbose: bool = False,
    limit: int | None = None,
    min_severity: Severity | None = None,
    summary_only: bool = False,
) -> int:
    """Estimate terminal line count required to display the full report."""
    if summary_only:
        unique_rules = len({f.rule_id for f in result.findings})
        return 18 + unique_rules + len(result.summary.checks_not_performed)

    findings = result.findings
    if min_severity is not None:
        findings = [f for f in findings if f.severity >= min_severity]

    base_lines = 18 + len(result.summary.checks_not_performed) + len(result.errors)
    if not findings:
        return base_lines + 6

    if verbose:
        shown = findings[:limit] if limit is not None else findings
        total = base_lines
        for f in shown:
            total += 12 + len(f.evidence.splitlines()) + len(f.remediation.splitlines())
        return total

    groups = group_findings_for_display(findings)
    shown_groups = groups[:limit] if limit is not None else groups
    total = base_lines
    for grp in shown_groups:
        f = grp.representative
        loc_lines = min(len(grp.locations), 6)
        total += 11 + loc_lines + len(f.evidence.splitlines()) + len(f.remediation.splitlines())
    return total


def should_auto_generate_pdf(
    result: ScanResult,
    *,
    output_format: str,
    no_pdf: bool = False,
    explicit_pdf: Path | None = None,
    is_tty: bool | None = None,
    terminal_height: int | None = None,
    threshold_multiplier: float = _AUTO_PDF_THRESHOLD_MULTIPLIER,
    verbose: bool = False,
    limit: int | None = None,
    min_severity: Severity | None = None,
    summary_only: bool = False,
) -> bool:
    """Return True when complete terminal output exceeds ~2x terminal height in a TTY."""
    if output_format.lower() != "text":
        return False
    if no_pdf or summary_only or explicit_pdf is not None:
        return False

    tty = sys.stdout.isatty() if is_tty is None else is_tty
    if not tty:
        return False

    height = terminal_height
    if height is None:
        height = shutil.get_terminal_size(fallback=(80, 24)).lines
    if height <= 0:
        return False

    estimated = estimate_terminal_lines(
        result,
        verbose=verbose,
        limit=limit,
        min_severity=min_severity,
        summary_only=summary_only,
    )
    return estimated > int(height * threshold_multiplier)


def default_pdf_path(now: datetime | None = None) -> Path:
    """Return a deterministic timestamped PDF path in the current working directory."""
    ts = (now or datetime.now()).strftime("%Y%m%d-%H%M%S")
    return Path(f"caulk-report-{ts}.pdf")


def write_pdf_report(result: ScanResult, output_path: Path | str) -> Path:
    """Generate a professionally formatted PDF security report at `output_path`."""
    try:
        from fpdf import FPDF
    except ImportError as err:
        raise PdfDependencyError(
            "PDF generation requires the optional 'fpdf2' package. "
            'Install it with: pip install "caulk-security[pdf]"'
        ) from err

    path = Path(output_path)
    if path.exists() and path.is_dir():
        raise IsADirectoryError(f"PDF output path is a directory: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)

    class _CaulkPDF(FPDF):
        def header(self) -> None:
            self.set_font("Helvetica", "B", 9)
            self.set_text_color(90, 98, 110)
            self.cell(
                0,
                6,
                _safe_pdf_text(f"CAULK v{result.caulk_version}  |  Security Assessment Report"),
                align="L",
            )
            self.ln(7)
            self.set_draw_color(210, 215, 222)
            self.line(12, self.get_y(), 198, self.get_y())
            self.ln(3)

        def footer(self) -> None:
            self.set_y(-14)
            self.set_draw_color(210, 215, 222)
            self.line(12, self.get_y(), 198, self.get_y())
            self.set_font("Helvetica", "", 8)
            self.set_text_color(110, 118, 129)
            self.cell(
                120,
                8,
                _safe_pdf_text(
                    f"Generated {result.scan_timestamp}  |  Mode: {result.summary.scan_mode}"
                ),
                align="L",
            )
            self.cell(0, 8, f"Page {self.page_no()}/{{nb}}", align="R")

    pdf = _CaulkPDF(orientation="P", unit="mm", format="A4")
    pdf.alias_nb_pages()
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.set_margins(12, 16, 12)
    pdf.add_page()

    # Title Banner
    pdf.set_font("Helvetica", "B", 18)
    pdf.set_text_color(17, 24, 39)
    pdf.cell(
        0,
        10,
        _safe_pdf_text(f"Caulk v{result.caulk_version} Security Report"),
        new_x="LMARGIN",
        new_y="NEXT",
    )

    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(75, 85, 99)
    pdf.multi_cell(
        0,
        5.5,
        _safe_pdf_text(
            f"Target: {result.target_path}\n"
            f"Timestamp: {result.scan_timestamp}\n"
            f"Scan Mode: {result.summary.scan_mode}   |   "
            f"Completeness: {'COMPLETE' if result.summary.is_complete else 'INCOMPLETE'}"
        ),
        new_x="LMARGIN",
        new_y="NEXT",
    )
    pdf.ln(3)

    # Executive Summary & Scan Scope
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(17, 24, 39)
    pdf.cell(0, 7, "1. Executive Summary & Scan Statistics", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9.5)
    pdf.set_text_color(31, 41, 55)

    scope = result.summary.scan_scope
    unique_rules = len({f.rule_id for f in result.findings})
    affected_targets = len({f.file_path for f in result.findings})
    stats_lines = [
        f"Total findings: {result.summary.total_findings} "
        f"(across {unique_rules} unique rule(s) and {affected_targets} affected target(s))",
        f"Files / Pages inspected: {scope.get('pages_inspected', result.summary.files_scanned)}   |   "
        f"Duration: {result.summary.duration_seconds}s",
    ]
    if result.summary.scan_mode == "web":
        stats_lines.append(
            f"Requests made: {scope.get('requests_made', 0)}   |   "
            f"Max pages: {scope.get('max_pages', '-')}   |   "
            f"Max depth: {scope.get('max_depth', '-')}   |   "
            f"TLS inspected: {scope.get('tls_inspected', False)}"
        )
    pdf.multi_cell(0, 5, _safe_pdf_text("\n".join(stats_lines)), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2)

    # Severity Breakdown Table
    sev_colors: dict[str, tuple[int, int, int]] = {
        "CRITICAL": (185, 28, 28),
        "HIGH": (194, 65, 12),
        "MEDIUM": (161, 98, 7),
        "LOW": (3, 105, 161),
        "INFO": (75, 85, 99),
    }
    pdf.set_font("Helvetica", "B", 9)
    for sev_name in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        count = result.summary.severity_counts.get(sev_name, 0)
        r, g, b = sev_colors[sev_name]
        pdf.set_fill_color(243, 244, 246)
        pdf.set_text_color(r, g, b)
        pdf.cell(37, 7, f"{sev_name}: {count}", border=1, align="C", fill=True)
    pdf.ln(10)

    # Grouped Findings
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(17, 24, 39)
    pdf.cell(
        0, 7, "2. Findings (Grouped by Severity, Rule ID & Evidence)", new_x="LMARGIN", new_y="NEXT"
    )
    pdf.ln(1)

    if not result.findings:
        pdf.set_font("Helvetica", "", 10)
        pdf.set_text_color(22, 101, 52)
        pdf.multi_cell(
            0,
            5.5,
            "No security issues detected by the active deterministic rules.",
            new_x="LMARGIN",
            new_y="NEXT",
        )
        pdf.ln(2)
    else:
        grouped = group_findings_for_display(result.findings)
        for idx, grp in enumerate(grouped, start=1):
            pdf.set_x(pdf.l_margin)
            f = grp.representative
            r, g, b = sev_colors.get(f.severity.value, (31, 41, 55))

            pdf.set_fill_color(248, 250, 252)
            pdf.set_font("Helvetica", "B", 10)
            pdf.set_text_color(r, g, b)
            occ_suffix = f" [x{grp.occurrences}]" if grp.occurrences > 1 else ""
            header_txt = _safe_pdf_text(
                f"{idx}. [{f.severity.value}] {f.rule_id} - {f.title}{occ_suffix}"
            )
            pdf.multi_cell(0, 6, header_txt, border="LTR", fill=True, new_x="LMARGIN", new_y="NEXT")

            pdf.set_font("Helvetica", "", 9)
            pdf.set_text_color(55, 65, 81)
            meta_parts = [f"Confidence: {f.confidence.value}", f"Category: {f.category.value}"]
            if f.classification:
                meta_parts.append(f"Classification: {f.classification}")
            pdf.multi_cell(
                0,
                5,
                _safe_pdf_text("  |  ".join(meta_parts)),
                border="LR",
                new_x="LMARGIN",
                new_y="NEXT",
            )

            # Affected locations
            loc_header = (
                f"Affected locations ({len(grp.locations)}):"
                if len(grp.locations) > 1
                else "Affected location:"
            )
            loc_body = "\n".join(f"  * {loc}" for loc in grp.locations)
            pdf.set_font("Courier", "", 8.5)
            pdf.multi_cell(
                0,
                4.5,
                _safe_pdf_text(f"{loc_header}\n{loc_body}"),
                border="LR",
                new_x="LMARGIN",
                new_y="NEXT",
            )

            # What, Evidence, Remediation
            pdf.set_font("Helvetica", "", 9)
            pdf.multi_cell(
                0,
                4.8,
                _safe_pdf_text(
                    f"What was found: {f.description}\n"
                    f"Evidence: {f.evidence or '(none)'}\n"
                    f"Remediation: {f.remediation}"
                ),
                border="LBR",
                new_x="LMARGIN",
                new_y="NEXT",
            )
            pdf.ln(3)

    # Limitations & Errors
    if result.summary.checks_not_performed or result.errors:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 12)
        pdf.set_text_color(17, 24, 39)
        pdf.cell(0, 7, "3. Scope Limitations & Diagnostics", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 9)
        pdf.set_text_color(75, 85, 99)
        for note in result.summary.checks_not_performed:
            pdf.multi_cell(0, 4.8, _safe_pdf_text(f"* {note}"), new_x="LMARGIN", new_y="NEXT")
        for err_msg in result.errors:
            pdf.set_text_color(185, 28, 28)
            pdf.multi_cell(0, 4.8, _safe_pdf_text(f"! {err_msg}"), new_x="LMARGIN", new_y="NEXT")

    pdf.output(str(path))
    return path


def render_pdf_terminal_summary(
    result: ScanResult,
    pdf_path: Path,
    console: Any,
) -> None:
    """Render the compact terminal summary after automatic or explicit PDF generation."""
    scope = result.summary.scan_scope
    sev = result.summary.severity_counts
    low_info = sev.get("LOW", 0) + sev.get("INFO", 0)
    status_label = "Scan Complete" if result.summary.is_complete else "Scan Incomplete"

    console.print()
    console.print(
        f"[bold cyan]CAULK v{result.caulk_version}[/bold cyan] — [bold]{status_label}[/bold]"
    )
    console.print()
    console.print(f"Target: [yellow]{result.target_path}[/yellow]")
    if result.summary.scan_mode == "web":
        console.print(
            f"Pages inspected: [bold]{scope.get('pages_inspected', result.summary.files_scanned)}[/bold]"
        )
        console.print(f"Requests made: [bold]{scope.get('requests_made', 0)}[/bold]")
    else:
        console.print(f"Files inspected: [bold]{result.summary.files_scanned}[/bold]")
    console.print(f"Total findings: [bold]{result.summary.total_findings}[/bold]")
    console.print()
    console.print(
        f"Critical: [bold red]{sev.get('CRITICAL', 0)}[/bold red] | "
        f"High: [red]{sev.get('HIGH', 0)}[/red] | "
        f"Medium: [yellow]{sev.get('MEDIUM', 0)}[/yellow] | "
        f"Low/Info: [cyan]{low_info}[/cyan]"
    )
    console.print()
    console.print("[bold green]Full report generated:[/bold green]")
    console.print(f"{pdf_path}")
    console.print()
