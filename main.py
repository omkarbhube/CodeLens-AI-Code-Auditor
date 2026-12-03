"""
main.py
-------
Module 6: CLI Orchestrator & Terminal Dashboard Renderer using `Typer` + `Rich`.
Sequentially runs Modules 2 -> 3 -> 4 -> 5 with animated progress spinners,
halting immediately on syntax errors, and renders a color-coded audit dashboard.
"""

from pathlib import Path
from typing import Optional
import typer
from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text

from ai_reviewer import run_ai_review
from context_builder import build_context_package
from gatekeeper import run_gatekeeper
from schemas import ContextPackage, ReviewReport
from security_scanner import run_security_scan

app = typer.Typer(
    name="ai-code-guardian",
    help="AI Code Guardian — Hybrid Static-Analysis + AI Python Code Reviewer",
    add_completion=False,
)
console = Console()


@app.callback()
def main_callback() -> None:
    """AI Code Guardian CLI entrypoint."""


SEVERITY_STYLES = {
    "Critical": "bold white on red",
    "Warning": "bold black on yellow",
    "Info": "bold white on blue",
}


def _score_color(score: int) -> str:
    """Returns a Rich color name based on the 1-10 health score."""
    if score >= 8:
        return "green"
    if score >= 5:
        return "yellow"
    return "red"


def _render_dashboard(
    target_path: Path,
    report: ReviewReport,
    context_pkg: ContextPackage | None = None,
) -> None:
    """Renders the complete terminal audit dashboard using Rich components."""
    console.print()

    # 1. Health Score & Architecture Summary Panel
    color = _score_color(report.overall_health_score)
    header_text = Text()
    header_text.append("Target File: ", style="bold")
    header_text.append(f"{target_path}\n")
    header_text.append("Health Score: ", style="bold")
    header_text.append(f"{report.overall_health_score}/10\n\n", style=f"bold {color}")
    header_text.append("Architecture Summary:\n", style="bold underline")
    header_text.append(report.architecture_summary)

    console.print(
        Panel(
            header_text,
            title="[bold cyan]AI Code Guardian — Audit Report[/bold cyan]",
            border_style=color,
            padding=(1, 2),
        )
    )

    # 2. Cross-File Dependency Context Panel (skipped if Gatekeeper halted early)
    if context_pkg is not None:
        neighbors = ", ".join(context_pkg.imported_neighbors) or "None"
        callers = ", ".join(context_pkg.blast_radius_callers) or "None"
        cycles = (
            "; ".join(" -> ".join(c) for c in context_pkg.circular_dependencies)
            if context_pkg.circular_dependencies
            else "None detected"
        )
        cycle_style = "bold red" if context_pkg.circular_dependencies else "green"

        graph_info = Text()
        graph_info.append("Imported Neighbors: ", style="bold")
        graph_info.append(f"{neighbors}\n")
        graph_info.append("Blast-Radius Callers: ", style="bold")
        graph_info.append(f"{callers}\n")
        graph_info.append("Circular Imports: ", style="bold")
        graph_info.append(cycles, style=cycle_style)

        console.print(
            Panel(
                graph_info,
                title="[bold magenta]Cross-File Dependency Context[/bold magenta]",
                border_style="magenta",
                padding=(0, 2),
            )
        )

    # 3. Issues Table
    if not report.issues:
        console.print(
            Panel(
                "[bold green]No issues detected! Your code looks clean, secure, and well-structured.[/bold green]",
                border_style="green",
            )
        )
        return

    table = Table(
        title=f"Detected Issues ({len(report.issues)})",
        show_header=True,
        header_style="bold cyan",
        show_lines=True,
        expand=True,
    )
    table.add_column("Line", justify="right", width=6, style="bold")
    table.add_column("Severity", justify="center", width=11)
    table.add_column("Category", justify="center", width=13)
    table.add_column("Issue & Explanation", ratio=1)

    for issue in report.issues:
        badge_style = SEVERITY_STYLES.get(issue.severity, "bold")
        severity_badge = Text(f" {issue.severity.upper()} ", style=badge_style)

        details = Text()
        details.append(f"{issue.title}\n", style="bold white")
        details.append(issue.explanation, style="dim")

        line_str = str(issue.line_number) if issue.line_number > 0 else "File"
        table.add_row(line_str, severity_badge, issue.category, details)

    console.print(table)

    # 4. Recommended Fixes Section
    console.print("\n[bold cyan]Recommended Fixes:[/bold cyan]")
    for idx, issue in enumerate(report.issues, start=1):
        line_label = f"Line {issue.line_number}" if issue.line_number > 0 else "File-level"
        console.print(f"\n[bold]{idx}. [{issue.severity}] {issue.title} ({line_label})[/bold]")
        console.print(
            Panel(
                Syntax(issue.suggested_fix, "python", theme="monokai", word_wrap=True),
                border_style="dim",
                padding=(0, 1),
            )
        )


@app.command("check")
def check_file(
    target_file: Path = typer.Argument(..., help="Path to the target Python (.py) file to audit."),
    project_dir: Optional[Path] = typer.Option(
        None,
        "--project-dir",
        "-p",
        help="Root directory of the project for dependency graph analysis (defaults to target file's parent folder).",
    ),
    model: str = typer.Option(
        "gemini-3.5-flash-lite",
        "--model",
        "-m",
        help="Gemini model ID to use for architectural and cross-file reasoning.",
    ),
) -> None:
    """Run the hybrid static-analysis + AI code audit on a Python file."""
    if not target_file.exists() or not target_file.is_file():
        console.print(f"[bold red]Error:[/bold red] File not found: {target_file}")
        raise typer.Exit(code=1)

    if target_file.suffix != ".py":
        console.print("[bold red]Error:[/bold red] AI Code Guardian only supports Python (.py) files.")
        raise typer.Exit(code=1)

    resolved_target = target_file.resolve()
    resolved_project = project_dir.resolve() if project_dir else resolved_target.parent

    # Stage 1: Gatekeeper (AST Syntax & Complexity)
    with console.status("[bold cyan][1/4] Running Gatekeeper AST check...[/bold cyan]"):
        gk_result = run_gatekeeper(resolved_target)

    if not gk_result.is_valid and gk_result.early_report is not None:
        console.print("[bold red]Gatekeeper halted pipeline due to a syntax error.[/bold red]")
        _render_dashboard(target_file, gk_result.early_report, context_pkg=None)
        raise typer.Exit(code=1)

    # Stage 2: Context Builder (NetworkX Dependency Graph)
    with console.status("[bold cyan][2/4] Mapping cross-file dependency graph...[/bold cyan]"):
        context_pkg, _ = build_context_package(resolved_target, resolved_project)

    # Stage 3: Security Scanner (Bandit)
    with console.status("[bold cyan][3/4] Running Bandit static security scan...[/bold cyan]"):
        security_alerts = run_security_scan(resolved_target)

    # Stage 4: AI Reviewer (Single Pre-Packed Prompt -> Gemini)
    with console.status(f"[bold cyan][4/4] Consulting Gemini Architect ({model})...[/bold cyan]"):
        try:
            report = run_ai_review(
                numbered_code=gk_result.numbered_code,
                context_pkg=context_pkg,
                complexity_hints=gk_result.complexity_hints,
                security_alerts=security_alerts,
                model_name=model,
            )
        except Exception as exc:
            console.print(f"[bold red]AI Review failed:[/bold red] {exc}")
            raise typer.Exit(code=1)

    # Render Final Terminal Dashboard
    _render_dashboard(target_file, report, context_pkg=context_pkg)


if __name__ == "__main__":
    app()