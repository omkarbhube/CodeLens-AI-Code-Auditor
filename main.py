"""
main.py
-------
Module 6: Multi-Language Command-Line Interface (CLI) using `Typer` and `Rich`.
Orchestrates Modules 2 -> 3 -> 4 -> 5 into a fast, developer-friendly terminal audit tool.
"""

from pathlib import Path
from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table
import typer

from ai_reviewer import run_ai_review
from context_builder import build_context_package
from gatekeeper import run_gatekeeper
from schemas import ReviewReport
from security_scanner import run_security_scan

app = typer.Typer(
    name="codelens",
    help="CodeLens — Multi-Language Hybrid Neuro-Symbolic AI Code Auditor.",
    add_completion=False,
)
console = Console()

SEVERITY_STYLES = {
    "Critical": "bold red",
    "Warning": "bold yellow",
    "Info": "bold cyan",
}


def _render_report(report: ReviewReport, target_label: str, highlight_lang: str = "python") -> None:
    """Renders a ReviewReport in Rich terminal tables and panels."""
    score = report.overall_health_score
    score_color = "green" if score >= 8 else ("yellow" if score >= 5 else "red")

    console.print()
    console.print(
        Panel(
            f"[bold]Target File:[/bold] {target_label}  ([dim]{highlight_lang}[/dim])\n"
            f"[bold]Health Score:[/bold] [{score_color}]{score} / 10[/{score_color}]\n\n"
            f"[bold]Architecture Summary:[/bold]\n{report.architecture_summary}",
            title="[bold blue]CodeLens — Audit Report[/bold blue]",
            border_style="blue",
        )
    )

    if not report.issues:
        console.print("[bold green]No issues detected! Code looks clean and well-structured.[/bold green]\n")
        return

    table = Table(title="Detected Issues", show_lines=True, header_style="bold magenta")
    table.add_column("Line", justify="right", width=6)
    table.add_column("Severity", width=10)
    table.add_column("Category", width=13)
    table.add_column("Finding & Explanation", ratio=2)
    table.add_column("Suggested Fix", ratio=2)

    for issue in report.issues:
        sev_style = SEVERITY_STYLES.get(issue.severity, "white")
        line_str = str(issue.line_number) if issue.line_number > 0 else "File"
        finding_text = f"[bold]{issue.title}[/bold]\n{issue.explanation}"
        fix_renderable = Syntax(issue.suggested_fix, highlight_lang, theme="monokai", word_wrap=True)

        table.add_row(
            line_str,
            f"[{sev_style}]{issue.severity}[/{sev_style}]",
            issue.category,
            finding_text,
            fix_renderable,
        )

    console.print(table)
    console.print()


@app.command("check")
def check_file(
    file_path: Path = typer.Argument(..., exists=True, readable=True, help="Path to the source file to audit."),
    project_dir: Path | None = typer.Option(
        None,
        "--project-dir",
        "-p",
        help="Root directory of the project for dependency graph analysis (defaults to file's parent folder).",
    ),
    model: str = typer.Option(
        "gemini-3.5-flash-lite",
        "--model",
        "-m",
        help="Gemini model to use for architectural reasoning.",
    ),
    json_output: bool = typer.Option(
        False,
        "--json",
        help="Print raw Pydantic JSON output instead of formatted terminal tables.",
    ),
) -> None:
    """Run the 4-stage hybrid neuro-symbolic audit on a target source file."""
    target = file_path.resolve()
    root = project_dir.resolve() if project_dir else target.parent

    try:
        if not json_output:
            console.print(f"[dim][1/4] Running AST Gatekeeper on {target.name}...[/dim]")
        gk_result = run_gatekeeper(target)
        lang_spec = gk_result.language_spec

        if not gk_result.is_valid and gk_result.early_report is not None:
            if json_output:
                typer.echo(gk_result.early_report.model_dump_json(indent=2))
            else:
                _render_report(gk_result.early_report, target.name, lang_spec.highlight_lang)
            raise typer.Exit(code=1)

        if not json_output:
            console.print(f"[dim][2/4] Building NetworkX dependency graph across {root.name}/...[/dim]")
        context_pkg, _ = build_context_package(target, root)

        if not json_output:
            console.print(f"[dim][3/4] Running static security scan ({lang_spec.display_name})...[/dim]")
        security_alerts = run_security_scan(target)

        if not json_output:
            console.print(f"[dim][4/4] Consulting Gemini Architect ({model})...[/dim]")
        report = run_ai_review(
            numbered_code=gk_result.numbered_code,
            context_pkg=context_pkg,
            complexity_hints=gk_result.complexity_hints,
            security_alerts=security_alerts,
            model_name=model,
            language_name=lang_spec.display_name,
        )

        if json_output:
            typer.echo(report.model_dump_json(indent=2))
        else:
            _render_report(report, context_pkg.target_file, lang_spec.highlight_lang)

    except typer.Exit:
        raise
    except Exception as exc:
        console.print(f"[bold red]Audit Error:[/bold red] {exc}")
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()