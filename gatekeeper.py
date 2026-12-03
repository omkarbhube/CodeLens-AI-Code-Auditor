"""
gatekeeper.py
-------------
Module 2: Offline Syntax & Structural Complexity Filter using Python's `ast`.
Fast-fails on syntax errors (halting the pipeline before graph/AI calls) and
collects basic AST complexity hints for valid Python files.
"""

import ast
from dataclasses import dataclass
from pathlib import Path
from schemas import CodeIssue, ReviewReport


@dataclass
class GatekeeperResult:
    """Internal container passed from gatekeeper.py to downstream modules."""

    is_valid: bool
    numbered_code: str
    raw_code: str
    complexity_hints: list[str]
    early_report: ReviewReport | None = None


def _add_line_numbers(source_code: str) -> str:
    """Prefixes each line with its 1-based line number for clear AI and CLI referencing."""
    lines = source_code.splitlines()
    return "\n".join(f"{idx:4d} | {line}" for idx, line in enumerate(lines, start=1))


def _calculate_max_nesting(node: ast.AST, current_depth: int = 0) -> int:
    """Recursively computes the maximum nesting depth of control-flow blocks inside a node."""
    nesting_types = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With, ast.AsyncWith)
    max_depth = current_depth

    for child in ast.iter_child_nodes(node):
        next_depth = current_depth + 1 if isinstance(child, nesting_types) else current_depth
        child_max = _calculate_max_nesting(child, next_depth)
        if child_max > max_depth:
            max_depth = child_max

    return max_depth


def _analyze_complexity(tree: ast.AST, max_lines: int = 50, max_nesting: int = 3) -> list[str]:
    """Walks a valid AST to flag long functions and deeply nested logic."""
    hints: list[str] = []

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start_line = node.lineno
            end_line = getattr(node, "end_lineno", start_line)
            func_length = end_line - start_line + 1

            if func_length > max_lines:
                hints.append(
                    f"Line {start_line}: Function '{node.name}' is {func_length} lines long "
                    f"(exceeds recommended {max_lines}-line limit; consider decomposing)."
                )

            depth = _calculate_max_nesting(node)
            if depth > max_nesting:
                hints.append(
                    f"Line {start_line}: Function '{node.name}' has a control-flow nesting depth of {depth} "
                    f"(exceeds {max_nesting}; consider guard clauses or helper functions)."
                )

    return hints


def run_gatekeeper(file_path: str | Path) -> GatekeeperResult:
    """
    Validates syntax and extracts complexity hints for a target Python file.

    If a SyntaxError is detected, returns `is_valid=False` along with a populated
    `early_report` so the orchestrator halts immediately.
    """
    path = Path(file_path)
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Target file not found: {path}")

    raw_code = path.read_text(encoding="utf-8")
    numbered_code = _add_line_numbers(raw_code)

    # Step 1: Deterministic Syntax Check
    try:
        tree = ast.parse(raw_code, filename=str(path))
    except SyntaxError as err:
        line_no = err.lineno or 0
        col_offset = err.offset or 0
        error_msg = err.msg or "Invalid Python syntax"

        syntax_issue = CodeIssue(
            line_number=line_no,
            category="Syntax",
            severity="Critical",
            title=f"SyntaxError: {error_msg}",
            explanation=(
                f"Python's AST parser failed at line {line_no}, column {col_offset}: {error_msg}. "
                "Downstream dependency analysis and AI review were halted until syntax is fixed."
            ),
            suggested_fix=f"Inspect line {line_no} near column {col_offset} for missing colons, brackets, or indentation errors.",
        )

        early_report = ReviewReport(
            overall_health_score=1,
            architecture_summary="Pipeline halted at Gatekeeper stage due to a fatal Python syntax error.",
            issues=[syntax_issue],
        )

        return GatekeeperResult(
            is_valid=False,
            numbered_code=numbered_code,
            raw_code=raw_code,
            complexity_hints=[],
            early_report=early_report,
        )

    # Step 2: Structural Complexity Hints (only runs if syntax is valid)
    complexity_hints = _analyze_complexity(tree)

    return GatekeeperResult(
        is_valid=True,
        numbered_code=numbered_code,
        raw_code=raw_code,
        complexity_hints=complexity_hints,
        early_report=None,
    )