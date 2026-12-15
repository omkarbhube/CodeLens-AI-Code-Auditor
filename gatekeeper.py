"""
gatekeeper.py
-------------
Module 2: Multi-Language AST Gatekeeper.
- Uses Python's built-in `ast` module for `.py` files (zero overhead, exact SyntaxError lines).
- Uses pre-compiled standalone `tree-sitter` grammar wheels via `load_treesitter_language`
  for JS, TS, Java, C, and C++ with zero network calls, plus a guaranteed offline
  brace/delimiter fallback if a grammar package is missing.
"""

import ast
from dataclasses import dataclass, field
from pathlib import Path
import re
from language_registry import LanguageSpec, get_language_spec, load_treesitter_language
from schemas import CodeIssue, ReviewReport

MAX_FUNCTION_LINES = 50
MAX_NESTING_DEPTH = 3


@dataclass
class GatekeeperResult:
    is_valid: bool
    numbered_code: str
    language_spec: LanguageSpec
    complexity_hints: list[str] = field(default_factory=list)
    early_report: ReviewReport | None = None


def _format_numbered_code(source: str) -> str:
    """Prefixes every line of source code with a 1-based line number."""
    lines = source.splitlines()
    width = max(3, len(str(len(lines))))
    return "\n".join(f"{idx:>{width}} | {line}" for idx, line in enumerate(lines, start=1))


# ==============================================================================
# PYTHON NATIVE AST ANALYZER
# ==============================================================================
def _analyze_python_ast(source: str, spec: LanguageSpec) -> GatekeeperResult:
    numbered_code = _format_numbered_code(source)
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        line_no = exc.lineno or 1
        err_msg = exc.msg or "Invalid Python syntax"
        bad_line = (exc.text or "").strip()

        early_report = ReviewReport(
            overall_health_score=1,
            architecture_summary=(
                f"Gatekeeper halted analysis immediately due to a Python SyntaxError on line {line_no}. "
                "No LLM tokens were spent."
            ),
            issues=[
                CodeIssue(
                    line_number=line_no,
                    severity="Critical",
                    category="Syntax",
                    title=f"Python SyntaxError: {err_msg}",
                    explanation=f"The Python compiler rejected line {line_no}: `{bad_line}` ({err_msg}).",
                    suggested_fix="Fix the syntax error on the indicated line so the module can be parsed.",
                )
            ],
        )
        return GatekeeperResult(
            is_valid=False,
            numbered_code=numbered_code,
            language_spec=spec,
            early_report=early_report,
        )

    hints: list[str] = []
    branch_types = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With, ast.AsyncWith)

    def _max_depth(node: ast.AST, current: int = 0) -> int:
        next_depth = current + 1 if isinstance(node, branch_types) else current
        child_depths = [_max_depth(child, next_depth) for child in ast.iter_child_nodes(node)]
        return max([next_depth] + child_depths)

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = node.lineno
            end = getattr(node, "end_lineno", start)
            length = end - start + 1
            depth = _max_depth(node)

            if length > MAX_FUNCTION_LINES:
                hints.append(
                    f"Function `{node.name}` (lines {start}-{end}) is {length} lines long "
                    f"(exceeds {MAX_FUNCTION_LINES}-line guideline)."
                )
            if depth > MAX_NESTING_DEPTH:
                hints.append(
                    f"Function `{node.name}` (line {start}) has control-flow nesting depth {depth} "
                    f"(exceeds {MAX_NESTING_DEPTH} levels)."
                )

    return GatekeeperResult(
        is_valid=True,
        numbered_code=numbered_code,
        language_spec=spec,
        complexity_hints=hints,
    )


# ==============================================================================
# OFFLINE FALLBACK ANALYZER FOR C-STYLE LANGUAGES (JS, TS, JAVA, C, C++)
# ==============================================================================
def _analyze_offline_c_style(source: str, spec: LanguageSpec, numbered_code: str) -> GatekeeperResult:
    """
    Deterministic offline syntax & complexity check used only if a standalone
    Tree-sitter grammar wheel is not installed.
    """
    pairs = {"(": ")", "{": "}", "[": "]"}
    closing = {")": "(", "}": "{", "]": "["}
    stack: list[tuple[str, int]] = []

    in_single = False
    in_double = False
    in_template = False
    in_block_comment = False

    lines = source.splitlines()
    for line_no, line in enumerate(lines, start=1):
        i = 0
        n = len(line)
        while i < n:
            ch = line[i]
            nxt = line[i + 1] if i + 1 < n else ""

            if in_block_comment:
                if ch == "*" and nxt == "/":
                    in_block_comment = False
                    i += 2
                    continue
                i += 1
                continue

            if not (in_single or in_double or in_template):
                if ch == "/" and nxt == "/":
                    break
                if ch == "/" and nxt == "*":
                    in_block_comment = True
                    i += 2
                    continue

            if ch == "\\" and (in_single or in_double or in_template):
                i += 2
                continue

            if ch == "'" and not (in_double or in_template):
                in_single = not in_single
            elif ch == '"' and not (in_single or in_template):
                in_double = not in_double
            elif ch == "`" and not (in_single or in_double):
                in_template = not in_template
            elif not (in_single or in_double or in_template):
                if ch in pairs:
                    stack.append((ch, line_no))
                elif ch in closing:
                    if not stack or stack[-1][0] != closing[ch]:
                        early_report = ReviewReport(
                            overall_health_score=1,
                            architecture_summary=(
                                f"Gatekeeper halted analysis due to an unmatched `{ch}` in {spec.display_name} "
                                f"on line {line_no}. No LLM tokens were spent."
                            ),
                            issues=[
                                CodeIssue(
                                    line_number=line_no,
                                    severity="Critical",
                                    category="Syntax",
                                    title=f"Unmatched `{ch}` Syntax Error on line {line_no}",
                                    explanation=f"Detected an unexpected closing delimiter `{ch}` on line {line_no}.",
                                    suggested_fix=f"Check bracket/brace matching around line {line_no}.",
                                )
                            ],
                        )
                        return GatekeeperResult(
                            is_valid=False,
                            numbered_code=numbered_code,
                            language_spec=spec,
                            early_report=early_report,
                        )
                    stack.pop()
            i += 1

    if stack:
        unclosed_ch, open_line = stack[-1]
        early_report = ReviewReport(
            overall_health_score=1,
            architecture_summary=(
                f"Gatekeeper halted analysis due to an unclosed `{unclosed_ch}` opened on line {open_line}. "
                "No LLM tokens were spent."
            ),
            issues=[
                CodeIssue(
                    line_number=open_line,
                    severity="Critical",
                    category="Syntax",
                    title=f"Unclosed `{unclosed_ch}` opened on line {open_line}",
                    explanation=f"The delimiter `{unclosed_ch}` opened on line {open_line} was never closed.",
                    suggested_fix=f"Add the matching closing `{pairs[unclosed_ch]}` for line {open_line}.",
                )
            ],
        )
        return GatekeeperResult(
            is_valid=False,
            numbered_code=numbered_code,
            language_spec=spec,
            early_report=early_report,
        )

    hints: list[str] = []
    max_brace_depth = max((line.count("{") for line in lines), default=0)
    if len(lines) > 120:
        hints.append(f"{spec.display_name} module is {len(lines)} lines long; consider splitting responsibilities.")
    if re.search(r"\b(?:if|for|while)\b", source) and max_brace_depth > MAX_NESTING_DEPTH:
        hints.append(f"{spec.display_name} file shows deep block nesting; consider early returns.")

    return GatekeeperResult(
        is_valid=True,
        numbered_code=numbered_code,
        language_spec=spec,
        complexity_hints=hints,
    )


# ==============================================================================
# TREE-SITTER MULTI-LANGUAGE ANALYZER (JS, TS, JAVA, C, C++)
# ==============================================================================
def _extract_ts_func_name(node, source_bytes: bytes) -> str:
    """Extracts a readable function/method name from a Tree-sitter function node."""
    name_node = node.child_by_field_name("name")
    if name_node is not None:
        return source_bytes[name_node.start_byte : name_node.end_byte].decode("utf-8", errors="replace")
    return f"<anonymous@{node.start_point[0] + 1}>"


def _analyze_treesitter(source: str, spec: LanguageSpec) -> GatekeeperResult:
    numbered_code = _format_numbered_code(source)
    try:
        from tree_sitter import Parser

        language = load_treesitter_language(spec.treesitter_name)
        parser = Parser(language)
    except Exception:
        return _analyze_offline_c_style(source, spec, numbered_code)

    source_bytes = source.encode("utf-8")
    tree = parser.parse(source_bytes)
    root = tree.root_node

    if root.has_error:
        error_nodes = []
        stack = [root]
        while stack:
            curr = stack.pop()
            if curr.type == "ERROR" or curr.is_missing:
                error_nodes.append(curr)
            stack.extend(reversed(curr.children))

        first_err = error_nodes[0] if error_nodes else root
        line_no = first_err.start_point[0] + 1
        lines = source.splitlines()
        bad_line = lines[line_no - 1].strip() if 1 <= line_no <= len(lines) else ""

        early_report = ReviewReport(
            overall_health_score=1,
            architecture_summary=(
                f"Gatekeeper halted analysis due to a {spec.display_name} syntax error near line {line_no}. "
                "No LLM tokens were spent."
            ),
            issues=[
                CodeIssue(
                    line_number=line_no,
                    severity="Critical",
                    category="Syntax",
                    title=f"{spec.display_name} Syntax Error near line {line_no}",
                    explanation=(
                        f"Tree-sitter detected an unparseable token or missing delimiter near line {line_no}: "
                        f"`{bad_line}`."
                    ),
                    suggested_fix=f"Fix the {spec.display_name} syntax error near line {line_no} and re-run the audit.",
                )
            ],
        )
        return GatekeeperResult(
            is_valid=False,
            numbered_code=numbered_code,
            language_spec=spec,
            early_report=early_report,
        )

    hints: list[str] = []

    def _max_ts_depth(node, current: int = 0) -> int:
        next_depth = current + 1 if node.type in spec.branch_nodes else current
        if not node.children:
            return next_depth
        return max(_max_ts_depth(child, next_depth) for child in node.children)

    stack = [root]
    while stack:
        curr = stack.pop()
        if curr.type in spec.function_nodes:
            start_line = curr.start_point[0] + 1
            end_line = curr.end_point[0] + 1
            length = end_line - start_line + 1
            depth = _max_ts_depth(curr)
            func_name = _extract_ts_func_name(curr, source_bytes)

            if length > MAX_FUNCTION_LINES:
                hints.append(
                    f"{spec.display_name} function `{func_name}` (lines {start_line}-{end_line}) is {length} lines long "
                    f"(exceeds {MAX_FUNCTION_LINES}-line guideline)."
                )
            if depth > MAX_NESTING_DEPTH:
                hints.append(
                    f"{spec.display_name} function `{func_name}` (line {start_line}) has control-flow nesting depth {depth} "
                    f"(exceeds {MAX_NESTING_DEPTH} levels)."
                )
        stack.extend(reversed(curr.children))

    return GatekeeperResult(
        is_valid=True,
        numbered_code=numbered_code,
        language_spec=spec,
        complexity_hints=hints,
    )


def run_gatekeeper(file_path: str | Path) -> GatekeeperResult:
    """Entry point for Stage 1 syntax validation and complexity profiling across supported languages."""
    path = Path(file_path)
    spec = get_language_spec(path)
    source = path.read_text(encoding="utf-8")

    if spec.key == "python":
        return _analyze_python_ast(source, spec)
    return _analyze_treesitter(source, spec)