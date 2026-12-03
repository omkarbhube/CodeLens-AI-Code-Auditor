"""
ai_reviewer.py
--------------
Module 5: Pre-Packed Prompt Assembler & LLM Engine using `google-genai` + `Pydantic`.
Combines AST complexity hints, NetworkX cross-file context, Bandit security alerts,
and the line-numbered target file into a single structured Gemini API call with
automatic retry & fallback resilience.
"""

import os
import time
from dotenv import load_dotenv
from google import genai
from google.genai import errors, types
from schemas import CodeIssue, ContextPackage, ReviewReport
from security_scanner import SecurityAlert

load_dotenv()

SEVERITY_ORDER = {"Critical": 0, "Warning": 1, "Info": 2}
FALLBACK_MODELS = ["gemini-3.5-flash-lite", "gemini-2.5-pro"]


def build_prepacked_prompt(
    numbered_code: str,
    context_pkg: ContextPackage,
    complexity_hints: list[str],
    security_alerts: list[SecurityAlert],
) -> str:
    """
    Assembles all local static-analysis clues and graph context into a single,
    4-section pre-packed prompt for the Gemini API.
    """
    # Section 1: System Instructions
    system_section = """[SYSTEM INSTRUCTIONS]
You are a Senior Python Security & Software Architect conducting a rigorous code review.
Your task is to analyze the target Python file using the cross-file dependency context and static analysis clues provided below.

Follow these strict rules:
1. Verify Static Security Clues: Review every Bandit alert listed in [STATIC SCAN CLUES]. If an alert is a genuine vulnerability, include it with an accurate severity and concrete fix. If it is a false positive (e.g., a harmless test string), discard it.
2. Trace Cross-File Data Flows: Inspect [GRAPH CONTEXT] to trace how data flows from the target file into imported neighbor functions (such as unsanitized inputs passed to SQL queries or external calls) and evaluate blast-radius risks for callers.
3. Spot Architectural, SOLID & Logic Flaws: Identify tight coupling, circular dependencies, missing error handling, race conditions, or violations of clean Python design.
4. Line Accuracy: Reference the exact 1-based line numbers shown in [TARGET FILE CODE]. Use line 0 only for file-wide architectural issues.
5. Scoring Rubric: Assign `overall_health_score` from 1 (severe security/logic flaws) to 10 (clean, secure, production-ready)."""

    # Section 2: Graph Context
    neighbors_str = ", ".join(context_pkg.imported_neighbors) or "None"
    callers_str = ", ".join(context_pkg.blast_radius_callers) or "None"
    cycles_str = (
        "\n".join(" -> ".join(cycle) for cycle in context_pkg.circular_dependencies)
        if context_pkg.circular_dependencies
        else "None detected"
    )

    if context_pkg.extracted_definitions:
        defs_blocks = [
            f"--- {symbol_key} ---\n{code}"
            for symbol_key, code in context_pkg.extracted_definitions.items()
        ]
        definitions_str = "\n\n".join(defs_blocks)
    else:
        definitions_str = "No external neighbor functions/classes called."

    graph_section = f"""[GRAPH CONTEXT]
Target File: {context_pkg.target_file}
Imported Neighbor Files: {neighbors_str}
Blast-Radius Callers (files importing target): {callers_str}
Circular Dependencies Involving Target:
{cycles_str}

Extracted Neighbor Definitions Called by Target:
{definitions_str}"""

    # Section 3: Static Scan Clues
    hints_str = (
        "\n".join(f"- {hint}" for hint in complexity_hints)
        if complexity_hints
        else "- None"
    )

    if security_alerts:
        alerts_str = "\n".join(
            f"- [{a.rule_id} | Severity: {a.severity} | Confidence: {a.confidence}] "
            f"Line {a.line_number}: {a.description} | Snippet: `{a.code_snippet}`"
            for a in security_alerts
        )
    else:
        alerts_str = "- None"

    static_section = f"""[STATIC SCAN CLUES]
AST Structural Complexity Hints:
{hints_str}

Bandit Static Security Alerts:
{alerts_str}"""

    # Section 4: Target File Code
    code_section = f"""[TARGET FILE CODE]
{numbered_code}"""

    return f"{system_section}\n\n{graph_section}\n\n{static_section}\n\n{code_section}"


def _deduplicate_and_sort_issues(issues: list[CodeIssue]) -> list[CodeIssue]:
    """Removes duplicate issues on the same line/category and sorts by severity."""
    seen: set[tuple[int, str, str]] = set()
    unique_issues: list[CodeIssue] = []

    for issue in issues:
        key = (issue.line_number, issue.category, issue.title.strip().lower())
        if key not in seen:
            seen.add(key)
            unique_issues.append(issue)

    return sorted(unique_issues, key=lambda x: (SEVERITY_ORDER.get(x.severity, 99), x.line_number))


def run_ai_review(
    numbered_code: str,
    context_pkg: ContextPackage,
    complexity_hints: list[str],
    security_alerts: list[SecurityAlert],
    model_name: str = "gemini-3.5-flash-lite",
) -> ReviewReport:
    """
    Sends the single pre-packed prompt to Gemini with strict Pydantic structured output
    enforcement (`response_schema=ReviewReport`), retrying transient 503/429 spikes
    and falling back to an alternate model if needed.
    """
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        raise EnvironmentError(
            "GEMINI_API_KEY not found. Please add it to your .env file in the project root."
        )

    prompt = build_prepacked_prompt(
        numbered_code=numbered_code,
        context_pkg=context_pkg,
        complexity_hints=complexity_hints,
        security_alerts=security_alerts,
    )

    client = genai.Client(api_key=api_key)
    candidates = [model_name] + [m for m in FALLBACK_MODELS if m != model_name]
    last_error: Exception | None = None

    for candidate in candidates:
        for attempt in range(2):
            try:
                response = client.models.generate_content(
                    model=candidate,
                    contents=prompt,
                    config=types.GenerateContentConfig(
                        response_mime_type="application/json",
                        response_schema=ReviewReport,
                        temperature=0.2,
                    ),
                )

                if response.parsed is not None and isinstance(response.parsed, ReviewReport):
                    report = response.parsed
                elif response.text:
                    report = ReviewReport.model_validate_json(response.text)
                else:
                    raise RuntimeError("Gemini API returned an empty response.")

                report.issues = _deduplicate_and_sort_issues(report.issues)
                return report

            except errors.APIError as exc:
                last_error = exc
                # Retry on transient overload (503) or rate-limit (429)
                if exc.code in {429, 503}:
                    time.sleep(1.5 * (attempt + 1))
                    continue
                raise

    raise RuntimeError(f"All Gemini models are temporarily overloaded: {last_error}")