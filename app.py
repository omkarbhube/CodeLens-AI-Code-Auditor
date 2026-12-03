"""
app.py
------
Module 7: Optional College Demo Web Frontend using `Streamlit`.
Thin visual wrapper that imports Modules 2 -> 5 directly without altering backend logic,
providing a split-screen editor/auditor and a visual NetworkX dependency graph.
"""

from pathlib import Path
import tempfile
import networkx as nx
import streamlit as st

from ai_reviewer import run_ai_review
from context_builder import IGNORED_DIRS, build_context_package
from gatekeeper import run_gatekeeper
from schemas import CodeIssue, ContextPackage, ReviewReport
from security_scanner import SecurityAlert, run_security_scan

st.set_page_config(
    page_title="AI Code Guardian",
    page_icon="🛡️",
    layout="wide",
)

SEVERITY_BADGES = {
    "Critical": "🔴 CRITICAL",
    "Warning": "🟡 WARNING",
    "Info": "🔵 INFO",
}


def _list_project_py_files(project_dir: Path) -> list[str]:
    """Lists relative paths of all .py files in project_dir excluding ignored folders and temp files."""
    if not project_dir.exists() or not project_dir.is_dir():
        return []
    files: list[str] = []
    for path in project_dir.rglob("*.py"):
        if any(part in IGNORED_DIRS for part in path.parts) or path.name.startswith("_audit_preview_"):
            continue
        files.append(path.relative_to(project_dir).as_posix())
    return sorted(files)


def _graph_to_dot(graph: nx.DiGraph, target_rel: str) -> str:
    """Converts a NetworkX DiGraph into a Graphviz DOT string for clean browser rendering."""
    lines = [
        "digraph DependencyGraph {",
        "  rankdir=LR;",
        '  bgcolor="transparent";',
        '  node [shape=box, style="rounded,filled", fontname="Helvetica", fontsize=11, margin="0.18,0.10"];',
        '  edge [color="#888888", arrowsize=0.8];',
    ]

    neighbors = set(graph.successors(target_rel)) if target_rel in graph else set()
    callers = set(graph.predecessors(target_rel)) if target_rel in graph else set()

    for node in graph.nodes():
        if node.startswith("_audit_preview_"):
            continue
        if node == target_rel:
            fill, font, border = "#1f6feb", "white", "#58a6ff"
        elif node in neighbors:
            fill, font, border = "#238636", "white", "#3fb950"
        elif node in callers:
            fill, font, border = "#9e6a03", "white", "#d29922"
        else:
            fill, font, border = "#21262d", "#c9d1d9", "#30363d"

        lines.append(f'  "{node}" [fillcolor="{fill}", fontcolor="{font}", color="{border}"];')

    for src, dst in graph.edges():
        if src.startswith("_audit_preview_") or dst.startswith("_audit_preview_"):
            continue
        edge_color = "#58a6ff" if (src == target_rel or dst == target_rel) else "#6e7681"
        lines.append(f'  "{src}" -> "{dst}" [color="{edge_color}"];')

    lines.append("}")
    return "\n".join(lines)


def _render_issue_card(issue: CodeIssue) -> None:
    """Renders an expandable card for a single CodeIssue."""
    badge = SEVERITY_BADGES.get(issue.severity, issue.severity)
    line_tag = f"Line {issue.line_number}" if issue.line_number > 0 else "File-level"
    header = f"{badge} | [{issue.category}] {issue.title} ({line_tag})"

    with st.expander(header, expanded=(issue.severity == "Critical")):
        st.markdown(f"**Explanation:** {issue.explanation}")
        st.markdown("**Suggested Fix:**")
        st.code(issue.suggested_fix, language="python")


# --- Header ---
st.title("🛡️ AI Code Guardian")
st.caption("Hybrid Neuro-Symbolic Python Code Reviewer — AST Gatekeeper • NetworkX Graph • Bandit • Gemini")

# --- Sidebar Configuration ---
with st.sidebar:
    st.header("⚙️ Project Settings")
    project_input = st.text_input("Project Root Directory", value="sample_repo")
    model_choice = st.selectbox(
        "Gemini Model",
        options=["gemini-3.5-flash-lite", "gemini-2.5-pro"],
        index=0,
    )
    st.divider()
    st.markdown(
        "**Pipeline Stages:**\n"
        "1. **Gatekeeper (`ast`)**: Syntax fast-fail & complexity\n"
        "2. **Context (`NetworkX`)**: Cross-file imports & cycles\n"
        "3. **Security (`Bandit`)**: Offline vulnerability rules\n"
        "4. **Architect (`Gemini`)**: Single-prompt structured review"
    )

project_path = Path(project_input).resolve()
available_files = _list_project_py_files(project_path)

# --- Split-Screen Layout ---
left_col, right_col = st.columns([1, 1.15], gap="large")

with left_col:
    st.subheader("📄 Target Python Source")

    if not available_files:
        st.warning(f"No `.py` files found in `{project_input}`. Check the directory path in the sidebar.")
        st.stop()

    selected_rel = st.selectbox("Select file to audit", options=available_files)
    target_file_path = project_path / selected_rel
    original_code = target_file_path.read_text(encoding="utf-8")

    edited_code = st.text_area(
        "Code Editor (you can edit live to test fixes or syntax errors)",
        value=original_code,
        height=430,
    )

    run_clicked = st.button("🚀 Run AI Code Guardian Audit", type="primary", use_container_width=True)

with right_col:
    st.subheader("📊 Audit Dashboard")

    if run_clicked:
        tmp_path: Path | None = None
        try:
            is_modified = edited_code.replace("\r\n", "\n") != original_code.replace("\r\n", "\n")

            if is_modified:
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    suffix=".py",
                    prefix="_audit_preview_",
                    dir=project_path,
                    delete=False,
                    encoding="utf-8",
                ) as tmp_file:
                    tmp_file.write(edited_code)
                    tmp_path = Path(tmp_file.name)
                audit_target = tmp_path
            else:
                audit_target = target_file_path

            with st.status("Running Hybrid Analysis Pipeline...", expanded=True) as status:
                st.write("🔍 [1/4] Running Gatekeeper AST syntax & complexity check...")
                gk_result = run_gatekeeper(audit_target)

                if not gk_result.is_valid and gk_result.early_report is not None:
                    status.update(label="Pipeline halted at Gatekeeper (SyntaxError)", state="error")
                    st.session_state["audit_state"] = {
                        "report": gk_result.early_report,
                        "context_pkg": None,
                        "graph": None,
                        "target_rel": selected_rel,
                        "security_alerts": [],
                        "complexity_hints": [],
                    }
                else:
                    st.write("🕸️ [2/4] Building NetworkX dependency graph...")
                    context_pkg, graph = build_context_package(audit_target, project_path)
                    context_pkg.target_file = selected_rel

                    st.write("🛡️ [3/4] Running Bandit offline security scan...")
                    security_alerts = run_security_scan(audit_target)

                    st.write(f"🧠 [4/4] Consulting Gemini Architect ({model_choice})...")
                    report = run_ai_review(
                        numbered_code=gk_result.numbered_code,
                        context_pkg=context_pkg,
                        complexity_hints=gk_result.complexity_hints,
                        security_alerts=security_alerts,
                        model_name=model_choice,
                    )

                    status.update(label="Audit Complete!", state="complete")
                    st.session_state["audit_state"] = {
                        "report": report,
                        "context_pkg": context_pkg,
                        "graph": graph,
                        "target_rel": selected_rel,
                        "security_alerts": security_alerts,
                        "complexity_hints": gk_result.complexity_hints,
                    }
        except Exception as exc:
            st.error(f"Audit failed: {exc}")
        finally:
            if tmp_path and tmp_path.exists():
                tmp_path.unlink(missing_ok=True)

    state = st.session_state.get("audit_state")
    if not state:
        st.info("Select a file on the left and click **Run AI Code Guardian Audit** to inspect results.")
    else:
        report: ReviewReport = state["report"]
        context_pkg: ContextPackage | None = state["context_pkg"]
        graph: nx.DiGraph | None = state["graph"]
        target_rel: str = state["target_rel"]
        sec_alerts: list[SecurityAlert] = state["security_alerts"]
        comp_hints: list[str] = state["complexity_hints"]

        # Top Metrics Row
        m1, m2, m3 = st.columns(3)
        m1.metric("Health Score", f"{report.overall_health_score} / 10")
        m2.metric("Total Issues", len(report.issues))
        critical_count = sum(1 for i in report.issues if i.severity == "Critical")
        m3.metric("Critical Issues", critical_count)

        tab_overview, tab_sec, tab_arch, tab_graph = st.tabs(
            ["📋 Overview", "🔒 Security", "🏗️ Architecture & Logic", "🕸️ Dependency Graph"]
        )

        with tab_overview:
            st.markdown("#### Architecture Summary")
            st.info(report.architecture_summary)

            st.markdown("#### All Detected Issues")
            if not report.issues:
                st.success("No issues detected! Code looks clean and well-structured.")
            else:
                for issue in report.issues:
                    _render_issue_card(issue)

        with tab_sec:
            sec_issues = [i for i in report.issues if i.category == "Security"]
            st.markdown(f"#### Verified Security Issues ({len(sec_issues)})")
            if not sec_issues:
                st.success("No verified security vulnerabilities found.")
            else:
                for issue in sec_issues:
                    _render_issue_card(issue)

            st.markdown(f"#### Raw Bandit Static Clues ({len(sec_alerts)})")
            if not sec_alerts:
                st.caption("Bandit reported zero medium/high-confidence pre-scan alerts.")
            else:
                for alert in sec_alerts:
                    st.warning(
                        f"**[{alert.rule_id}] Line {alert.line_number}** "
                        f"({alert.severity} / {alert.confidence}): {alert.description}"
                    )

        with tab_arch:
            arch_issues = [i for i in report.issues if i.category in {"Architecture", "Logic", "Syntax"}]
            st.markdown(f"#### Architecture, Logic & Syntax Findings ({len(arch_issues)})")
            if not arch_issues:
                st.success("No architectural or logic flaws detected.")
            else:
                for issue in arch_issues:
                    _render_issue_card(issue)

            st.markdown("#### AST Gatekeeper Complexity Hints")
            if not comp_hints:
                st.caption("All functions within recommended line length and nesting thresholds.")
            else:
                for hint in comp_hints:
                    st.info(hint)

        with tab_graph:
            if graph is None or context_pkg is None:
                st.warning("Dependency graph unavailable (pipeline halted at syntax check).")
            else:
                st.markdown("#### Project Import Graph")
                st.caption("🔵 Target File  |  🟢 Imported Neighbors  |  🟡 Blast-Radius Callers")
                dot_source = _graph_to_dot(graph, target_rel)
                st.graphviz_chart(dot_source, use_container_width=True)

                c1, c2 = st.columns(2)
                c1.markdown(f"**Imported Neighbors:** {', '.join(context_pkg.imported_neighbors) or 'None'}")
                c2.markdown(f"**Blast-Radius Callers:** {', '.join(context_pkg.blast_radius_callers) or 'None'}")

                if context_pkg.circular_dependencies:
                    st.error(
                        "**Circular Imports Detected:** "
                        + "; ".join(" -> ".join(c) for c in context_pkg.circular_dependencies)
                    )
                else:
                    st.success("No circular dependencies involving this file.")