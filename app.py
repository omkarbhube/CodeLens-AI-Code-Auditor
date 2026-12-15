"""
app.py
------
Module 7: Multi-Language Executive Web Dashboard using `Streamlit`.
Uses a spacious, full-width vertical dashboard layout with a collapsible source-code
drawer, dynamic language detection, SHA-256 caching, and NetworkX dependency graphs.
"""

import hashlib
import json
from pathlib import Path
import tempfile
import networkx as nx
import streamlit as st

from ai_reviewer import run_ai_review
from context_builder import IGNORED_DIRS, build_context_package
from gatekeeper import run_gatekeeper
from language_registry import get_language_spec, is_supported_file
from schemas import CodeIssue, ContextPackage, ReviewReport
from security_scanner import SecurityAlert, run_security_scan

st.set_page_config(
    page_title="CodeLens — AI Code Guardian",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# --- Spacious, Minimalist Styling ---
st.markdown(
    """
    <style>
    .block-container {
        max-width: 1280px;
        padding-top: 2rem;
        padding-bottom: 3rem;
        padding-left: 2.5rem;
        padding-right: 2.5rem;
    }
    .kpi-card {
        background-color: #161b22;
        border: 1px solid #30363d;
        border-radius: 12px;
        padding: 20px 24px;
        margin-bottom: 1rem;
    }
    .kpi-title {
        font-size: 0.78rem;
        text-transform: uppercase;
        letter-spacing: 0.07em;
        color: #8b949e;
        margin-bottom: 6px;
    }
    .kpi-value {
        font-size: 2rem;
        font-weight: 700;
        color: #f0f6fc;
        line-height: 1.2;
    }
    .kpi-sub {
        font-size: 0.84rem;
        margin-top: 6px;
    }
    .pill-critical { color: #ff7b72; font-weight: 600; }
    .pill-warning  { color: #d29922; font-weight: 600; }
    .pill-good     { color: #3fb950; font-weight: 600; }
    .pill-neutral  { color: #8b949e; }
    </style>
    """,
    unsafe_allow_html=True,
)

SEVERITY_BADGES = {
    "Critical": "🔴 CRITICAL",
    "Warning": "🟡 WARNING",
    "Info": "🔵 INFO",
}

CONCEPT_GLOSSARY = {
    "Blast-Radius Callers": (
        "**What it means:** Upstream files in your project that import the target file.\n\n"
        "**Why it matters:** If you modify a function or introduce a bug in the target file, "
        "every **Blast-Radius Caller** is at immediate risk of breaking."
    ),
    "Imported Neighbors": (
        "**What it means:** Downstream local files that the target file imports and calls.\n\n"
        "**Why it matters:** CodeLens extracts the exact AST source code of these neighbor functions "
        "to trace cross-file vulnerabilities (such as unsanitized input flowing into a database query)."
    ),
    "Circular Dependencies": (
        "**What it means:** Two or more modules that import each other directly or indirectly "
        "(e.g., `A → B → A`).\n\n"
        "**Why it matters:** Causes runtime import/initialization crashes, tight architectural coupling, "
        "and makes unit testing difficult."
    ),
    "Polyglot AST Gatekeeper": (
        "**What it means:** Uses Python's native `ast` for `.py` and `Tree-sitter` grammars for "
        "JavaScript, TypeScript, Java, C, and C++.\n\n"
        "**Why it matters:** Catches syntax errors locally in `< 5 ms` with zero API cost and measures "
        "structural complexity across languages."
    ),
}

if "audit_cache" not in st.session_state:
    st.session_state["audit_cache"] = {}


def _compute_audit_hash(code: str, context_pkg: ContextPackage, model_name: str) -> str:
    """Computes a SHA-256 fingerprint of the target code, neighbor definitions, and model."""
    payload = json.dumps(
        {
            "code": code.replace("\r\n", "\n"),
            "target_file": context_pkg.target_file,
            "extracted_definitions": context_pkg.extracted_definitions,
            "circular_dependencies": context_pkg.circular_dependencies,
            "model": model_name,
        },
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _list_project_source_files(project_dir: Path) -> list[str]:
    """Lists relative paths of all supported source files in project_dir."""
    if not project_dir.exists() or not project_dir.is_dir():
        return []
    files: list[str] = []
    for path in project_dir.rglob("*"):
        if not path.is_file():
            continue
        if any(part in IGNORED_DIRS for part in path.parts) or path.name.startswith("_audit_preview_"):
            continue
        if is_supported_file(path):
            files.append(path.relative_to(project_dir).as_posix())
    return sorted(files)


def _graph_to_dot(graph: nx.DiGraph, target_rel: str | None = None) -> str:
    """Converts a NetworkX DiGraph into a Graphviz DOT string for clean browser rendering."""
    lines = [
        "digraph DependencyGraph {",
        "  rankdir=LR;",
        '  bgcolor="transparent";',
        '  splines=true;',
        '  nodesep=0.55;',
        '  ranksep=0.95;',
        '  node [shape=box, style="rounded,filled", fontname="Helvetica", fontsize=12, margin="0.24,0.14"];',
        '  edge [color="#6e7681", arrowsize=0.9, penwidth=1.4];',
    ]

    neighbors = set(graph.successors(target_rel)) if (target_rel and target_rel in graph) else set()
    callers = set(graph.predecessors(target_rel)) if (target_rel and target_rel in graph) else set()

    for node in graph.nodes():
        if node.startswith("_audit_preview_"):
            continue
        if target_rel and node == target_rel:
            fill, font, border = "#1f6feb", "white", "#58a6ff"
        elif node in neighbors:
            fill, font, border = "#238636", "white", "#3fb950"
        elif node in callers:
            fill, font, border = "#9e6a03", "white", "#d29922"
        else:
            fill, font, border = "#161b22", "#c9d1d9", "#30363d"

        lines.append(f'  "{node}" [fillcolor="{fill}", fontcolor="{font}", color="{border}"];')

    for src, dst in graph.edges():
        if src.startswith("_audit_preview_") or dst.startswith("_audit_preview_"):
            continue
        is_active = target_rel and (src == target_rel or dst == target_rel)
        edge_color = "#58a6ff" if is_active else "#484f58"
        pen = "1.9" if is_active else "1.1"
        lines.append(f'  "{src}" -> "{dst}" [color="{edge_color}", penwidth={pen}];')

    lines.append("}")
    return "\n".join(lines)


def _render_kpi_card(title: str, value: str, subtitle: str, status_class: str = "pill-neutral") -> None:
    """Renders a spacious dark-mode KPI metric card."""
    st.markdown(
        f"""
        <div class="kpi-card">
            <div class="kpi-title">{title}</div>
            <div class="kpi-value">{value}</div>
            <div class="kpi-sub {status_class}">{subtitle}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _render_issue_card(issue: CodeIssue, highlight_lang: str = "python") -> None:
    """Renders an expandable card for a single CodeIssue with matching syntax highlighting."""
    badge = SEVERITY_BADGES.get(issue.severity, issue.severity)
    line_tag = f"Line {issue.line_number}" if issue.line_number > 0 else "File-level"
    header = f"{badge}  •  {issue.category}  •  {issue.title} ({line_tag})"

    with st.expander(header, expanded=(issue.severity == "Critical")):
        st.markdown(f"**Root Cause & Impact:** {issue.explanation}")
        st.markdown("**Recommended Remediation:**")
        st.code(issue.suggested_fix, language=highlight_lang)


def _build_markdown_report(
    target_rel: str,
    language_name: str,
    report: ReviewReport,
    context_pkg: ContextPackage | None,
) -> str:
    """Generates a downloadable Markdown audit report."""
    lines = [
        f"# CodeLens Audit Report — `{target_rel}` ({language_name})",
        f"- **Health Score:** {report.overall_health_score} / 10",
        f"- **Total Issues:** {len(report.issues)}",
        "",
        "## Architecture Summary",
        report.architecture_summary,
        "",
    ]
    if context_pkg:
        lines.extend(
            [
                "## Dependency Context",
                f"- **Imported Neighbors:** {', '.join(context_pkg.imported_neighbors) or 'None'}",
                f"- **Blast-Radius Callers:** {', '.join(context_pkg.blast_radius_callers) or 'None'}",
                f"- **Circular Dependencies:** {len(context_pkg.circular_dependencies)}",
                "",
            ]
        )
    lines.append("## Detected Issues")
    if not report.issues:
        lines.append("No issues detected.")
    else:
        for idx, issue in enumerate(report.issues, start=1):
            lines.extend(
                [
                    f"### {idx}. [{issue.severity}] {issue.title} (Line {issue.line_number})",
                    f"- **Category:** {issue.category}",
                    f"- **Explanation:** {issue.explanation}",
                    f"- **Suggested Fix:** `{issue.suggested_fix}`",
                    "",
                ]
            )
    return "\n".join(lines)


# --- Sidebar Navigation & Settings ---
with st.sidebar:
    st.markdown("## 🛡️ CodeLens")
    st.caption("Polyglot Neuro-Symbolic Auditor")
    st.write("")

    workspace = st.radio(
        "Navigation",
        options=[
            "🔍 File Deep Audit",
            "🗺️ Repository Map",
            "📖 Architecture & Glossary",
        ],
        label_visibility="collapsed",
    )

    st.divider()
    st.markdown("#### ⚙️ Repository Settings")
    project_input = st.text_input("Project Root Directory", value="sample_repo")
    model_choice = st.selectbox(
        "Reasoning Engine",
        options=["gemini-3.5-flash-lite", "gemini-2.5-pro"],
        index=0,
    )

    st.write("")
    c_clear, c_stat = st.columns([1.4, 1])
    with c_clear:
        if st.button("🧹 Clear Cache", use_container_width=True):
            st.session_state["audit_cache"].clear()
            st.toast("Audit cache cleared!")
    with c_stat:
        st.caption(f"Cached: **{len(st.session_state['audit_cache'])}**")

    st.divider()
    st.caption("**Supported Languages:**\nPython • JavaScript • TypeScript • Java • C / C++")
    with st.popover("💡 Quick Term Explainer", use_container_width=True):
        for term, desc in CONCEPT_GLOSSARY.items():
            st.markdown(f"#### {term}")
            st.markdown(desc)
            st.divider()

# --- Clean, Minimal Page Header ---
st.title("🛡️ CodeLens — AI Code Guardian")
st.caption("Multi-Language Hybrid Static-Analysis & Cross-File AI Auditor  •  AST / Tree-sitter → NetworkX → Static Security → Gemini")
st.write("")

project_path = Path(project_input).resolve()
available_files = _list_project_source_files(project_path)

if not available_files:
    st.error(
        f"No supported source files (`.py`, `.js`, `.ts`, `.java`, `.cpp`, `.c`) found in `{project_input}`."
    )
    st.stop()


# ==============================================================================
# WORKSPACE 1: FULL-WIDTH SINGLE-FILE DEEP AUDIT
# ==============================================================================
if workspace == "🔍 File Deep Audit":
    ctrl_file, ctrl_run, ctrl_export = st.columns([2.4, 1.1, 1.0], gap="medium")

    with ctrl_file:
        selected_rel = st.selectbox(
            "Target Source Module",
            options=available_files,
            label_visibility="collapsed",
        )

    target_file_path = project_path / selected_rel
    lang_spec = get_language_spec(target_file_path)
    original_code = target_file_path.read_text(encoding="utf-8")

    editor_key = f"code_buffer_{selected_rel}"
    if editor_key not in st.session_state:
        st.session_state[editor_key] = original_code

    with ctrl_run:
        run_clicked = st.button("🚀 Run Audit", type="primary", use_container_width=True)

    state = st.session_state.get("audit_state")
    with ctrl_export:
        if state and state.get("target_rel") == selected_rel:
            md_report = _build_markdown_report(
                selected_rel,
                state.get("language_name", lang_spec.display_name),
                state["report"],
                state["context_pkg"],
            )
            st.download_button(
                "📥 Export (.md)",
                data=md_report,
                file_name=f"{Path(selected_rel).stem}_audit_report.md",
                mime="text/markdown",
                use_container_width=True,
            )
        else:
            st.button("📥 Export (.md)", disabled=True, use_container_width=True)

    has_results_for_file = bool(state and state.get("target_rel") == selected_rel)
    with st.expander(
        f"📄 Source Code Editor — `{selected_rel}`  [{lang_spec.display_name}]  (click to view or edit live)",
        expanded=not has_results_for_file,
    ):
        edited_code = st.text_area(
            "Live Source Buffer",
            key=editor_key,
            height=300,
            label_visibility="collapsed",
        )
        b_reset, b_note = st.columns([1, 4])
        with b_reset:
            if st.button("↺ Reset Code", use_container_width=True):
                st.session_state[editor_key] = original_code
                st.rerun()
        with b_note:
            st.caption(
                f"Detected grammar: **{lang_spec.display_name}**. Edit any line above and click **🚀 Run Audit**."
            )

    is_modified = edited_code.replace("\r\n", "\n") != original_code.replace("\r\n", "\n")
    if is_modified:
        st.caption("✏️ *Unsaved edits in code buffer — auditing modified preview.*")

    st.write("")

    if run_clicked:
        tmp_path: Path | None = None
        try:
            if is_modified:
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    suffix=target_file_path.suffix,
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

            with st.status(f"Executing 4-Stage {lang_spec.display_name} Pipeline...", expanded=True) as status:
                st.write(f"🔍 **Stage 1 — AST Gatekeeper ({lang_spec.display_name}):** Checking syntax & complexity...")
                gk_result = run_gatekeeper(audit_target)

                if not gk_result.is_valid and gk_result.early_report is not None:
                    status.update(label="Halted at Stage 1: Syntax Error Detected (0 AI Tokens Used)", state="error")
                    st.session_state["audit_state"] = {
                        "report": gk_result.early_report,
                        "context_pkg": None,
                        "graph": None,
                        "target_rel": selected_rel,
                        "security_alerts": [],
                        "complexity_hints": [],
                        "from_cache": False,
                        "language_name": lang_spec.display_name,
                        "highlight_lang": lang_spec.highlight_lang,
                    }
                else:
                    st.write("🕸️ **Stage 2 — NetworkX Graph:** Tracing cross-file imports, callers & cycles...")
                    context_pkg, graph = build_context_package(audit_target, project_path)
                    context_pkg.target_file = selected_rel

                    st.write(f"🛡️ **Stage 3 — Security Scanner ({lang_spec.display_name}):** Running static rules...")
                    security_alerts = run_security_scan(audit_target)

                    cache_key = _compute_audit_hash(edited_code, context_pkg, model_choice)
                    cached_report = st.session_state["audit_cache"].get(cache_key)

                    if cached_report is not None:
                        st.write("⚡ **Stage 4 — Content Cache:** Verified identical code hash (0ms)!")
                        report = cached_report
                        from_cache = True
                    else:
                        st.write(f"🧠 **Stage 4 — Gemini Architect ({model_choice}):** Reasoning across files...")
                        report = run_ai_review(
                            numbered_code=gk_result.numbered_code,
                            context_pkg=context_pkg,
                            complexity_hints=gk_result.complexity_hints,
                            security_alerts=security_alerts,
                            model_name=model_choice,
                            language_name=lang_spec.display_name,
                        )
                        st.session_state["audit_cache"][cache_key] = report
                        from_cache = False

                    status.update(label="Audit Complete — All 4 Stages Verified", state="complete")
                    st.session_state["audit_state"] = {
                        "report": report,
                        "context_pkg": context_pkg,
                        "graph": graph,
                        "target_rel": selected_rel,
                        "security_alerts": security_alerts,
                        "complexity_hints": gk_result.complexity_hints,
                        "from_cache": from_cache,
                        "language_name": lang_spec.display_name,
                        "highlight_lang": lang_spec.highlight_lang,
                    }
            st.rerun()
        except Exception as exc:
            st.error(f"Audit failed: {exc}")
        finally:
            if tmp_path and tmp_path.exists():
                tmp_path.unlink(missing_ok=True)

    state = st.session_state.get("audit_state")
    if not state:
        st.info("Select a source file at the top and click **🚀 Run Audit** to view full telemetry and dependency graphs.")
    else:
        report: ReviewReport = state["report"]
        context_pkg: ContextPackage | None = state["context_pkg"]
        graph: nx.DiGraph | None = state["graph"]
        target_rel: str = state["target_rel"]
        sec_alerts: list[SecurityAlert] = state["security_alerts"]
        comp_hints: list[str] = state["complexity_hints"]
        active_lang: str = state.get("language_name", lang_spec.display_name)
        active_hl: str = state.get("highlight_lang", lang_spec.highlight_lang)

        if state.get("from_cache"):
            st.caption(f"⚡ **SHA-256 Cache Hit ({active_lang}):** Identical code & neighbor definitions verified.")
        else:
            st.caption(f"🎯 **Language:** `{active_lang}`  •  **Module:** `{target_rel}`")

        score = report.overall_health_score
        if score >= 8:
            score_status, score_cls = "Production Ready", "pill-good"
        elif score >= 5:
            score_status, score_cls = "Needs Hardening", "pill-warning"
        else:
            score_status, score_cls = "Critical Risk", "pill-critical"

        critical_cnt = sum(1 for i in report.issues if i.severity == "Critical")
        warning_cnt = sum(1 for i in report.issues if i.severity == "Warning")
        callers_cnt = len(context_pkg.blast_radius_callers) if context_pkg else 0
        neighbors_cnt = len(context_pkg.imported_neighbors) if context_pkg else 0
        cycles_cnt = len(context_pkg.circular_dependencies) if context_pkg else 0

        k1, k2, k3, k4 = st.columns(4, gap="medium")
        with k1:
            _render_kpi_card("Health Score", f"{score} / 10", score_status, score_cls)
        with k2:
            issue_sub = f"{critical_cnt} Critical  •  {warning_cnt} Warning"
            issue_cls = "pill-critical" if critical_cnt else ("pill-warning" if warning_cnt else "pill-good")
            _render_kpi_card("Detected Issues", str(len(report.issues)), issue_sub, issue_cls)
        with k3:
            caller_sub = "Upstream dependent files" if callers_cnt else "Entry-point / leaf module"
            _render_kpi_card("Blast Radius", f"{callers_cnt} Caller(s)", caller_sub, "pill-neutral")
        with k4:
            dep_sub = f"{cycles_cnt} Circular loop(s)" if cycles_cnt else "No circular imports"
            dep_cls = "pill-critical" if cycles_cnt else "pill-good"
            _render_kpi_card("Dependencies", f"{neighbors_cnt} Import(s)", dep_sub, dep_cls)

        st.write("")

        tab_overview, tab_sec, tab_arch, tab_graph = st.tabs(
            ["📋 Executive Overview", "🔒 Security Posture", "🏗️ Architecture & Logic", "🕸️ Dependency & Blast Radius"]
        )

        with tab_overview:
            st.write("")
            st.markdown("#### Architectural Assessment")
            st.info(report.architecture_summary)

            st.write("")
            st.markdown(f"#### Prioritized Findings ({len(report.issues)})")
            if not report.issues:
                st.success("Zero issues detected! This module passes all static and architectural checks.")
            else:
                for issue in report.issues:
                    _render_issue_card(issue, active_hl)

        with tab_sec:
            st.write("")
            sec_issues = [i for i in report.issues if i.category == "Security"]
            st.markdown(f"#### Verified Security Vulnerabilities ({len(sec_issues)})")
            st.caption("Combines offline static security rules with Gemini cross-file taint & data-flow tracing.")
            if not sec_issues:
                st.success("No verified security vulnerabilities detected.")
            else:
                for issue in sec_issues:
                    _render_issue_card(issue, active_hl)

            st.write("")
            st.markdown(f"#### Raw Static Pre-Scan Clues ({len(sec_alerts)})")
            if not sec_alerts:
                st.caption("Static security scanner reported zero medium/high-confidence alerts on this file.")
            else:
                for alert in sec_alerts:
                    st.warning(
                        f"**[{alert.rule_id}] Line {alert.line_number}** "
                        f"({alert.severity} Severity / {alert.confidence} Confidence): {alert.description}"
                    )

        with tab_arch:
            st.write("")
            arch_issues = [i for i in report.issues if i.category in {"Architecture", "Logic", "Syntax"}]
            st.markdown(f"#### Structural, Logic & Syntax Findings ({len(arch_issues)})")
            if not arch_issues:
                st.success("No architectural or logic flaws detected.")
            else:
                for issue in arch_issues:
                    _render_issue_card(issue, active_hl)

            st.write("")
            st.markdown("#### AST / Tree-sitter Complexity Telemetry")
            st.caption("Flags functions exceeding 50 lines or control-flow nesting deeper than 3 levels.")
            if not comp_hints:
                st.success("All functions are within healthy line-length and nesting thresholds.")
            else:
                for hint in comp_hints:
                    st.info(hint)

        with tab_graph:
            st.write("")
            if graph is None or context_pkg is None:
                st.warning("Dependency graph unavailable because Stage 1 (AST Gatekeeper) halted on a Syntax Error.")
            else:
                h_left, h_right = st.columns([4, 1])
                with h_left:
                    st.markdown("#### Cross-File Dependency & Blast-Radius Map")
                with h_right:
                    with st.popover("ℹ️ Graph Legend", use_container_width=True):
                        st.markdown(
                            "- 🔵 **Target File:** Module currently under audit.\n"
                            "- 🟢 **Imported Neighbors:** Local modules this file depends on.\n"
                            "- 🟡 **Blast-Radius Callers:** Upstream files impacted if this file changes."
                        )

                dot_source = _graph_to_dot(graph, target_rel)
                st.graphviz_chart(dot_source, use_container_width=True)

                st.write("")
                c1, c2 = st.columns(2, gap="large")
                with c1:
                    st.markdown("**🟢 Imported Neighbors (Downstream)**")
                    st.caption("Files whose functions are extracted for cross-file vulnerability tracing.")
                    st.code(", ".join(context_pkg.imported_neighbors) or "None")
                with c2:
                    st.markdown("**🟡 Blast-Radius Callers (Upstream)**")
                    st.caption("Files importing this module that would be impacted by breaking changes.")
                    st.code(", ".join(context_pkg.blast_radius_callers) or "None")

                if context_pkg.circular_dependencies:
                    st.error(
                        "**🔄 Circular Dependency Detected:** "
                        + "; ".join(" → ".join(c) for c in context_pkg.circular_dependencies)
                    )
                else:
                    st.success("✅ **Acyclic:** No circular dependencies involving this module.")


# ==============================================================================
# WORKSPACE 2: FULL REPOSITORY ARCHITECTURE MAP
# ==============================================================================
elif workspace == "🗺️ Repository Map":
    st.subheader(f"🗺️ Full Repository Dependency Topology (`{project_input}`)")
    st.caption(
        "Visualizes all local modules across supported languages, import directions, hub files, and circular dependency cycles."
    )
    st.write("")

    first_file = project_path / available_files[0]
    _, full_graph = build_context_package(first_file, project_path)

    all_cycles = list(nx.simple_cycles(full_graph))
    most_imported = max(full_graph.nodes(), key=lambda n: full_graph.in_degree(n), default="None")

    m1, m2, m3, m4 = st.columns(4, gap="medium")
    with m1:
        _render_kpi_card("Source Modules", str(full_graph.number_of_nodes()), "Indexed in AST graph")
    with m2:
        _render_kpi_card("Import Links", str(full_graph.number_of_edges()), "Directed internal edges")
    with m3:
        _render_kpi_card("Core Hub Module", most_imported, f"{full_graph.in_degree(most_imported)} incoming caller(s)")
    with m4:
        cyc_cls = "pill-critical" if all_cycles else "pill-good"
        _render_kpi_card("Circular Cycles", str(len(all_cycles)), "Architectural coupling", cyc_cls)

    st.write("")
    st.graphviz_chart(_graph_to_dot(full_graph, target_rel=None), use_container_width=True)

    if all_cycles:
        st.error(
            "**Circular Import Loops Found in Repository:**\n"
            + "\n".join(f"- `{' → '.join(cycle + [cycle[0]])}`" for cycle in all_cycles)
        )
    else:
        st.success("✅ Clean DAG (Directed Acyclic Graph) — Zero circular imports across the repository.")

    st.write("")
    st.markdown("#### Module Coupling Breakdown")
    rows = []
    for node in sorted(full_graph.nodes()):
        lang_label = get_language_spec(node).display_name if is_supported_file(node) else "Unknown"
        rows.append(
            {
                "Module": node,
                "Language": lang_label,
                "Imported Neighbors (Out-Degree)": full_graph.out_degree(node),
                "Blast-Radius Callers (In-Degree)": full_graph.in_degree(node),
                "Role": (
                    "Core Shared Dependency"
                    if full_graph.in_degree(node) >= 2
                    else ("Entry Point / Caller" if full_graph.in_degree(node) == 0 else "Intermediate Service")
                ),
            }
        )
    st.dataframe(rows, use_container_width=True, hide_index=True)


# ==============================================================================
# WORKSPACE 3: ARCHITECTURE & VIVA EXPLAINER GUIDE
# ==============================================================================
else:
    st.subheader("📖 How CodeLens Works (Polyglot Neuro-Symbolic Architecture)")
    st.caption("Designed for technical walkthroughs, code reviews, and viva presentations.")
    st.write("")

    s1, s2 = st.columns(2, gap="large")
    with s1:
        with st.container(border=True):
            st.markdown("#### 1. Polyglot AST Gatekeeper (`ast` + `Tree-sitter`)")
            st.markdown(
                "Uses Python's built-in `ast` for `.py` and `Tree-sitter` grammars for JS, TS, Java, C, and C++. "
                "Halts immediately on syntax errors (0 AI tokens spent) and measures function length and nesting depth."
            )
        with st.container(border=True):
            st.markdown("#### 3. Static Security Engine (`Bandit` + `Semgrep` / Rules)")
            st.markdown(
                "Runs `Bandit` on Python and `Semgrep` (with built-in deterministic fallback rules) on JS, TS, Java, "
                "and C/C++ to catch hardcoded secrets, `eval()`, SQL injection, XSS, and buffer overflows."
            )

    with s2:
        with st.container(border=True):
            st.markdown("#### 2. NetworkX Dependency Graph (`networkx`)")
            st.markdown(
                "Resolves imports/includes across files in the repository to detect circular dependencies, "
                "blast-radius callers, and extracts only the neighbor definitions actually invoked."
            )
        with st.container(border=True):
            st.markdown("#### 4. Gemini Architect (`google-genai` + `Pydantic`)")
            st.markdown(
                "Receives a single pre-packed 4-section prompt tailored to the target file's language and returns "
                "a strict Pydantic-validated `ReviewReport` with a deterministic severity floor and health score."
            )

    st.write("")
    st.markdown("### Key Engineering Concepts Explained")
    c_left, c_right = st.columns(2, gap="large")
    items = list(CONCEPT_GLOSSARY.items())
    for idx, (term, explanation) in enumerate(items):
        target_col = c_left if idx % 2 == 0 else c_right
        with target_col:
            with st.container(border=True):
                st.markdown(f"#### {term}")
                st.markdown(explanation)