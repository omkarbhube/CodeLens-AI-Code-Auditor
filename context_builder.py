"""
context_builder.py
------------------
Module 3: Multi-Language NetworkX Dependency Graph & Context Extractor.
- Indexes all supported source files in `project_dir`.
- Uses native Python `ast` for `.py` files and standalone pre-compiled `tree-sitter`
  grammars (via `load_treesitter_language`) for JS, TS, Java, C, and C++ with zero
  network calls.
- Builds a directed NetworkX graph to compute Imported Neighbors, Blast-Radius Callers,
  Circular Dependencies, and extracts exact neighbor symbol definitions for 1-hop tracing.
"""

import ast
from pathlib import Path
import re
import networkx as nx
from language_registry import (
    SUPPORTED_EXTENSIONS,
    get_language_spec,
    is_supported_file,
    load_treesitter_language,
)
from schemas import ContextPackage

IGNORED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    "dist",
    "build",
    "target",
    ".idea",
    ".vscode",
}


def _discover_project_files(project_dir: Path) -> list[Path]:
    """Finds all supported source files inside project_dir excluding ignored directories."""
    files: list[Path] = []
    for path in project_dir.rglob("*"):
        if not path.is_file():
            continue
        if any(part in IGNORED_DIRS for part in path.parts):
            continue
        if path.name.startswith("_audit_preview_"):
            continue
        if is_supported_file(path):
            files.append(path)
    return sorted(files)


# ==============================================================================
# PYTHON IMPORT & SYMBOL EXTRACTION
# ==============================================================================
def _resolve_python_import(
    module_name: str | None,
    level: int,
    source_file: Path,
    project_dir: Path,
    rel_lookup: set[str],
) -> list[str]:
    """Resolves a Python import statement to project-relative .py file paths."""
    resolved: list[str] = []
    if level > 0:
        base_dir = source_file.parent
        for _ in range(level - 1):
            base_dir = base_dir.parent
        rel_base = base_dir.relative_to(project_dir) if base_dir != project_dir else Path()
        candidate_base = rel_base / module_name.replace(".", "/") if module_name else rel_base
    else:
        if not module_name:
            return []
        candidate_base = Path(module_name.replace(".", "/"))

    file_candidate = candidate_base.with_suffix(".py").as_posix()
    pkg_candidate = (candidate_base / "__init__.py").as_posix()

    if file_candidate in rel_lookup:
        resolved.append(file_candidate)
    elif pkg_candidate in rel_lookup:
        resolved.append(pkg_candidate)
    return resolved


def _extract_python_imports_and_calls(
    file_path: Path,
    project_dir: Path,
    rel_lookup: set[str],
) -> tuple[set[str], set[str]]:
    """Returns (imported_rel_paths, called_or_imported_symbol_names) for a Python file."""
    source = file_path.read_text(encoding="utf-8", errors="replace")
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return set(), set()

    imports: set[str] = set()
    symbols: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.update(_resolve_python_import(alias.name, 0, file_path, project_dir, rel_lookup))
        elif isinstance(node, ast.ImportFrom):
            imports.update(_resolve_python_import(node.module, node.level, file_path, project_dir, rel_lookup))
            for alias in node.names:
                symbols.add(alias.name)
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                symbols.add(node.func.id)
            elif isinstance(node.func, ast.Attribute):
                symbols.add(node.func.attr)

    return imports, symbols


def _extract_python_definitions(neighbor_path: Path, target_symbols: set[str]) -> dict[str, str]:
    """Extracts full function/class source blocks from a Python neighbor file."""
    source = neighbor_path.read_text(encoding="utf-8", errors="replace")
    lines = source.splitlines()
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return {}

    extracted: dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if not target_symbols or node.name in target_symbols:
                start = max(0, node.lineno - 1)
                end = getattr(node, "end_lineno", node.lineno)
                snippet = "\n".join(lines[start:end])
                extracted[f"{neighbor_path.name}::{node.name}"] = snippet
    return extracted


# ==============================================================================
# MULTI-LANGUAGE (JS / TS / JAVA / C / C++) IMPORT & SYMBOL EXTRACTION
# ==============================================================================
def _resolve_relative_import(
    raw_specifier: str,
    source_file: Path,
    project_dir: Path,
    rel_lookup: set[str],
) -> list[str]:
    """Resolves relative JS/TS or local C/C++ #include paths against project files."""
    if not raw_specifier.startswith(".") and "/" not in raw_specifier and "." not in raw_specifier:
        return []

    raw_path = (source_file.parent / raw_specifier).resolve()
    try:
        rel_candidate = raw_path.relative_to(project_dir)
    except ValueError:
        return []

    rel_posix = rel_candidate.as_posix()
    if rel_posix in rel_lookup:
        return [rel_posix]

    for ext in SUPPORTED_EXTENSIONS:
        with_ext = f"{rel_posix}{ext}"
        if with_ext in rel_lookup:
            return [with_ext]
        index_file = f"{rel_posix}/index{ext}"
        if index_file in rel_lookup:
            return [index_file]

    return []


def _resolve_java_import(import_dotted: str, rel_lookup: set[str]) -> list[str]:
    """Matches a Java `import pkg.ClassName;` against `.java` files in the repository."""
    if import_dotted.endswith(".*"):
        pkg_prefix = import_dotted[:-2].replace(".", "/") + "/"
        return [p for p in rel_lookup if p.endswith(".java") and pkg_prefix in p]

    suffix_path = import_dotted.replace(".", "/") + ".java"
    matches = [p for p in rel_lookup if p == suffix_path or p.endswith("/" + suffix_path)]
    return matches


def _extract_multilang_imports_and_calls(
    file_path: Path,
    project_dir: Path,
    rel_lookup: set[str],
) -> tuple[set[str], set[str]]:
    """Extracts local file imports and invoked identifiers for JS, TS, Java, C, and C++."""
    spec = get_language_spec(file_path)
    source = file_path.read_text(encoding="utf-8", errors="replace")
    imports: set[str] = set()
    symbols: set[str] = set()

    if spec.key in {"javascript", "typescript", "tsx"}:
        for match in re.finditer(r"""(?:import\s+.*?\s+from\s+|require\s*\(\s*)['"]([^'"]+)['"]""", source):
            imports.update(_resolve_relative_import(match.group(1), file_path, project_dir, rel_lookup))
        for match in re.finditer(r"""import\s*\{([^}]+)\}\s*from""", source):
            for sym in match.group(1).split(","):
                clean = sym.strip().split(" as ")[0].strip()
                if clean:
                    symbols.add(clean)

    elif spec.key == "java":
        for match in re.finditer(r"""^\s*import\s+(?:static\s+)?([\w.*]+)\s*;""", source, re.MULTILINE):
            dotted = match.group(1)
            imports.update(_resolve_java_import(dotted, rel_lookup))
            symbols.add(dotted.split(".")[-1])

    elif spec.key in {"c", "cpp"}:
        for match in re.finditer(r"""^\s*#include\s+"([^"]+)" """, source, re.MULTILINE | re.VERBOSE):
            inc_target = match.group(1)
            imports.update(_resolve_relative_import(inc_target, file_path, project_dir, rel_lookup))
            stem_candidate = str(Path(inc_target).with_suffix(""))
            imports.update(_resolve_relative_import(stem_candidate, file_path, project_dir, rel_lookup))

    # Extract function/method call names via local standalone Tree-sitter grammar
    try:
        from tree_sitter import Parser

        parser = Parser(load_treesitter_language(spec.treesitter_name))
        src_bytes = source.encode("utf-8")
        tree = parser.parse(src_bytes)
        stack = [tree.root_node]
        while stack:
            node = stack.pop()
            if node.type in {"call_expression", "method_invocation"}:
                name_node = node.child_by_field_name("name") or node.child_by_field_name("function")
                if name_node is not None:
                    call_text = src_bytes[name_node.start_byte : name_node.end_byte].decode("utf-8", errors="replace")
                    symbols.add(call_text.split(".")[-1])
            stack.extend(reversed(node.children))
    except Exception:
        pass

    return imports, symbols


def _extract_treesitter_definitions(neighbor_path: Path, target_symbols: set[str]) -> dict[str, str]:
    """Extracts function/method definitions from a JS, TS, Java, C, or C++ neighbor file."""
    spec = get_language_spec(neighbor_path)
    source = neighbor_path.read_text(encoding="utf-8", errors="replace")
    lines = source.splitlines()

    try:
        from tree_sitter import Parser

        parser = Parser(load_treesitter_language(spec.treesitter_name))
        src_bytes = source.encode("utf-8")
        tree = parser.parse(src_bytes)
    except Exception:
        return {f"{neighbor_path.name}::module": "\n".join(lines[:60])}

    extracted: dict[str, str] = {}
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type in spec.function_nodes:
            name_node = node.child_by_field_name("name")
            func_name = (
                src_bytes[name_node.start_byte : name_node.end_byte].decode("utf-8", errors="replace")
                if name_node is not None
                else f"fn_line_{node.start_point[0] + 1}"
            )
            if not target_symbols or func_name in target_symbols:
                start = node.start_point[0]
                end = node.end_point[0] + 1
                extracted[f"{neighbor_path.name}::{func_name}"] = "\n".join(lines[start:end])
        stack.extend(reversed(node.children))

    if not extracted and lines:
        extracted[f"{neighbor_path.name}::summary"] = "\n".join(lines[:45])

    return extracted


# ==============================================================================
# PUBLIC GRAPH BUILDER ENTRY POINT
# ==============================================================================
def build_context_package(
    target_file: str | Path,
    project_dir: str | Path,
) -> tuple[ContextPackage, nx.DiGraph]:
    """
    Constructs a directed NetworkX dependency graph across all supported language files
    in `project_dir` and packages 1-hop neighbor context for `target_file`.
    """
    target_path = Path(target_file).resolve()
    root_path = Path(project_dir).resolve()

    all_files = _discover_project_files(root_path)
    rel_to_abs: dict[str, Path] = {p.relative_to(root_path).as_posix(): p for p in all_files}

    try:
        target_rel = target_path.relative_to(root_path).as_posix()
    except ValueError:
        target_rel = target_path.name
    rel_to_abs[target_rel] = target_path

    rel_lookup = set(rel_to_abs.keys())
    graph = nx.DiGraph()

    for rel_path in sorted(rel_lookup):
        graph.add_node(rel_path)

    target_symbols: set[str] = set()

    for rel_path, abs_path in rel_to_abs.items():
        spec = get_language_spec(abs_path)
        if spec.key == "python":
            imports, symbols = _extract_python_imports_and_calls(abs_path, root_path, rel_lookup)
        else:
            imports, symbols = _extract_multilang_imports_and_calls(abs_path, root_path, rel_lookup)

        if rel_path == target_rel:
            target_symbols = symbols

        for imported_rel in imports:
            if imported_rel != rel_path:
                graph.add_edge(rel_path, imported_rel)

    imported_neighbors = sorted(graph.successors(target_rel))
    blast_radius_callers = sorted(graph.predecessors(target_rel))

    cycles_involving_target = [
        cycle + [cycle[0]]
        for cycle in nx.simple_cycles(graph)
        if target_rel in cycle
    ]

    extracted_definitions: dict[str, str] = {}
    for neighbor_rel in imported_neighbors:
        neighbor_abs = rel_to_abs[neighbor_rel]
        neighbor_spec = get_language_spec(neighbor_abs)
        if neighbor_spec.key == "python":
            extracted_definitions.update(_extract_python_definitions(neighbor_abs, target_symbols))
        else:
            extracted_definitions.update(_extract_treesitter_definitions(neighbor_abs, target_symbols))

    context_pkg = ContextPackage(
        target_file=target_rel,
        imported_neighbors=imported_neighbors,
        blast_radius_callers=blast_radius_callers,
        circular_dependencies=cycles_involving_target,
        extracted_definitions=extracted_definitions,
    )
    return context_pkg, graph