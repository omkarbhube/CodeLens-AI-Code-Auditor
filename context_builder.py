"""
context_builder.py
------------------
Module 3: Project Dependency Graph & Surgical Context Retriever using `ast` + `NetworkX`.
Maps local Python imports into a directed graph, detects circular dependencies involving
the target file, and extracts only the specific neighbor definitions and callers needed
for cross-file reasoning.
"""

import ast
from pathlib import Path
import networkx as nx
from schemas import ContextPackage

IGNORED_DIRS = {"venv", ".venv", "env", "__pycache__", ".git", ".mypy_cache", ".pytest_cache", "node_modules"}


def _discover_python_files(project_dir: Path) -> list[Path]:
    """Finds all .py files in project_dir while skipping ignored directories."""
    py_files: list[Path] = []
    for path in project_dir.rglob("*.py"):
        if any(part in IGNORED_DIRS for part in path.parts):
            continue
        py_files.append(path)
    return sorted(py_files)


def _module_name_to_rel_path(module_name: str, known_rel_paths: set[str]) -> str | None:
    """
    Resolves a Python module string (e.g., 'db' or 'utils.helpers') to a relative
    file path inside the project if it exists locally.
    """
    candidate_file = module_name.replace(".", "/") + ".py"
    if candidate_file in known_rel_paths:
        return candidate_file

    candidate_pkg = module_name.replace(".", "/") + "/__init__.py"
    if candidate_pkg in known_rel_paths:
        return candidate_pkg

    return None


def _parse_file_metadata(file_path: Path, project_dir: Path, known_rel_paths: set[str]) -> dict:
    """
    Parses a single Python file to extract:
      - local imported files
      - explicitly imported symbol names per local file
      - top-level function and class definitions (name -> source code)
      - all called/referenced names in the file
    """
    source = file_path.read_text(encoding="utf-8")
    rel_path = file_path.relative_to(project_dir).as_posix()

    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError:
        return {
            "imports": set(),
            "imported_symbols": {},
            "definitions": {},
            "referenced_names": set(),
            "docstring": "",
        }

    local_imports: set[str] = set()
    imported_symbols: dict[str, set[str]] = {}
    definitions: dict[str, str] = {}
    referenced_names: set[str] = set()

    for node in ast.walk(tree):
        # 1. Track local imports (`import db` or `import pkg.db`)
        if isinstance(node, ast.Import):
            for alias in node.names:
                resolved = _module_name_to_rel_path(alias.name, known_rel_paths)
                if resolved and resolved != rel_path:
                    local_imports.add(resolved)

        # 2. Track local from-imports (`from db import get_user_by_name`)
        elif isinstance(node, ast.ImportFrom) and node.module:
            resolved = _module_name_to_rel_path(node.module, known_rel_paths)
            if resolved and resolved != rel_path:
                local_imports.add(resolved)
                imported_symbols.setdefault(resolved, set())
                for alias in node.names:
                    imported_symbols[resolved].add(alias.name)

        # 3. Track all referenced identifiers (for attribute calls like `db.get_user_by_name()`)
        elif isinstance(node, ast.Name):
            referenced_names.add(node.id)
        elif isinstance(node, ast.Attribute):
            referenced_names.add(node.attr)

    # 4. Extract top-level functions and classes with their exact source segments
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            segment = ast.get_source_segment(source, node)
            if segment:
                definitions[node.name] = segment

    return {
        "imports": local_imports,
        "imported_symbols": imported_symbols,
        "definitions": definitions,
        "referenced_names": referenced_names,
        "docstring": ast.get_docstring(tree) or "",
    }


def build_dependency_graph(project_dir: str | Path) -> nx.DiGraph:
    """
    Constructs a NetworkX DiGraph where nodes are relative `.py` file paths
    and directed edges (`A -> B`) represent `File A imports File B`.
    """
    root = Path(project_dir).resolve()
    py_files = _discover_python_files(root)
    known_rel_paths = {f.relative_to(root).as_posix() for f in py_files}

    graph = nx.DiGraph()

    # First pass: parse files and populate nodes with lightweight metadata
    for file_path in py_files:
        rel_path = file_path.relative_to(root).as_posix()
        meta = _parse_file_metadata(file_path, root, known_rel_paths)
        graph.add_node(rel_path, **meta)

    # Second pass: add directed edges for local imports
    for rel_path, data in graph.nodes(data=True):
        for imported_file in data.get("imports", set()):
            if imported_file in graph:
                graph.add_edge(rel_path, imported_file)

    return graph


def build_context_package(target_file: str | Path, project_dir: str | Path) -> tuple[ContextPackage, nx.DiGraph]:
    """
    Builds the project dependency graph and extracts surgical cross-file context
    for `target_file`, returning both the ContextPackage and the DiGraph (for UI visualization).
    """
    root = Path(project_dir).resolve()
    target_path = Path(target_file).resolve()
    target_rel = target_path.relative_to(root).as_posix()

    graph = build_dependency_graph(root)

    if target_rel not in graph:
        return ContextPackage(target_file=target_rel), graph

    # 1. Direct neighbors imported by target file (`target -> neighbor`)
    imported_neighbors = sorted(graph.successors(target_rel))

    # 2. Blast-radius callers (`caller -> target`)
    blast_radius_callers = sorted(graph.predecessors(target_rel))

    # 3. Circular dependencies involving the target file
    circular_deps: list[list[str]] = []
    for cycle in nx.simple_cycles(graph):
        if target_rel in cycle:
            idx = cycle.index(target_rel)
            rotated = cycle[idx:] + cycle[:idx] + [target_rel]
            circular_deps.append(rotated)

    # 4. Surgical extraction of called/imported definitions from neighbor files
    target_meta = graph.nodes[target_rel]
    imported_symbols_map: dict[str, set[str]] = target_meta.get("imported_symbols", {})
    referenced_names: set[str] = target_meta.get("referenced_names", set())

    extracted_definitions: dict[str, str] = {}
    for neighbor in imported_neighbors:
        neighbor_defs: dict[str, str] = graph.nodes[neighbor].get("definitions", {})
        explicitly_imported = imported_symbols_map.get(neighbor, set())

        for sym_name, sym_code in neighbor_defs.items():
            if "*" in explicitly_imported or sym_name in explicitly_imported or sym_name in referenced_names:
                key = f"{neighbor} :: {sym_name}"
                extracted_definitions[key] = sym_code

    context_pkg = ContextPackage(
        target_file=target_rel,
        imported_neighbors=imported_neighbors,
        blast_radius_callers=blast_radius_callers,
        circular_dependencies=circular_deps,
        extracted_definitions=extracted_definitions,
    )

    return context_pkg, graph