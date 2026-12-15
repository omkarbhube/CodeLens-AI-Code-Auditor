"""
language_registry.py
--------------------
Central registry mapping file extensions to language metadata, standalone Tree-sitter
grammar loaders, Streamlit syntax-highlighting tags, and AST node classifications.
"""

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class LanguageSpec:
    key: str
    display_name: str
    highlight_lang: str
    treesitter_name: str
    function_nodes: tuple[str, ...]
    branch_nodes: tuple[str, ...]


SUPPORTED_LANGUAGES: dict[str, LanguageSpec] = {
    ".py": LanguageSpec(
        key="python",
        display_name="Python",
        highlight_lang="python",
        treesitter_name="python",
        function_nodes=("function_definition",),
        branch_nodes=("if_statement", "for_statement", "while_statement", "try_statement", "with_statement"),
    ),
    ".js": LanguageSpec(
        key="javascript",
        display_name="JavaScript",
        highlight_lang="javascript",
        treesitter_name="javascript",
        function_nodes=("function_declaration", "method_definition", "arrow_function", "function_expression"),
        branch_nodes=("if_statement", "for_statement", "for_in_statement", "while_statement", "try_statement", "switch_statement"),
    ),
    ".jsx": LanguageSpec(
        key="javascript",
        display_name="JavaScript (JSX)",
        highlight_lang="javascript",
        treesitter_name="javascript",
        function_nodes=("function_declaration", "method_definition", "arrow_function", "function_expression"),
        branch_nodes=("if_statement", "for_statement", "for_in_statement", "while_statement", "try_statement", "switch_statement"),
    ),
    ".ts": LanguageSpec(
        key="typescript",
        display_name="TypeScript",
        highlight_lang="typescript",
        treesitter_name="typescript",
        function_nodes=("function_declaration", "method_definition", "arrow_function", "function_expression"),
        branch_nodes=("if_statement", "for_statement", "for_in_statement", "while_statement", "try_statement", "switch_statement"),
    ),
    ".tsx": LanguageSpec(
        key="tsx",
        display_name="TypeScript (TSX)",
        highlight_lang="tsx",
        treesitter_name="tsx",
        function_nodes=("function_declaration", "method_definition", "arrow_function", "function_expression"),
        branch_nodes=("if_statement", "for_statement", "for_in_statement", "while_statement", "try_statement", "switch_statement"),
    ),
    ".java": LanguageSpec(
        key="java",
        display_name="Java",
        highlight_lang="java",
        treesitter_name="java",
        function_nodes=("method_declaration", "constructor_declaration"),
        branch_nodes=("if_statement", "for_statement", "enhanced_for_statement", "while_statement", "try_statement", "switch_expression"),
    ),
    ".cpp": LanguageSpec(
        key="cpp",
        display_name="C++",
        highlight_lang="cpp",
        treesitter_name="cpp",
        function_nodes=("function_definition",),
        branch_nodes=("if_statement", "for_statement", "for_range_loop", "while_statement", "try_statement", "switch_statement"),
    ),
    ".c": LanguageSpec(
        key="c",
        display_name="C",
        highlight_lang="c",
        treesitter_name="c",
        function_nodes=("function_definition",),
        branch_nodes=("if_statement", "for_statement", "while_statement", "switch_statement"),
    ),
}

SUPPORTED_EXTENSIONS: tuple[str, ...] = tuple(SUPPORTED_LANGUAGES.keys())


def get_language_spec(file_path: str | Path) -> LanguageSpec:
    """Returns the LanguageSpec for a file path based on its extension."""
    ext = Path(file_path).suffix.lower()
    spec = SUPPORTED_LANGUAGES.get(ext)
    if spec is None:
        supported = ", ".join(SUPPORTED_EXTENSIONS)
        raise ValueError(f"Unsupported file extension '{ext}'. Supported extensions: {supported}")
    return spec


def is_supported_file(file_path: str | Path) -> bool:
    """Checks whether a file's extension is supported by CodeLens."""
    return Path(file_path).suffix.lower() in SUPPORTED_LANGUAGES


def load_treesitter_language(treesitter_name: str):
    """Loads a pre-compiled local Tree-sitter Language capsule with zero network calls."""
    from tree_sitter import Language

    if treesitter_name == "javascript":
        import tree_sitter_javascript as ts_js
        return Language(ts_js.language())
    if treesitter_name == "typescript":
        import tree_sitter_typescript as ts_ts
        return Language(ts_ts.language_typescript())
    if treesitter_name == "tsx":
        import tree_sitter_typescript as ts_ts
        return Language(ts_ts.language_tsx())
    if treesitter_name == "java":
        import tree_sitter_java as ts_java
        return Language(ts_java.language())
    if treesitter_name == "cpp":
        import tree_sitter_cpp as ts_cpp
        return Language(ts_cpp.language())
    if treesitter_name == "c":
        import tree_sitter_c as ts_c
        return Language(ts_c.language())

    raise ValueError(f"No standalone Tree-sitter grammar configured for '{treesitter_name}'.")