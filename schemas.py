"""
schemas.py
----------
Defines the strict Pydantic data contracts shared across all modules of
AI Code Guardian, as well as the structured output schema enforced on the Gemini  API.
"""

from typing import Literal
from pydantic import BaseModel, Field


class CodeIssue(BaseModel):
    """Represents a single verified issue found in the target Python file."""

    line_number: int = Field(
        ...,
        description="The 1-based line number in the target file where the issue occurs (use 0 if file-level).",
    )
    category: Literal["Syntax", "Security", "Architecture", "Logic"] = Field(
        ...,
        description="Primary classification of the issue.",
    )
    severity: Literal["Critical", "Warning", "Info"] = Field(
        ...,
        description="Severity level indicating urgency and impact.",
    )
    title: str = Field(
        ...,
        description="Short, clear headline summarizing the issue.",
    )
    explanation: str = Field(
        ...,
        description="Detailed explanation of why this is a problem and its impact.",
    )
    suggested_fix: str = Field(
        ...,
        description="Concrete code snippet or actionable step to resolve the issue.",
    )


class ReviewReport(BaseModel):
    """Final structured code review report returned by the pipeline and Gemini API."""

    overall_health_score: int = Field(
        ...,
        ge=1,
        le=10,
        description="Overall code quality, security, and architecture score from 1 (critical flaws) to 10 (production-ready).",
    )
    architecture_summary: str = Field(
        ...,
        description="High-level architectural assessment of the target file and its cross-file interactions.",
    )
    issues: list[CodeIssue] = Field(
        default_factory=list,
        description="List of verified issues sorted by severity.",
    )


class ContextPackage(BaseModel):
    """Surgical cross-file context extracted from the NetworkX dependency graph."""

    target_file: str = Field(
        ...,
        description="Relative path of the target Python file being analyzed.",
    )
    imported_neighbors: list[str] = Field(
        default_factory=list,
        description="Local project files directly imported by the target file.",
    )
    blast_radius_callers: list[str] = Field(
        default_factory=list,
        description="Local project files that import or depend on the target file.",
    )
    circular_dependencies: list[list[str]] = Field(
        default_factory=list,
        description="Detected circular import chains involving the target file.",
    )
    extracted_definitions: dict[str, str] = Field(
        default_factory=dict,
        description="Mapping of 'neighbor_file.py :: symbol_name' to its extracted source code.",
    )