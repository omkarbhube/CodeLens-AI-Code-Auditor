"""
security_scanner.py
-------------------
Module 4: Offline Vulnerability Scanner using Bandit in JSON output mode.
Runs deterministic AST-based security rules against the target Python file
and extracts medium/high-confidence alerts as pre-scan clues for the AI reviewer.
"""

import json
import subprocess
import sys
from pathlib import Path
from pydantic import BaseModel, Field


class SecurityAlert(BaseModel):
    """Represents a single static security clue detected by Bandit."""

    rule_id: str = Field(..., description="Bandit test ID (e.g., B105, B608).")
    test_name: str = Field(..., description="Short Bandit plugin name.")
    line_number: int = Field(..., description="1-based line number where the issue occurs.")
    severity: str = Field(..., description="Bandit severity rating (HIGH, MEDIUM, LOW).")
    confidence: str = Field(..., description="Bandit confidence rating (HIGH, MEDIUM, LOW).")
    description: str = Field(..., description="Human-readable explanation from Bandit.")
    code_snippet: str = Field(..., description="Offending line(s) of code flagged by Bandit.")


def run_security_scan(file_path: str | Path) -> list[SecurityAlert]:
    """
    Runs Bandit programmatically on `file_path` in JSON mode and returns
    structured medium/high-confidence security alerts.
    """
    target = Path(file_path).resolve()
    if not target.exists() or not target.is_file():
        raise FileNotFoundError(f"Target file not found for security scan: {target}")

    # Invoke Bandit via the active Python interpreter (`python -m bandit -f json -q <target>`)
    # Note: Bandit exits with return code 0 (no issues) or 1 (issues found), both of which produce valid JSON.
    cmd = [sys.executable, "-m", "bandit", "-f", "json", "-q", str(target)]
    result = subprocess.run(cmd, capture_output=True, text=True, check=False)

    if not result.stdout.strip():
        return []

    try:
        report_data = json.loads(result.stdout)
    except json.JSONDecodeError:
        return []

    alerts: list[SecurityAlert] = []
    for item in report_data.get("results", []):
        confidence = str(item.get("issue_confidence", "")).upper()
        if confidence not in {"HIGH", "MEDIUM"}:
            continue

        alerts.append(
            SecurityAlert(
                rule_id=item.get("test_id", "UNKNOWN"),
                test_name=item.get("test_name", "unknown_check"),
                line_number=int(item.get("line_number", 0)),
                severity=str(item.get("issue_severity", "MEDIUM")).upper(),
                confidence=confidence,
                description=item.get("issue_text", "").strip(),
                code_snippet=item.get("code", "").strip(),
            )
        )

    return alerts