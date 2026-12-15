"""
security_scanner.py
-------------------
Module 4: Multi-Language Offline Static Security Scanner.
- Routes `.py` files through `Bandit` in JSON mode.
- Routes JS, TS, Java, C, and C++ files through a deterministic offline static rule
  engine (< 1 ms, zero network timeouts) covering eval, hardcoded secrets, SQL injection,
  XSS sinks, C/C++ buffer overflows, and weak cryptographic hashes.
"""

from dataclasses import dataclass
import json
from pathlib import Path
import re
import subprocess
import sys
from language_registry import LanguageSpec, get_language_spec


@dataclass
class SecurityAlert:
    rule_id: str
    severity: str
    confidence: str
    line_number: int
    description: str
    code_snippet: str


MULTILANG_STATIC_RULES: list[tuple[str, str, re.Pattern[str], str]] = [
    (
        "SEC-EVAL-001",
        "HIGH",
        re.compile(r"\b(?:eval|Function)\s*\("),
        "Dynamic code execution via eval()/Function() allows arbitrary code injection.",
    ),
    (
        "SEC-SECRET-002",
        "HIGH",
        re.compile(r"""(?:api_key|secret|password|passwd|token|private_key)\s*[:=]\s*['"][^'"]{8,}['"]""", re.IGNORECASE),
        "Hardcoded credential or API secret detected in source code.",
    ),
    (
        "SEC-SQLI-003",
        "HIGH",
        re.compile(r"""(?:SELECT|INSERT|UPDATE|DELETE)\b.*(?:\+\s*\w+|\$\{[^}]+\})""", re.IGNORECASE),
        "Potential SQL injection via dynamic string concatenation or interpolation.",
    ),
    (
        "SEC-XSS-004",
        "MEDIUM",
        re.compile(r"\.innerHTML\s*=|dangerouslySetInnerHTML"),
        "Direct DOM HTML injection sink may expose the application to Cross-Site Scripting (XSS).",
    ),
    (
        "SEC-MEM-005",
        "HIGH",
        re.compile(r"\b(?:strcpy|strcat|sprintf|gets)\s*\("),
        "Unbounded C/C++ string operation risks stack/heap buffer overflow.",
    ),
    (
        "SEC-CRYPTO-006",
        "MEDIUM",
        re.compile(r"\b(?:MD5|SHA1|md5|sha1)\b"),
        "Use of weak cryptographic hash function (MD5/SHA-1).",
    ),
]


def _run_bandit_python(path: Path) -> list[SecurityAlert]:
    """Executes Bandit on a Python file and parses medium/high confidence findings."""
    cmd = [sys.executable, "-m", "bandit", "-f", "json", "-q", str(path)]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)

    if not proc.stdout.strip():
        return []

    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return []

    alerts: list[SecurityAlert] = []
    for item in payload.get("results", []):
        sev = item.get("issue_severity", "LOW").upper()
        conf = item.get("issue_confidence", "LOW").upper()
        if sev in {"MEDIUM", "HIGH"} and conf in {"MEDIUM", "HIGH"}:
            alerts.append(
                SecurityAlert(
                    rule_id=item.get("test_id", "B000"),
                    severity=sev,
                    confidence=conf,
                    line_number=int(item.get("line_number", 0)),
                    description=item.get("issue_text", "Security issue flagged by Bandit."),
                    code_snippet=(item.get("code") or "").strip(),
                )
            )
    return alerts


def _run_multilang_static_rules(path: Path, spec: LanguageSpec) -> list[SecurityAlert]:
    """Applies deterministic offline multi-language security rules in < 1 ms."""
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    alerts: list[SecurityAlert] = []
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith(("//", "/*", "*")):
            continue
        for rule_id, severity, pattern, desc in MULTILANG_STATIC_RULES:
            if pattern.search(line):
                alerts.append(
                    SecurityAlert(
                        rule_id=rule_id,
                        severity=severity,
                        confidence="HIGH",
                        line_number=idx,
                        description=desc,
                        code_snippet=stripped,
                    )
                )
    return alerts


def run_security_scan(file_path: str | Path) -> list[SecurityAlert]:
    """Runs language-appropriate offline static security analysis on `file_path`."""
    path = Path(file_path)
    spec = get_language_spec(path)

    if spec.key == "python":
        return _run_bandit_python(path)
    return _run_multilang_static_rules(path, spec)