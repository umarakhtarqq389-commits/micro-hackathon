"""
Baseline Security Scanner
==========================
This is the "simple baseline" required by the hackathon rules: a reasonable,
basic way to find security issues WITHOUT an AI agent. It uses plain regex
pattern matching against known-dangerous function calls / code shapes.

It has no understanding of context, so it will:
  - flag safe code that merely LOOKS dangerous (false positives)
  - miss vulnerabilities that don't match a known literal pattern (false negatives)
  - give no explanation beyond "this pattern is risky"

This is intentional. The whole point of the hackathon submission is to show
how much the AI agent (agent/auditor.py) improves over this baseline.
"""

import re
import os
import json
from dataclasses import dataclass, asdict
from typing import List


@dataclass
class Finding:
    file: str
    line: int
    rule_id: str
    message: str
    severity: str  # low | medium | high | critical (guessed, not reasoned)
    code_snippet: str


# Very simple regex rules per language. Each tuple:
# (rule_id, regex, message, severity)
PYTHON_RULES = [
    ("PY-SQLI", r"execute\s*\(\s*[\"'].*%s.*[\"']\s*%", "Possible SQL injection via string formatting", "high"),
    ("PY-SQLI2", r"execute\s*\(\s*f[\"']", "Possible SQL injection via f-string in execute()", "high"),
    ("PY-EVAL", r"\beval\s*\(", "Use of eval() can execute arbitrary code", "critical"),
    ("PY-EXEC", r"\bexec\s*\(", "Use of exec() can execute arbitrary code", "critical"),
    ("PY-OSSYSTEM", r"os\.system\s*\(", "Use of os.system() may allow command injection", "high"),
    ("PY-SUBPROC-SHELL", r"subprocess\.\w+\([^)]*shell\s*=\s*True", "subprocess with shell=True may allow command injection", "high"),
    ("PY-HARDCODED-SECRET", r"(password|secret|api_key|apikey|token)\s*=\s*[\"'][^\"']{4,}[\"']", "Possible hardcoded credential", "medium"),
    ("PY-PICKLE", r"pickle\.loads?\s*\(", "Unpickling untrusted data can execute arbitrary code", "high"),
    ("PY-YAML-LOAD", r"yaml\.load\s*\((?!.*Loader)", "yaml.load without a safe Loader can execute arbitrary code", "medium"),
]

JS_RULES = [
    ("JS-EVAL", r"\beval\s*\(", "Use of eval() can execute arbitrary code", "critical"),
    ("JS-INNERHTML", r"\.innerHTML\s*\+?=", "Direct innerHTML assignment may allow XSS", "high"),
    ("JS-DOCWRITE", r"document\.write\s*\(", "document.write() may allow XSS", "medium"),
    ("JS-SQLI", r"query\s*\(\s*[\"'`].*\+", "Possible SQL injection via string concatenation in query()", "high"),
    ("JS-HARDCODED-SECRET", r"(password|secret|api[_-]?key|token)\s*[:=]\s*[\"'][^\"']{4,}[\"']", "Possible hardcoded credential", "medium"),
    ("JS-NEWFUNC", r"new\s+Function\s*\(", "new Function() can execute arbitrary code", "critical"),
    ("JS-CHILDPROC", r"child_process", "Use of child_process may allow command injection", "medium"),
]

REACT_RULES = JS_RULES + [
    ("REACT-DANGEROUSHTML", r"dangerouslySetInnerHTML", "dangerouslySetInnerHTML may allow XSS if input is not sanitized", "high"),
    ("REACT-HREF-JS", r"href\s*=\s*{?[\"']javascript:", "javascript: URI in href may allow XSS", "high"),
]

RULES_BY_EXT = {
    ".py": PYTHON_RULES,
    ".js": JS_RULES,
    ".jsx": REACT_RULES,
    ".ts": JS_RULES,
    ".tsx": REACT_RULES,
}


def scan_file(path: str) -> List[Finding]:
    ext = os.path.splitext(path)[1]
    rules = RULES_BY_EXT.get(ext)
    if not rules:
        return []

    findings = []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        lines = f.readlines()

    for lineno, line in enumerate(lines, start=1):
        for rule_id, pattern, message, severity in rules:
            # Case-insensitive: a "reasonable basic" scanner should at least
            # match ADMIN_PASSWORD as well as admin_password. This keeps the
            # baseline fair rather than a strawman.
            if re.search(pattern, line, re.IGNORECASE):
                findings.append(
                    Finding(
                        file=path,
                        line=lineno,
                        rule_id=rule_id,
                        message=message,
                        severity=severity,
                        code_snippet=line.strip(),
                    )
                )
    return findings


def scan_path(target: str) -> List[Finding]:
    all_findings = []
    if os.path.isfile(target):
        all_findings.extend(scan_file(target))
    else:
        for root, _, files in os.walk(target):
            if "node_modules" in root or ".git" in root:
                continue
            for fname in files:
                fpath = os.path.join(root, fname)
                all_findings.extend(scan_file(fpath))
    return all_findings


def main():
    import sys
    if len(sys.argv) < 2:
        print("Usage: python scanner.py <file_or_directory>")
        sys.exit(1)

    target = sys.argv[1]
    findings = scan_path(target)
    result = {
        "tool": "baseline-regex-scanner",
        "target": target,
        "total_findings": len(findings),
        "findings": [asdict(f) for f in findings],
    }
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
