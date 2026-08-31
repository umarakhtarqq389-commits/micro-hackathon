#!/usr/bin/env python3
"""
AI Security Auditor — CLI
===========================
Terminal tool a developer runs directly against their own codebase.

Usage:
  python cli/audit.py scan <path> [--mode agent|baseline|both] [--out report.json]

Examples:
  python cli/audit.py scan ./my-project
  python cli/audit.py scan ./my-project --mode both --out report.json
"""

import argparse
import json
import os
import sys
from dataclasses import asdict

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from baseline.scanner import scan_path
from agent.auditor import audit_path

SEVERITY_COLOR = {
    "critical": "\033[91m",  # red
    "high": "\033[93m",      # yellow
    "medium": "\033[94m",    # blue
    "low": "\033[92m",       # green
}
RESET = "\033[0m"


def print_agent_findings(findings, target):
    if not findings:
        print(f"\n✅ No vulnerabilities found in {target}\n")
        return

    print(f"\n🔍 {len(findings)} finding(s) in {target}\n")
    for f in findings:
        color = SEVERITY_COLOR.get(f.severity, "")
        print(f"{color}[{f.severity.upper()}]{RESET} {f.vulnerability_type} — {f.file}:{f.line}")
        print(f"    Why: {f.explanation}")
        print(f"    Exploit: {f.exploit_scenario}")
        print(f"    Fix: {f.suggested_fix}")
        print(f"    Code: {f.code_snippet.strip()}")
        print()


def print_baseline_findings(findings, target):
    if not findings:
        print(f"\n✅ Baseline found no pattern matches in {target}\n")
        return

    print(f"\n🔍 Baseline: {len(findings)} pattern match(es) in {target}\n")
    for f in findings:
        color = SEVERITY_COLOR.get(f.severity, "")
        print(f"{color}[{f.severity.upper()}]{RESET} {f.rule_id} — {f.file}:{f.line}")
        print(f"    {f.message}")
        print(f"    Code: {f.code_snippet}")
        print()


def main():
    parser = argparse.ArgumentParser(description="AI Security Vulnerability Auditor")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser("scan", help="Scan a file or directory")
    scan_parser.add_argument("path", help="File or directory to scan")
    scan_parser.add_argument(
        "--mode", choices=["agent", "baseline", "both"], default="agent",
        help="Which scanner to run (default: agent)"
    )
    scan_parser.add_argument("--out", help="Write JSON report to this path")

    args = parser.parse_args()

    if args.command == "scan":
        if not os.path.exists(args.path):
            print(f"Error: path not found: {args.path}")
            sys.exit(1)

        report = {"target": args.path}

        if args.mode in ("baseline", "both"):
            baseline_findings = scan_path(args.path)
            print_baseline_findings(baseline_findings, args.path)
            report["baseline"] = [asdict(f) for f in baseline_findings]

        if args.mode in ("agent", "both"):
            print("Running AI agent analysis (this calls the Claude API, may take a moment per file)...")
            agent_findings = audit_path(args.path)
            print_agent_findings(agent_findings, args.path)
            report["agent"] = [asdict(f) for f in agent_findings]

        if args.out:
            with open(args.out, "w") as f:
                json.dump(report, f, indent=2)
            print(f"Report written to {args.out}")


if __name__ == "__main__":
    main()
