"""
Evaluation Harness
===================
Runs BOTH the baseline regex scanner and the AI agent against the same
12 test cases (eval/test-cases/) and scores each against the ground-truth
answer key (eval/test-cases/answer_key.json).

Metrics reported, matching the hackathon's requested format:
  - Primary outcome: Recall (real vulnerabilities correctly found) and
    False Positive count (safe code incorrectly flagged as dangerous)
  - Human time per task: not directly measurable here, reported as N/A —
    see README for the manual-review time estimate instead
  - Cost per task: API cost for the agent run vs. $0 for baseline

Usage:
  python run_evaluation.py
"""

import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from baseline.scanner import scan_path
from agent.auditor import audit_path

TEST_CASES_DIR = os.path.join(os.path.dirname(__file__), "test-cases")
ANSWER_KEY_PATH = os.path.join(TEST_CASES_DIR, "answer_key.json")
RESULTS_DIR = os.path.join(os.path.dirname(__file__), "results")

# Rough Claude Sonnet pricing used only to report an estimated cost per file.
# Two calls per file (analysis + verification), small files -> small token counts.
EST_COST_PER_FILE_USD = 0.02


def load_answer_key():
    with open(ANSWER_KEY_PATH) as f:
        return json.load(f)["cases"]


def line_matches(finding_line, expected_line, tolerance=2):
    return abs(finding_line - expected_line) <= tolerance


def score_baseline(case, findings_for_file):
    expected = case["expected_vulnerabilities"]
    traps = case["expected_false_positive_traps"]

    matched = 0
    for exp in expected:
        if any(line_matches(f.line, exp["line"]) for f in findings_for_file):
            matched += 1

    # Baseline has no concept of "false positive trap awareness" — count any
    # finding in a file with zero expected vulnerabilities as a false positive.
    false_positives = len(findings_for_file) if not expected else 0

    return {
        "expected": len(expected),
        "found": matched,
        "recall": round(matched / len(expected), 2) if expected else None,
        "false_positives": false_positives,
        "trap_awareness": "n/a (baseline has no context reasoning)" if traps else None,
    }


def score_agent(case, findings_for_file):
    expected = case["expected_vulnerabilities"]
    traps = case["expected_false_positive_traps"]

    matched = 0
    for exp in expected:
        if any(line_matches(f.line, exp["line"]) for f in findings_for_file):
            matched += 1

    false_positives = len(findings_for_file) if not expected else 0

    return {
        "expected": len(expected),
        "found": matched,
        "recall": round(matched / len(expected), 2) if expected else None,
        "false_positives": false_positives,
        "trap_awareness": f"{len(traps)} trap(s) in file, agent flagged {false_positives}" if traps else None,
    }


def run():
    cases = load_answer_key()
    os.makedirs(RESULTS_DIR, exist_ok=True)

    baseline_summary = {"total_expected": 0, "total_found": 0, "total_false_positives": 0}
    agent_summary = {"total_expected": 0, "total_found": 0, "total_false_positives": 0}

    per_case_results = []
    agent_call_count = 0
    start_time = time.time()

    for case in cases:
        rel_path = case["file"]
        abs_path = os.path.join(TEST_CASES_DIR, rel_path)
        print(f"Scanning {rel_path} ...")

        baseline_findings = scan_path(abs_path)
        agent_findings = audit_path(abs_path)
        agent_call_count += 1

        b_score = score_baseline(case, baseline_findings)
        a_score = score_agent(case, agent_findings)

        baseline_summary["total_expected"] += b_score["expected"]
        baseline_summary["total_found"] += b_score["found"]
        baseline_summary["total_false_positives"] += b_score["false_positives"]

        agent_summary["total_expected"] += a_score["expected"]
        agent_summary["total_found"] += a_score["found"]
        agent_summary["total_false_positives"] += a_score["false_positives"]

        per_case_results.append(
            {
                "file": rel_path,
                "baseline": b_score,
                "agent": a_score,
            }
        )

    elapsed = round(time.time() - start_time, 1)

    baseline_recall = (
        round(baseline_summary["total_found"] / baseline_summary["total_expected"], 2)
        if baseline_summary["total_expected"]
        else None
    )
    agent_recall = (
        round(agent_summary["total_found"] / agent_summary["total_expected"], 2)
        if agent_summary["total_expected"]
        else None
    )

    report = {
        "test_cases": len(cases),
        "elapsed_seconds": elapsed,
        "baseline": {
            **baseline_summary,
            "recall": baseline_recall,
            "cost_usd": 0.0,
        },
        "agent": {
            **agent_summary,
            "recall": agent_recall,
            "estimated_cost_usd": round(EST_COST_PER_FILE_USD * agent_call_count, 2),
        },
        "per_case": per_case_results,
    }

    out_path = os.path.join(RESULTS_DIR, "evaluation_report.json")
    with open(out_path, "w") as f:
        json.dump(report, f, indent=2)

    print("\n=== SUMMARY ===")
    print(f"Test cases: {len(cases)}")
    print(f"Baseline  -> recall: {baseline_recall}, false positives: {baseline_summary['total_false_positives']}")
    print(f"Agent     -> recall: {agent_recall}, false positives: {agent_summary['total_false_positives']}")
    print(f"Full report written to {out_path}")


if __name__ == "__main__":
    run()
