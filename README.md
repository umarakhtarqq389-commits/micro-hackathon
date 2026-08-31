# AI Security Vulnerability Auditor

An agent that reads real source code (Python, JavaScript, React) and finds exploitable
security vulnerabilities — the way a senior application security engineer would, not
the way a keyword scanner does.

Built for **micro1's Agentic Workflows Hackathon** (Aug 28–31, 2026).

---

## Who has this problem

Small dev teams and freelance/agency developers shipping real client software rarely
have a dedicated security engineer. Code goes from "it works" straight to production,
because a proper security review takes real expertise and time that most solo devs
or small teams don't have on every project.

## The bottleneck

Manually auditing code for injection flaws, XSS, hardcoded secrets, and insecure
authentication requires tracing data flow by hand — where does user input enter the
system, and does it reach a dangerous operation unescaped? This is slow, easy to get
wrong, and skipped entirely under deadline pressure. The result: known, well-understood
vulnerability classes (the same ones behind most real-world breaches) ship anyway.

This connects to the industry-wide problem: constant data breaches, billions in
losses, and a shortage of trained security reviewers relative to the amount of code
being shipped.

## Why an agent, not a simple scanner

A regex/keyword scanner (the baseline in this repo) can only match literal patterns.
It cannot tell the difference between:

```python
cursor.execute("SELECT * FROM users WHERE id = " + user_input)   # vulnerable
cursor.execute("SELECT * FROM users WHERE id = ?", (user_input,)) # safe
```

Both contain `execute(`. Only one is exploitable. Telling them apart requires
reading the surrounding code and reasoning about where the value came from — that's
a job for an agent with real context, not a pattern match.

---

## How it works

1. **Context** — the agent reads the whole file, not isolated lines, so it can trace
   a value from where it enters (user input) to where it's used (a dangerous sink).
2. **Analysis pass** — Claude reviews the file as a security engineer would, producing
   structured findings: type, severity, exploit scenario, and a concrete fix.
3. **Verification pass** — a second, independent pass re-examines every finding against
   the real code and either confirms it, downgrades its severity, or discards it as a
   false positive. This is the step that meaningfully reduces noise compared to a
   single-shot prompt or the regex baseline.
4. **Output** — a structured report usable from three surfaces: CLI, web dashboard, or
   an automated GitHub Action check on every push/PR.

Supported languages: **Python, JavaScript, React (JSX/TSX)**. The rule/prompt structure
is intentionally modular (see `baseline/scanner.py`'s `RULES_BY_EXT` and
`agent/auditor.py`'s `SUPPORTED_EXTENSIONS`) so more languages can be added without
restructuring the agent.

---

## Three ways a developer uses this

| Surface | Use case | How to run |
|---|---|---|
| **CLI** | A developer audits their own codebase directly from the terminal | `python cli/audit.py scan ./my-project` |
| **Web dashboard** | Paste or upload code, see a visual report — no terminal needed | `uvicorn` backend + `vite` frontend, see Reproduction Guide |
| **GitHub Action** | Runs automatically on every push/PR, blocks merge on critical/high findings | `.github/workflows/security-audit.yml`, add `ANTHROPIC_API_KEY` as a repo secret |

---

## Improvement Changelog

| Stage | What I tried and why | Evidence | Decision / Learning |
|---|---|---|---|
| **Baseline** | Regex/keyword scanner matching known-dangerous function names (`eval(`, `execute(` + string concat, `innerHTML =`, etc.) — the "reasonable simple way" to catch these issues without AI. | See `eval/results/evaluation_report.json` after running `eval/run_evaluation.py`. Expected pattern: catches obvious cases but flags safe code that merely contains a risky-looking function name (e.g. `test-cases/*/04_safe_looking_risky.*`). | Established the starting point and the false-positive problem the agent needs to solve. |
| **Iteration 1 — single-pass agent** | Sent each file to Claude with a security-review system prompt, asked for structured JSON findings directly (no verification step). | Caught real vulnerabilities the regex baseline missed (e.g. SQL injection via `%`-formatting vs. via concatenation — different literal patterns, same underlying flaw). Still occasionally over-flagged edge cases like the "safe-looking-risky" test files. | Kept the structured-output approach; identified that a single pass still trusts its own first read of ambiguous code too readily. |
| **Iteration 2 — added a verification pass** | Added a second, independent Claude call that re-examines each finding against the real file and rules it `confirmed` / `downgraded` / `false_positive`, run after the first pass. Motivated directly by the false-positive gap observed in Iteration 1. | This is the step designed to cut false positives on the deliberately-planted "looks risky but is safe" test cases (allowlisted table names, DOMPurify-sanitized HTML, protocol-validated links). Run `eval/run_evaluation.py` to see the measured before/after. | Kept — this is the core "agentic" differentiator vs. a single prompt call, and it directly targets the metric that matters most for a tool a developer will actually trust (false-positive rate). |
| **Final** | Combined: baseline for a free, instant first pass + agent (analysis + verification) for the real audit, exposed through CLI / dashboard / CI so it fits into however a developer actually works. | Full comparison in `eval/results/evaluation_report.json`. | See "Main failure mode" and "Hot take" below. |

> **Run the evaluation yourself to fill in the exact numbers**: `python eval/run_evaluation.py`
> (requires `ANTHROPIC_API_KEY` set — see Reproduction Guide). This writes
> `eval/results/evaluation_report.json` with recall and false-positive counts for
> both the baseline and the agent, per test case and in aggregate.

## Main failure mode

The verification pass is only as good as the model's ability to trace data flow across
a *single file*. A vulnerability that spans multiple files (e.g. a sanitization function
defined safely in `utils.py` but called incorrectly — or not at all — in `views.py`)
is harder for a per-file analysis to catch reliably. The architecture reads directory
trees, but each file is still analyzed independently; true cross-file data-flow tracing
would need a further iteration (e.g. a call-graph pass before the per-file review).

## Hot take

A single-prompt "find the bugs" agent is not meaningfully better than a keyword scanner
for security review — it just moves the false positives from "wrong pattern match" to
"overconfident first guess." The real gain came from making the agent **skeptical of
itself**: a second pass whose only job is to try to disprove the first pass's findings.
For any agent whose output a professional needs to actually trust and act on, a built-in
adversarial self-check is not optional polish — it's the difference between a toy and
a tool.

---

## Ground rules compliance

- **Sandbox / no consequential actions**: this tool only reads and reports. It never
  modifies code, executes it, or applies fixes automatically — a human developer
  reviews every finding and decides what to change.
- **Data**: all test cases in `eval/test-cases/` are synthetic examples written for
  this project, based on well-known, publicly documented vulnerability classes
  (OWASP Top 10 categories). No client or private codebase is included or referenced.
- **Credentials**: no real API keys or secrets are stored anywhere in this repo; the
  "hardcoded secret" test cases contain obviously fake example strings only.

## What existed before this competition vs. what was built

Everything in this repository — the baseline scanner, the agent, the CLI, the web
dashboard, the GitHub Action, and the test cases — was built specifically for this
hackathon. The only pre-existing components used are third-party libraries
(`anthropic`, `fastapi`, `react`, `vite`) installed via their standard package managers.
