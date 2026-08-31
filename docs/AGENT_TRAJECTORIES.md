# Agent Trajectories

Every real run of the agent (`agent/auditor.py`, used by the CLI, the web
dashboard, and the GitHub Action) automatically logs each step it takes to
`trajectories.jsonl` (one JSON object per line), so the full instructions →
tool call → tool response → decision path is reproducible and inspectable.

## What gets logged, per file analyzed

For every file, there are exactly two logged steps:

1. **`analysis`** — the system prompt instructing the agent to act as a
   security reviewer, the file content sent as input, and the raw structured
   findings it returned.
2. **`verification`** — the system prompt instructing a second, skeptical
   pass to check the first pass's findings, the file + findings sent as
   input, and the raw verdicts (`confirmed` / `downgraded` / `false_positive`)
   it returned.

Each entry also records a timestamp and how long that call took.

## Why two steps matter for judging "Agent Solution & Engineering"

The verification step is where the "feedback that shaped its next step" lives:
the agent's own first-pass output becomes the input to a second, independent
reasoning pass, and that pass's verdict directly determines whether a finding
survives into the final report (see `agent/auditor.py`, the `if verdict ==
"false_positive": continue` line). This is a visible, inspectable checkpoint —
not a black box — and the trajectory log is what makes that checkpoint
auditable after the fact.

## How to generate a fresh trajectory log

```bash
export ANTHROPIC_API_KEY=your-key-here
export TRAJECTORY_LOG_PATH=eval/results/trajectories.jsonl
python cli/audit.py scan eval/test-cases --mode agent
```

This produces one line per (file, step) pair — for the 12-file test suite,
that's 24 entries (assuming every file has at least one initial finding to
verify; files with zero findings only produce an `analysis` entry).

## Reading a trajectory entry

```json
{
  "timestamp": "2026-08-30T14:02:11",
  "file": "eval/test-cases/python/01_sql_injection.py",
  "step": "analysis",
  "model": "claude-sonnet-4-6",
  "system_prompt": "You are a senior application security engineer...",
  "user_content_preview": "File: eval/test-cases/python/01_sql_injection.py\n\n```\n...",
  "raw_response": "[{\"line\": 21, \"vulnerability_type\": \"SQL Injection\", ...}]",
  "duration_seconds": 4.3
}
```

For the video and submission package, pick 2–3 representative entries — one
showing a `confirmed` finding, and one showing a `false_positive` verdict on
one of the `04_safe_looking_risky.*` test files — since that pair best
demonstrates the verification step actually doing its job.
