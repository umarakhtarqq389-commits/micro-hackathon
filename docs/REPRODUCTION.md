# Reproduction Guide

Written for someone starting from a clean environment with nothing installed
beyond Python 3.11+ and Node.js 18+.

---

## 1. Setup

```bash
git clone <your-repo-url>
cd security-auditor

# Python dependencies (agent, baseline, CLI, web backend)
pip install -r requirements.txt

# Set your Claude API key (get one at https://console.anthropic.com)
cp .env.example .env
# edit .env and paste your key, then:
export ANTHROPIC_API_KEY=your-key-here
```

**Versions used during development:** Python 3.11, Node.js 18, `anthropic` SDK ≥0.40.0,
model `claude-sonnet-4-6`.

---

## 2. Run the baseline scanner (no API key needed, instant, $0)

```bash
python baseline/scanner.py eval/test-cases/python/01_sql_injection.py
```

Expected output: a JSON object with `total_findings` and a `findings` array.
This is the "simple baseline" — pattern matching only, no reasoning.

---

## 3. Run the AI agent (requires ANTHROPIC_API_KEY)

```bash
python cli/audit.py scan eval/test-cases/python/01_sql_injection.py --mode agent
```

Expected output: a colored terminal report with severity, explanation, exploit
scenario, and suggested fix for each real finding. Approximate runtime: 5–15
seconds per file (two Claude API calls: analysis + verification). Approximate
cost: ~$0.01–0.03 per file at current Sonnet pricing.

To scan an entire directory:

```bash
python cli/audit.py scan eval/test-cases/python --mode agent --out report.json
```

To run baseline and agent side by side on the same target:

```bash
python cli/audit.py scan eval/test-cases/python --mode both
```

---

## 4. Run the full evaluation (baseline vs. agent, all 12 test cases)

```bash
python eval/run_evaluation.py
```

This scans every file in `eval/test-cases/` with both the baseline and the
agent, scores each against `eval/test-cases/answer_key.json`, and writes
`eval/results/evaluation_report.json` with:
- recall (real vulnerabilities correctly found) for baseline and agent
- false positives (safe code incorrectly flagged) for baseline and agent
- per-file breakdown

Expected runtime: ~2–4 minutes total (12 files × 2 API calls each for the
agent pass). Expected cost: ~$0.20–0.35 for the full run.

**What "good" looks like:** the agent should show comparable or better recall
than the baseline on the 8 genuinely vulnerable files, and a lower
false-positive count on the 4 "safe-looking-but-safe" files
(`*/04_safe_looking_risky.*`).

---

## 5. Run the web dashboard

**Backend:**
```bash
cd web/backend
pip install -r ../../requirements.txt   # if not already installed
export ANTHROPIC_API_KEY=your-key-here
uvicorn main:app --reload --port 8000
```

**Frontend (separate terminal):**
```bash
cd web/frontend
npm install
npm run dev
```

Open http://localhost:5173 — paste code (a sample is pre-filled), click
"Run Scan," and see results rendered as cards, color-coded by severity.

---

## 6. Set up the GitHub Action (CI integration)

1. Push this repository to GitHub.
2. Go to **Settings → Secrets and variables → Actions → New repository secret**.
3. Name it `ANTHROPIC_API_KEY`, paste your key, save.
4. The workflow at `.github/workflows/security-audit.yml` runs automatically
   on every push/PR to `main`/`master`, scanning the `./src` directory (adjust
   the path in the workflow file to match your project's source folder).
5. It fails the build if any `critical` or `high` severity finding is
   confirmed, and uploads the full JSON report as a build artifact.

---

## Data used

All test cases in `eval/test-cases/` are original files written for this
project, modeling well-known OWASP Top 10 vulnerability classes (SQL
injection, XSS, command injection, hardcoded credentials, insecure
deserialization). No real client code, private data, or real credentials are
included anywhere in this repository — the "secret" values in test cases are
clearly fake placeholder strings.
