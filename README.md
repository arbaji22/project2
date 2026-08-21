# Cybersecurity Plan Evaluator (CPE)

Multi-stage evaluation of **DOE IIJA Section 40126 High-Risk Cybersecurity Plans**.

Plans are scored **per domain × per criterion** (0–4 bands), not with a single accept/reject label. The tool is a local Python CLI (`cpe`) designed for reviewers and for building a labeled dataset toward a future fine-tuned classifier.

---

## Real plans (production path)

Point `cpe evaluate` at any real PDF or text export whose domain **section titles** match `fixtures/template_high_risk.txt` (Asset/Change/Config, Threat & Vulnerability, Risk Management, IAM, Situational Awareness, Event & Incident Response, Supply Chain, Training, Architecture, Program Management).

```bash
# Rules-only score of a real submission
cpe evaluate /path/to/real_high_risk_plan.pdf --skip-llm -o outputs/real.json

# Or with local Ollama (preferred for sensitive plans)
cpe evaluate /path/to/real_high_risk_plan.pdf -o outputs/real_llm.json
```

Put working copies under `data/raw/` (gitignored). Do not commit FOIA-exempt or otherwise sensitive plans.

The only checked-in fixture is the blank template structure (`template_high_risk.txt`) for extraction/rubric tests.

---

## Pipeline

| Stage | Module | What it does | Status |
|-------|--------|--------------|--------|
| **Extract** | `extract.py` | PDF/TXT → metadata + domain sections; strips `Comment N.N:` from scoring text | Implemented |
| **1. Rules** | `rules.py` | Missing domains, short/boilerplate text, keyword signals | Implemented (always on) |
| **2. LLM rubric** | `llm_rubric.py` | Scores each criterion via OpenAI-compatible API (Ollama or OpenAI) | Implemented (opt-in) |
| **3. Classifier** | `classifier.py` | Multi-head model on human labels | **Stub** — needs labeled data |
| **Ensemble** | `pipeline.py` | Prefer LLM scores; rules hard-override when text is `missing` | Implemented |

```
Real High-Risk plan (.pdf / .txt / .md)
        │
        ▼
  extract.parse_plan()
        │
        ├──► rules.evaluate_rules()          [always]
        ├──► llm_rubric.evaluate_llm()       [if CPE_LLM_PROVIDER=ollama|openai]
        └──► classifier stub                 [skipped until trained]
                │
                ▼
        pipeline ensemble → EvaluationReport
                │
                ├── CLI tables
                ├── optional JSON (-o)
                └── optional labels (--labels-out)
```

---

## Score scale (per criterion)

| Level | Numeric | Meaning |
|-------|---------|---------|
| `missing` | 0 | Blank / template boilerplate |
| `inadequate` | 1 | Present but fails key signals |
| `partial` | 2 | Incomplete |
| `adequate` | 3 | Meets expected signals |
| `strong` | 4 | Specific, actionable, well-tied to the project |

Notes:

- Rules never award `strong` (max is `adequate`).
- Domain `mean_numeric` and report `overall_mean` are averages for triage only.
- `hard_fail` is set from structural rules findings (missing title/domains, too-short/boilerplate sections, etc.).

---

## Quick start

Requires **Python 3.11+**.

```bash
cd /path/to/grip-main
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

# Inspect the rubric encoded from the High-Risk template
cpe list-rubric

# Evaluate a REAL plan (this is the normal workflow)
cpe evaluate path/to/your_plan.pdf --skip-llm -o outputs/your_plan.json

# Optional: score the blank template (expect hard-fail / low scores)
cpe evaluate fixtures/template_high_risk.txt --skip-llm -o outputs/template.json

pytest
```

### Optional LLM stage (local via Ollama)

```bash
cp .env.example .env
# CPE_LLM_PROVIDER=ollama
# CPE_LLM_MODEL=llama3.1
# CPE_LLM_BASE_URL=http://localhost:11434/v1

ollama pull llama3.1
cpe evaluate path/to/your_plan.pdf -o outputs/your_plan_llm.json
```

For OpenAI (or any remote OpenAI-compatible host):

```bash
CPE_LLM_PROVIDER=openai
CPE_LLM_BASE_URL=https://api.openai.com/v1
CPE_LLM_API_KEY=sk-...
CPE_LLM_MODEL=gpt-4o-mini
```

**Privacy:** these plans can be FOIA-exempt / sensitive. Prefer Ollama or another local endpoint for real submissions.

---

## Configuration (`CPE_*`)

Loaded from environment and optional `.env` (`config.py`).

| Variable | Default | Meaning |
|----------|---------|---------|
| `CPE_LLM_PROVIDER` | `none` | `none` \| `ollama` \| `openai` |
| `CPE_LLM_BASE_URL` | `http://localhost:11434/v1` | OpenAI-compatible base URL |
| `CPE_LLM_MODEL` | `llama3.1` | Model name |
| `CPE_LLM_API_KEY` | `ollama` | Bearer token (required for OpenAI) |
| `CPE_LLM_TIMEOUT_S` | `120` | HTTP timeout seconds |
| `CPE_LLM_MAX_SECTION_CHARS` | `6000` | Truncate each domain before prompting |

`--skip-llm` forces Stage 2 off regardless of provider.

---

## CLI reference

```bash
# Full evaluation
cpe evaluate <path> [--skip-llm] [-o report.json] [--labels-out labels.json]

# Flatten a prior report into a training record
cpe export-labels report.json -o data/labeled/dataset.jsonl

# Print domain × criterion rubric
cpe list-rubric
```

---

## Project layout

```
grip-main/
  README.md                 # this file
  pyproject.toml            # package + `cpe` entrypoint
  .env.example              # LLM settings template
  src/cyber_plan_evaluator/
    __init__.py             # version
    config.py               # CPE_* settings
    schema.py               # Pydantic report models
    domains.py              # Rubric (10 domains, ~53 criteria)
    extract.py              # PDF/TXT section extraction
    rules.py                # Stage 1
    llm_rubric.py           # Stage 2
    classifier.py           # Stage 3 stub
    pipeline.py             # Orchestration + ensemble
    cli.py                  # `cpe` commands
  fixtures/
    README.md               # what each fixture is for
    template_high_risk.txt  # blank template structure (gold standard)
  tests/                    # pytest (uses template + inline fixtures)
  data/raw/                 # drop real plans here locally (gitignored)
  data/labeled/             # human-reviewed labels (gitignored)
```

Every source module has detailed comments describing intent, inputs, and edge cases.

---

## Building a labeled training set (toward Stage 3)

1. Score real plans (rules-only is fine for a first pass):

   ```bash
   cpe evaluate data/raw/plan_a.pdf --skip-llm -o outputs/plan_a.json --labels-out data/labeled/plan_a.json
   ```

2. Have a human edit the scores in the label JSON (ground truth).

3. Append to a dataset:

   ```bash
   cpe export-labels outputs/plan_a.json -o data/labeled/dataset.jsonl
   ```

4. Implement training in `src/cyber_plan_evaluator/classifier.py` (multi-head encoder over section text — see module docstring). Emit the same `CriterionScore` schema so the ensemble stays unchanged.

---

## What “following the template” means for real reports

Extraction matches **domain titles**, not letter prefixes (`a.` / `c.` / roman numerals can vary across PDF exports). Your real plans should keep recognizable headings such as:

- Asset, Change, and Configuration Management  
- Threat and Vulnerability Management  
- Risk Management  
- Identity and Access Management  
- Situational Awareness  
- Event and Incident Response…  
- Supply Chain and Third-Party…  
- Training / Workforce Training…  
- Cybersecurity Architecture  
- Cybersecurity Program Management  

Also fill **Project Title:** (and ideally **Sponsoring Program Office:**) on the cover fields — missing title is a hard fail.

Supported inputs: `.pdf`, `.txt`, `.md`. **DOCX is not supported** — export to PDF or text first.

---

## Tests

```bash
pytest
```

| Test file | Focus |
|-----------|--------|
| `test_extract_template.py` | Template structure vs rubric counts |
| `test_rules.py` | Blank-template hard-fail + label shape |
| `test_comments.py` | Comment stripping / preservation |

---

## Known gaps / next owners

- Stage 3 classifier not trained (no labeled corpus in-repo by design)
- No web UI, HTTP API, auth, or database
- No CI workflows in this tree
- README previously said `cd project1` — use this repo root instead
- Real plans with heavily altered headings may miss domains (`MISSING_DOMAIN`) — keep titles aligned with `template_high_risk.txt`

---

## License / sensitivity

Treat real plan content as potentially sensitive. Prefer local models, keep `data/raw` and `data/labeled` out of git (already ignored), and review before sharing JSON reports.
