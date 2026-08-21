"""Cybersecurity Plan Evaluator (CPE).

Public package entry for the DOE IIJA §40126 High-Risk Cybersecurity Plan
scoring toolkit.

What this package does
----------------------
Takes a filled High-Risk plan (PDF or plain text) that follows the same
section structure as ``fixtures/template_high_risk.txt``, extracts each
domain section, and scores every rubric criterion on a 0–4 scale via:

1. Deterministic rules (always)
2. Optional LLM rubric (Ollama / OpenAI-compatible)
3. Fine-tuned classifier (stub until labeled data exists)

Install exposes the ``cpe`` CLI (see ``cli.py``). Library callers typically
use ``pipeline.evaluate_plan``.

Versioning
----------
Bump ``__version__`` when releasing; keep in sync with ``pyproject.toml``.
"""

# Semantic version for the installed package / CLI help strings.
__version__ = "0.1.0"
