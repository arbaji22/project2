"""Stage 3 placeholder: multi-head fine-tuned classifier.

STATUS: Not implemented. The pipeline always records this stage as skipped.

Why it exists
-------------
Rules catch structural / keyword gaps. The LLM adds nuanced rubric judgment.
A fine-tuned classifier is the long-term path for:

* Faster / cheaper scoring than LLM on every plan
* Consistent scores aligned to *human-reviewed* labels
* Offline use without calling an external chat API

Do not train until you have human-reviewed multi-score labels from real
plans that follow ``fixtures/template_high_risk.txt`` (via
``cpe evaluate --labels-out`` + review, then ``cpe export-labels``).

Suggested approach (when ready)
-------------------------------
1. Collect N labeled plans as JSONL via ``cpe export-labels``.
2. For each ``criterion_id``, train a 5-way ``ScoreLevel`` classification head
   on that domain's section text (or chunked full-doc text).
3. Encoder options: DeBERTa-v3-base or ModernBERT. RoBERTa works but the
   512-token limit means you should feed **per-section** input, not whole PDFs.
4. At inference, emit the same ``CriterionScore`` schema as rules/LLM so
   ``pipeline._prefer_llm_else_rules`` (or a future 3-way ensemble) stays stable.

Until then, ``evaluate_classifier_stub`` returns ``ran=False``.
"""

from __future__ import annotations

from cyber_plan_evaluator.schema import StageResult


def evaluate_classifier_stub() -> StageResult:
    """Return a skipped StageResult so the report always documents Stage 3.

    Callers (``pipeline.evaluate_plan``) currently inline a similar StageResult
    rather than calling this helper; keep this function for future wiring and
    unit tests that want a stable "not trained" object.
    """
    return StageResult(
        stage="finetuned_classifier",
        ran=False,
        skipped_reason="Classifier not trained. See module docstring.",
    )
