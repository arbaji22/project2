"""Shared Pydantic models for every evaluation stage.

Design goal
-----------
Rules, LLM, classifier (future), and the ensemble all speak the **same**
report shape. That lets ``pipeline.py`` merge stages without special cases
per backend, and lets ``cpe export-labels`` flatten scores for training.

Score philosophy
----------------
We do **not** emit a single accept/reject. Each criterion gets a
``ScoreLevel`` band (0–4). Domain means and overall mean are derived
aggregates for dashboards / triage only.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Severity(str, Enum):
    """How serious a ``Finding`` is for human review / hard-fail logic."""

    info = "info"  # FYI only
    warning = "warning"  # Reviewer should look; does not alone hard-fail
    fail = "fail"  # Can contribute to report.hard_fail when code is allowlisted


class ScoreLevel(str, Enum):
    """Per-criterion quality band (multi-score, not binary accept/reject)."""

    missing = "missing"  # blank / boilerplate / unfilled template prompt
    inadequate = "inadequate"  # some text but fails key rubric signals
    partial = "partial"  # some expected signals met
    adequate = "adequate"  # meets expected signals at a credible high level
    strong = "strong"  # specific, actionable, well tied to the project


# Numeric mirror of ScoreLevel for means / sorting / training targets.
SCORE_NUMERIC = {
    ScoreLevel.missing: 0,
    ScoreLevel.inadequate: 1,
    ScoreLevel.partial: 2,
    ScoreLevel.adequate: 3,
    ScoreLevel.strong: 4,
}


class Finding(BaseModel):
    """A discrete issue or note attached to a stage, domain, or criterion.

    ``code`` is a stable machine id (e.g. MISSING_DOMAIN) used by hard-fail
    filters in ``pipeline._hard_fail_reasons``. ``message`` is human-readable.
    """

    code: str
    severity: Severity
    message: str
    criterion_id: str | None = None  # set when the finding is criterion-scoped
    domain_id: str | None = None  # set when the finding is domain-scoped


class CriterionScore(BaseModel):
    """One rubric row's score for one plan (the atomic training label unit)."""

    criterion_id: str  # e.g. "asset_mgmt.it_inventory" — matches domains.py
    domain_id: str  # parent domain id
    score: ScoreLevel  # categorical band
    numeric: int = Field(ge=0, le=4)  # must stay aligned with SCORE_NUMERIC
    rationale: str = ""  # short explanation for reviewers / debugging
    signals_met: list[str] = Field(default_factory=list)  # what we saw
    signals_missing: list[str] = Field(default_factory=list)  # what we expected
    # Provenance: "rules" | "llm" | "ensemble" | "human" (future label edits)
    source: str = ""


class DomainScore(BaseModel):
    """Roll-up of all criterion scores for one template domain section."""

    domain_id: str
    title: str  # display title from the DOE template
    criterion_scores: list[CriterionScore]
    mean_numeric: float = 0.0  # average of criterion numerics (0–4)
    findings: list[Finding] = Field(default_factory=list)
    present: bool = True  # False if the section heading was not found
    word_count: int = 0  # words in scoring text (comments already stripped)
    excerpt: str = ""  # short preview for CLI / JSON browsing
    # Side comments under this section (e.g. "Comment 11.6: …").
    # Preserved for reviewers but NEVER fed into scoring text.
    comments: list[dict[str, str | None]] = Field(default_factory=list)


class StageResult(BaseModel):
    """Output of one pipeline stage (rules, llm_rubric, or classifier)."""

    stage: str  # stable name: "rules" | "llm_rubric" | "finetuned_classifier"
    ran: bool = True  # False when skipped (provider off, --skip-llm, untrained)
    skipped_reason: str | None = None
    findings: list[Finding] = Field(default_factory=list)  # stage-level findings
    domain_scores: list[DomainScore] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)  # provider, counts, etc.


class EvaluationReport(BaseModel):
    """Top-level multi-score output for one submitted plan.

    This is what ``cpe evaluate -o report.json`` writes and what the CLI tables
    summarize. ``stages`` keeps raw per-stage outputs for audit; ``domain_scores``
    is the ensembled view used for display and labels.
    """

    source_path: str  # absolute path of the evaluated file
    # Timestamp of this run (UTC). Useful when re-scoring the same plan later.
    evaluated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    project_title: str | None = None  # from "Project Title:" metadata line
    sponsoring_office: str | None = None  # from "Sponsoring Program Office:"
    stages: list[StageResult] = Field(default_factory=list)
    domain_scores: list[DomainScore] = Field(default_factory=list)  # ensembled
    overall_mean: float | None = None  # mean of domain means
    hard_fail: bool = False  # True if hard_fail_reasons non-empty
    hard_fail_reasons: list[str] = Field(default_factory=list)
    summary: str = ""  # one-line CLI summary string

    def to_label_record(self) -> dict[str, Any]:
        """Flatten criterion scores for supervised training / human review.

        Shape::

            {
              "source_path": "...",
              "project_title": "...",
              "overall_mean": 2.4,
              "hard_fail": false,
              "labels": {
                "asset_mgmt.it_inventory": {"score": "adequate", "numeric": 3},
                ...
              }
            }

        Humans should edit ``labels`` before treating them as ground truth.
        """
        return {
            "source_path": self.source_path,
            "project_title": self.project_title,
            "overall_mean": self.overall_mean,
            "hard_fail": self.hard_fail,
            "labels": {
                cs.criterion_id: {
                    "score": cs.score.value,
                    "numeric": cs.numeric,
                }
                for ds in self.domain_scores
                for cs in ds.criterion_scores
            },
        }
