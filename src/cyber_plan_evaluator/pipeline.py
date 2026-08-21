"""Pipeline orchestration: extract → rules → optional LLM → ensemble report.

This is the main library entrypoint used by the CLI (``cpe evaluate``).

Flow
----
1. ``extract.parse_plan`` — PDF/TXT → domain sections + metadata
2. ``rules.evaluate_rules`` — always runs (fast, deterministic)
3. ``llm_rubric.evaluate_llm`` — unless ``skip_llm`` or provider is ``none``
4. Classifier stage — stubbed (``ran=False``) until labeled data exists
5. Ensemble — prefer LLM criterion scores; rules can hard-override "missing"
6. Hard-fail aggregation — selected rules findings become ``hard_fail_reasons``

Real plans vs sample fixtures
-----------------------------
Production inputs are filled High-Risk plans that follow the same domain
headings as ``fixtures/template_high_risk.txt``.
"""

from __future__ import annotations

from pathlib import Path

from cyber_plan_evaluator.config import Settings, get_settings
from cyber_plan_evaluator.domains import DOMAINS
from cyber_plan_evaluator.extract import parse_plan
from cyber_plan_evaluator.llm_rubric import evaluate_llm
from cyber_plan_evaluator.rules import evaluate_rules
from cyber_plan_evaluator.schema import (
    SCORE_NUMERIC,
    CriterionScore,
    DomainScore,
    EvaluationReport,
    Finding,
    ScoreLevel,
    Severity,
    StageResult,
)


def _prefer_llm_else_rules(
    rules: StageResult, llm: StageResult
) -> list[DomainScore]:
    """Merge Stage 1 + Stage 2 into the final per-domain score list.

    Policy
    ------
    * If the LLM ran and produced criterion scores for a domain, prefer those.
    * Always attach rules findings when both stages scored the domain.
    * Hard override: if rules scored a criterion ``missing`` but the LLM said
      ``adequate`` or ``strong``, force the ensemble score down to ``inadequate``.
      Rationale: blank/boilerplate text should never look "good" just because
      an LLM hallucinated substance.

    If the LLM did not run (or failed for a domain), fall back to rules scores.
    """
    # Index by domain_id for O(1) lookup while iterating the canonical rubric order.
    rules_by_domain = {d.domain_id: d for d in rules.domain_scores}
    llm_by_domain = {d.domain_id: d for d in llm.domain_scores} if llm.ran else {}

    merged: list[DomainScore] = []
    for domain in DOMAINS:
        llm_d = llm_by_domain.get(domain.id)
        rules_d = rules_by_domain.get(domain.id)

        # Primary = LLM when it has criterion scores; else rules.
        primary = llm_d if (llm_d and llm_d.criterion_scores) else rules_d
        if not primary:
            # Domain absent from both stages (should be rare; rules usually stubs missing domains).
            continue

        findings = list(primary.findings)

        if rules_d and llm_d:
            # Combine findings from both stages for full audit trail.
            findings = list(rules_d.findings) + list(llm_d.findings)
            criterion_scores = []
            rules_cs = {c.criterion_id: c for c in rules_d.criterion_scores}

            for cs in llm_d.criterion_scores:
                rc = rules_cs.get(cs.criterion_id)

                # Hard override: rules "missing" wins over LLM "adequate"/"strong".
                if rc and rc.score == ScoreLevel.missing and cs.score in {
                    ScoreLevel.adequate,
                    ScoreLevel.strong,
                }:
                    criterion_scores.append(
                        CriterionScore(
                            criterion_id=cs.criterion_id,
                            domain_id=cs.domain_id,
                            score=ScoreLevel.inadequate,
                            numeric=SCORE_NUMERIC[ScoreLevel.inadequate],
                            rationale=(
                                f"LLM said {cs.score.value}, but rules flagged missing/boilerplate. "
                                f"LLM: {cs.rationale}"
                            ),
                            signals_met=cs.signals_met,
                            signals_missing=list(
                                set(cs.signals_missing) | {"rules:missing/boilerplate"}
                            ),
                            source="ensemble",
                        )
                    )
                else:
                    # Keep LLM score but mark provenance as ensemble.
                    criterion_scores.append(cs.model_copy(update={"source": "ensemble"}))

            mean = sum(c.numeric for c in criterion_scores) / max(len(criterion_scores), 1)
            merged.append(
                DomainScore(
                    domain_id=domain.id,
                    title=domain.title,
                    criterion_scores=criterion_scores,
                    mean_numeric=round(mean, 2),
                    findings=findings,
                    present=primary.present,
                    # Prefer the larger word count if stages disagree (e.g. truncation).
                    word_count=max(llm_d.word_count, rules_d.word_count),
                    excerpt=primary.excerpt or rules_d.excerpt,
                    comments=rules_d.comments or llm_d.comments,
                )
            )
        else:
            # Only one stage contributed — pass through as-is.
            merged.append(primary)

    return merged


def _hard_fail_reasons(rules: StageResult, final_domains: list[DomainScore]) -> list[str]:
    """Collect human-readable reasons that flip ``EvaluationReport.hard_fail``.

    Only a curated set of rules finding codes count as hard fails (warnings
    like DOC_TOO_SHORT or MISSING_SPONSORING_OFFICE do not). We also hard-fail
    when many domain sections are simply missing from the document — that
    usually means the wrong file type or a truncated export.
    """
    reasons: list[str] = []

    # Allowlist of structural fail codes from Stage 1.
    for f in rules.findings:
        if f.severity == Severity.fail and f.code in {
            "MISSING_DOMAIN",
            "DOMAIN_TOO_SHORT",
            "DOMAIN_BOILERPLATE",
            "MISSING_PROJECT_TITLE",
        }:
            reasons.append(f.message)

    # Heuristic: ≥3 missing domains ⇒ plan looks incomplete / wrong template.
    missing_domains = [d for d in final_domains if not d.present]
    if len(missing_domains) >= 3:
        reasons.append(
            f"{len(missing_domains)} domain sections missing — plan appears incomplete."
        )
    return reasons


def evaluate_plan(
    path: Path | str,
    *,
    skip_llm: bool = False,
    settings: Settings | None = None,
) -> EvaluationReport:
    """Evaluate one High-Risk cybersecurity plan file and return a full report.

    Parameters
    ----------
    path:
        Path to a ``.pdf``, ``.txt``, or ``.md`` plan that follows the High-Risk
        template domain headings (see ``fixtures/template_high_risk.txt``).
    skip_llm:
        If True, never call the LLM even when ``CPE_LLM_PROVIDER`` is set.
        Useful for CI, offline demos, and fast triage.
    settings:
        Optional injected Settings (tests); defaults to env / ``.env``.
    """
    settings = settings or get_settings()

    # --- Extract structured sections from the raw document -----------------
    plan = parse_plan(path)

    # --- Stage 1: deterministic rules (always) -----------------------------
    rules = evaluate_rules(plan)

    # --- Stage 2: optional LLM rubric --------------------------------------
    if skip_llm:
        llm = StageResult(
            stage="llm_rubric",
            ran=False,
            skipped_reason="Skipped via --skip-llm",
        )
    else:
        llm = evaluate_llm(plan, settings=settings)

    # --- Stage 3: fine-tuned classifier (stub) -----------------------------
    # Keep this entry in `stages` so reports document the intended architecture.
    classifier = StageResult(
        stage="finetuned_classifier",
        ran=False,
        skipped_reason=(
            "Not trained yet. Export labels with `cpe export-labels` after human review, "
            "then train a multi-head classifier (see README)."
        ),
    )

    # --- Ensemble + hard-fail + summary ------------------------------------
    final_domains = _prefer_llm_else_rules(rules, llm)
    hard_reasons = _hard_fail_reasons(rules, final_domains)

    overall = (
        sum(d.mean_numeric for d in final_domains) / len(final_domains)
        if final_domains
        else None
    )

    # Domains with mean < 2.0 are called out for quick triage in the summary.
    weak = [d.title for d in final_domains if d.mean_numeric < 2.0]

    summary_parts = [
        f"Scored {len(final_domains)} domains.",
        f"Overall mean (0–4): {overall:.2f}." if overall is not None else "",
    ]
    if hard_reasons:
        summary_parts.append(f"Hard fails: {len(hard_reasons)}.")
    if weak:
        summary_parts.append(
            f"Weak domains: {', '.join(weak[:5])}{'…' if len(weak) > 5 else ''}."
        )

    return EvaluationReport(
        source_path=plan.source_path,
        project_title=plan.project_title,
        sponsoring_office=plan.sponsoring_office,
        stages=[rules, llm, classifier],
        domain_scores=final_domains,
        overall_mean=round(overall, 2) if overall is not None else None,
        hard_fail=bool(hard_reasons),
        hard_fail_reasons=hard_reasons,
        summary=" ".join(p for p in summary_parts if p),
    )


def findings_flat(report: EvaluationReport) -> list[Finding]:
    """Flatten stage-level and domain-level findings into one list.

    Handy for exporters, dashboards, or tests that do not care which stage
    produced a finding.
    """
    out: list[Finding] = []
    for stage in report.stages:
        out.extend(stage.findings)
    for d in report.domain_scores:
        out.extend(d.findings)
    return out
