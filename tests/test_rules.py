"""Tests for extraction and rule-based evaluation.

Uses ``fixtures/template_high_risk.txt`` (blank High-Risk template) plus small
inline strings. Real production plans are evaluated the same way — there are
no synthetic good/bad sample plan files in the repo.
"""

from pathlib import Path

from cyber_plan_evaluator.domains import DOMAINS
from cyber_plan_evaluator.extract import parse_plan
from cyber_plan_evaluator.pipeline import evaluate_plan

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
TEMPLATE = FIXTURES / "template_high_risk.txt"


def test_parse_template_finds_all_domains():
    """Blank template must still expose every rubric domain heading."""
    plan = parse_plan(TEMPLATE)
    assert set(plan.sections) == {d.id for d in DOMAINS}
    # Cover fields are typically empty on the blank template.
    for domain_id in ("asset_mgmt", "incident_response", "program_mgmt"):
        assert domain_id in plan.sections


def test_rules_blank_template_hard_fail():
    """Unfilled template text should hard-fail (boilerplate / missing title)."""
    report = evaluate_plan(TEMPLATE, skip_llm=True)
    assert report.hard_fail is True
    assert report.overall_mean is not None
    # Blank answers → low overall mean.
    assert report.overall_mean < 2.0


def test_label_record_has_all_criteria():
    """Label export must cover essentially the full rubric (≈53 criteria)."""
    report = evaluate_plan(TEMPLATE, skip_llm=True)
    labels = report.to_label_record()["labels"]
    assert len(labels) >= 40  # 10 domains × ~4–7 criteria
    assert len(labels) == sum(len(d.criteria) for d in DOMAINS)
