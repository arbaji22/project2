"""Verify template extraction against the High Risk text fixture.

``template_high_risk.txt`` is the structural gold standard — it mirrors the
official blank High-Risk Cybersecurity Plan template. Real production plans
should use the same domain headings so ``extract.parse_plan`` can find them.

Sub-question counts below must stay in sync with ``domains.DOMAINS`` criteria
lengths (and with the official template if DOE revises it).
"""

from pathlib import Path

from cyber_plan_evaluator.domains import DOMAINS
from cyber_plan_evaluator.extract import parse_plan
from cyber_plan_evaluator.rules import _split_subanswers

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
TEMPLATE_TXT = FIXTURES / "template_high_risk.txt"

# Expected sub-question counts from the DOE High Risk template (per domain).
# program_mgmt has 4 even though the last resourcing question often lacks "iv."
EXPECTED_COUNTS = {
    "asset_mgmt": 7,
    "threat_vuln": 4,
    "risk_mgmt": 6,
    "identity_access": 5,
    "situational": 5,
    "incident_response": 5,
    "supply_chain": 4,
    "training": 6,
    "architecture": 7,
    "program_mgmt": 4,  # last resourcing Q has no "iv." in the source PDF
}


def test_template_fixture_finds_all_domains():
    """Blank template text must still expose every rubric domain heading."""
    plan = parse_plan(TEMPLATE_TXT)
    assert set(plan.sections) == {d.id for d in DOMAINS}


def test_template_subquestion_counts_match_rubric():
    """Splitter output length must equal DOMAINS[*].criteria length per domain."""
    plan = parse_plan(TEMPLATE_TXT)
    for domain in DOMAINS:
        sec = plan.sections[domain.id]
        parts = _split_subanswers(sec.text)
        expected = EXPECTED_COUNTS[domain.id]
        assert len(parts) == expected, (
            f"{domain.id}: got {len(parts)} parts, expected {expected}. "
            f"First lines: {[p.splitlines()[0][:60] for p in parts]}"
        )
        assert len(parts) == len(domain.criteria)


def test_program_mgmt_splits_unnumbered_resourcing_question():
    """Program mgmt's last question often has no roman numeral — still split."""
    plan = parse_plan(TEMPLATE_TXT)
    parts = _split_subanswers(plan.sections["program_mgmt"].text)
    assert len(parts) == 4
    assert parts[2].lower().startswith("which standards")
    assert "resourcing" in parts[3].lower()


def test_filled_answers_split_on_romans():
    """Filled prose with roman markers still splits into per-criterion chunks."""
    body = """
Asset, Change, and Configuration Management
i. The project team will maintain an IT asset inventory in a CMDB.
ii. OT assets will be inventoried separately from IT with plant tags.
iii. Information assets will be classified and tracked in the data catalog.
iv. IT change control follows CAB approval before production deploy.
v. OT changes require engineering change notices and rollback plans.
vi. Which standards: NIST CSF and IEC 62443 will guide this domain.
vii. Roles: CISO owns the program; plant OT lead owns OT inventory.
"""
    parts = _split_subanswers(body)
    assert len(parts) == 7
    assert "cmdb" in parts[0].lower()
    assert "ot" in parts[1].lower()
