"""Comment blocks under sections must not pollute scoring text.

Reviewers sometimes leave ``Comment 11.6: …`` notes under domain answers.
Those must be stripped from ``ExtractedSection.text`` (so rules/LLM ignore
them) but preserved on ``comments`` for the JSON report.
"""

from pathlib import Path

from cyber_plan_evaluator.extract import extract_comments, parse_plan
from cyber_plan_evaluator.pipeline import evaluate_plan


def test_extract_comments_numbered():
    """Unit-level: numbered Comment lines are removed and captured with ref."""
    raw = (
        "i. Real answer about IT inventory with policies.\n"
        "Comment 11.6: sdjkjdsbvkldabhjkv\n"
        "ii. Another real answer about OT assets.\n"
    )
    cleaned, comments = extract_comments(raw)
    assert "sdjkjdsbvkldabhjkv" not in cleaned
    assert "Real answer about IT inventory" in cleaned
    assert "Another real answer" in cleaned
    assert len(comments) == 1
    assert comments[0].ref == "11.6"
    assert comments[0].text == "sdjkjdsbvkldabhjkv"


def test_comments_stripped_in_parsed_plan(tmp_path: Path):
    """Integration: Comment lines stay off scoring text and on the report."""
    plan_text = """
Project Title: Comment Strip Demo
Sponsoring Program Office: DOE Test Office

c. Asset, Change, and Configuration Management
Outline
i. The project team will maintain an IT asset inventory in a CMDB with owners.
Comment 11.6: please clarify OT inventory tooling
ii. OT assets are tracked in the plant historian with unique tags.
Comment: general note under this section
iii. Information assets are listed in the data catalog by classification.
iv. IT change management uses CAB review before production changes.
v. OT change management uses engineering change notices.
vi. Which cybersecurity standards: NIST CSF and IEC 62443.
vii. Resourcing: CISO and OT lead own inventories and change boards.

d. Threat and Vulnerability Management
i. The team will scan quarterly and track findings to closure.
ii. Threat intel feeds inform patch priority for project assets.
iii. Which standards: NIST SP 800-40 and CISA advisories.
iv. Roles: SOC analysts own scanning; engineering owns OT patches.

e. Risk Management
i. Risks are framed in a project risk register reviewed monthly.
ii. Identification workshops cover cyber and physical scenarios.
iii. Assessment uses likelihood and impact scoring.
iv. Response options include mitigate, transfer, and accept.
v. Which standards: NIST SP 800-30.
vi. Resourcing: risk owner is the project cybersecurity lead.

f. Identity and Access Management
i. Identities are provisioned through the enterprise IdP.
ii. Access is granted by role and reviewed quarterly.
iii. Revocation happens on offboarding within one business day.
iv. Which standards: NIST SP 800-63.
v. Resourcing: IAM team and plant access control officers.

g. Situational Awareness
i. Central logging covers IT and OT collectors.
ii. Monitoring dashboards show near-real-time alerts.
iii. Alarming escalates to the SOC on high severity.
iv. Which standards: NIST CSF Detect.
v. Resourcing: SOC analysts on rotating shifts.

h. Event and Incident Response, Continuity of Operations
i. Events are triaged per the IR runbook within one hour.
ii. Incidents are declared by the IR lead with DOE notification paths.
iii. Continuity plans keep critical plant functions available.
iv. Which standards: NIST SP 800-61.
v. Resourcing: IR lead and on-call engineering staff.

i. Supply Chain and Third-Party Risk Management
i. Suppliers with system access are assessed before contract award.
ii. Procurement specs require secure development attestations.
iii. Which standards: NIST SP 800-161.
iv. Resourcing: procurement cyber liaison owns third-party reviews.

j. Workforce Training and Awareness
i. All staff complete annual cyber awareness training.
ii. OT operators receive role-specific phishing and safety modules.
iii. Responsibilities are assigned in onboarding checklists.
iv. Capabilities are retained via quarterly tabletop exercises.
v. Which standards: NIST SP 800-50.
vi. Resourcing: training coordinator and HR partners.

k. Cybersecurity Architecture
i. Network protections include segmentation between IT and OT.
ii. IT assets use hardened baselines and endpoint protection.
iii. OT assets use allow-list communications where feasible.
iv. Software security includes SAST in the CI pipeline.
v. Data security uses encryption in transit and at rest.
vi. Which standards: IEC 62443 and NIST CSF.
vii. Resourcing: enterprise architects and OT engineers.

l. Cybersecurity Program Management
i. Policies and procedures are maintained under document control.
ii. Self-assessment occurs annually against the project controls set.
iii. Which standards: NIST CSF and C2M2.
Plan to assign proper resourcing, roles, and responsibilities for program oversight by the CISO.
"""
    path = tmp_path / "plan_with_comments.txt"
    path.write_text(plan_text, encoding="utf-8")

    plan = parse_plan(path)
    asset = plan.sections["asset_mgmt"]
    assert any(c.ref == "11.6" for c in asset.comments)
    assert "please clarify OT inventory" not in asset.text
    assert "CMDB" in asset.text

    report = evaluate_plan(path, skip_llm=True)
    asset_score = next(d for d in report.domain_scores if d.domain_id == "asset_mgmt")
    assert any(c.get("ref") == "11.6" for c in asset_score.comments)
    assert report.hard_fail is False
