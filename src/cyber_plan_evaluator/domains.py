"""Domain and criterion definitions from the DOE High-Risk Cybersecurity Plan template.

Source of truth
---------------
This module encodes the **rubric** used by rules, LLM prompts, and (future)
classifier heads. It is derived from the official High-Risk template text
checked into ``fixtures/template_high_risk.txt``.

If DOE updates the template (new domains, reworded sub-questions, different
counts), update:

1. The ``DOMAINS`` list below (ids, prompts, expected_signals)
2. ``tests/test_extract_template.py`` ``EXPECTED_COUNTS``
3. Extraction heading regexes in ``extract.py`` if titles change

Real plans
----------
Production PDFs/TXT must follow the same domain **section titles** as the
template fixture. Evaluate real submissions directly; no synthetic sample
plans are shipped in this repo.

Criterion id convention
-----------------------
``{domain_id}.{short_slug}`` e.g. ``asset_mgmt.it_inventory``.
Most domains end with shared ``.standards`` and ``.resourcing`` criteria
built by the helpers below.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Criterion:
    """One scorable sub-question inside a domain (atomic label unit)."""

    id: str  # stable machine id, e.g. "threat_vuln.scanning"
    prompt: str  # human question text (from template Outline / Notes)
    expected_signals: list[str]
    """Concrete signals a good answer typically includes (from template Notes).

    Used in LLM prompts and as documentation for human labelers. Rules only
    implement a subset of these as keyword checks.
    """


@dataclass(frozen=True)
class Domain:
    """One High-Risk template domain (maps to a document section heading)."""

    id: str  # machine id used in extract spans + JSON reports
    title: str  # display / heading match title
    letter: str  # template letter when known (informational; extract ignores it)
    note_summary: str  # condensed Notes: text for LLM context
    criteria: list[Criterion]  # ordered to match template sub-question order


# ---------------------------------------------------------------------------
# Shared criteria that appear across most domains (DRY helpers)
# ---------------------------------------------------------------------------
def _standards_criterion(domain_id: str) -> Criterion:
    """Build the recurring "which standards…" criterion for a domain."""
    return Criterion(
        id=f"{domain_id}.standards",
        prompt="Which cybersecurity standards, guidelines, or best practices will be used?",
        expected_signals=[
            "names a recognized standard (NIST CSF, C2M2, ISO 27001, NERC CIP, etc.)",
            "ties the standard to the domain's activities",
            "notes any proprietary standards or deviations",
        ],
    )


def _resourcing_criterion(domain_id: str) -> Criterion:
    """Build the recurring resourcing / roles / responsibilities criterion."""
    return Criterion(
        id=f"{domain_id}.resourcing",
        prompt="Plan to assign proper resourcing, roles, and responsibilities.",
        expected_signals=[
            "identifies roles/owners",
            "describes staffing or resource commitment",
            "covers accountability for the domain's activities",
        ],
    )


# ---------------------------------------------------------------------------
# Canonical rubric: 10 domains ≈ 53 criteria (see list-rubric / tests)
# Order matters: rules align split sub-answers by index with this list.
# ---------------------------------------------------------------------------
DOMAINS: list[Domain] = [
    # --- Asset / change / configuration (IT + OT inventories + change control) ---
    Domain(
        id="asset_mgmt",
        title="Asset, Change, and Configuration Management",
        letter="c",
        note_summary=(
            "Inventory of assets (model, software version, location, owner, priority); "
            "configuration and change management across the asset lifecycle "
            "(requirements, testing, deployment, maintenance, retirement)."
        ),
        criteria=[
            Criterion(
                id="asset_mgmt.it_inventory",
                prompt="Plan to implement and maintain an IT Asset Inventory.",
                expected_signals=[
                    "describes inventory process/tooling",
                    "mentions key attributes (model, version, location, owner, priority)",
                    "commitment to policies/procedures",
                ],
            ),
            Criterion(
                id="asset_mgmt.ot_inventory",
                prompt="Plan to implement and maintain an OT Asset Inventory.",
                expected_signals=[
                    "distinguishes OT from IT",
                    "describes OT inventory approach",
                    "commitment to policies/procedures",
                ],
            ),
            Criterion(
                id="asset_mgmt.info_inventory",
                prompt="Plan to implement and maintain an inventory of Information Assets.",
                expected_signals=[
                    "covers data/information assets",
                    "describes inventory/classification approach",
                ],
            ),
            Criterion(
                id="asset_mgmt.it_change",
                prompt="Plan for IT asset configuration and change management.",
                expected_signals=[
                    "change control process",
                    "lifecycle stages (test, deploy, retire)",
                    "avoids introducing vulnerabilities",
                ],
            ),
            Criterion(
                id="asset_mgmt.ot_change",
                prompt="Plan for OT asset configuration and change management.",
                expected_signals=[
                    "OT-specific change control",
                    "testing/maintenance considerations",
                ],
            ),
            _standards_criterion("asset_mgmt"),
            _resourcing_criterion("asset_mgmt"),
        ],
    ),
    # --- Threat intel + vuln discovery / mitigation ------------------------
    Domain(
        id="threat_vuln",
        title="Threat and Vulnerability Management",
        letter="d",
        note_summary=(
            "Collect and interpret threat intel; discover vulnerabilities via scanning, "
            "pen tests, exercises, audits; mitigate via controls, patches, replacement."
        ),
        criteria=[
            Criterion(
                id="threat_vuln.vulnerabilities",
                prompt="Plan to identify and address project Cybersecurity Vulnerabilities.",
                expected_signals=[
                    "discovery methods (scanning, pen test, audit)",
                    "prioritization by asset criticality",
                    "mitigation approach (patch, control, replace)",
                ],
            ),
            Criterion(
                id="threat_vuln.threats",
                prompt="Plan to identify and address project Cybersecurity Threats.",
                expected_signals=[
                    "threat intel sources",
                    "interpretation/response process",
                    "means/motive/opportunity framing or equivalent",
                ],
            ),
            _standards_criterion("threat_vuln"),
            _resourcing_criterion("threat_vuln"),
        ],
    ),
    # --- Risk framing / assessment / response / monitoring -----------------
    Domain(
        id="risk_mgmt",
        title="Risk Management",
        letter="e",
        note_summary=(
            "Risk framing, identification, assessment, response (accept/avoid/mitigate/transfer), "
            "and ongoing monitoring; risk register recommended."
        ),
        criteria=[
            Criterion(
                id="risk_mgmt.program",
                prompt="Plan to establish and maintain a cyber risk assessment and management program.",
                expected_signals=[
                    "ongoing program (not one-time)",
                    "risk framing / governance",
                    "monitoring over time",
                ],
            ),
            Criterion(
                id="risk_mgmt.identify",
                prompt="Plan to identify specific cyber risks.",
                expected_signals=[
                    "identification method",
                    "ties risks to project assets/services",
                ],
            ),
            Criterion(
                id="risk_mgmt.assess",
                prompt="Plan for assessing Cyber Risks.",
                expected_signals=[
                    "likelihood/impact or equivalent assessment method",
                    "risk register or similar tracking",
                ],
            ),
            Criterion(
                id="risk_mgmt.address",
                prompt="Plan for addressing identified Cyber Risks.",
                expected_signals=[
                    "response options (accept/avoid/mitigate/transfer)",
                    "prioritization of treatments",
                ],
            ),
            _standards_criterion("risk_mgmt"),
            _resourcing_criterion("risk_mgmt"),
        ],
    ),
    # --- IAM: identities, grant/revoke, logical + physical access ----------
    Domain(
        id="identity_access",
        title="Identity and Access Management",
        letter="f",
        note_summary=(
            "Establish identities; determine, grant, and revoke access; logical and physical "
            "access controls for people, devices, systems, and processes."
        ),
        criteria=[
            Criterion(
                id="identity_access.identities",
                prompt="Plan to establish identities and manage authentication.",
                expected_signals=[
                    "identity lifecycle",
                    "authentication approach",
                    "covers people and assets/devices",
                ],
            ),
            Criterion(
                id="identity_access.logical",
                prompt="Plan to control logical (electronic) access to key and Critical Assets.",
                expected_signals=[
                    "least privilege / need-to-know",
                    "access review or revocation",
                    "applies to critical assets",
                ],
            ),
            Criterion(
                id="identity_access.physical",
                prompt="Plan to control physical access to key and Critical Assets.",
                expected_signals=[
                    "physical controls described",
                    "ties to critical assets/locations",
                ],
            ),
            _standards_criterion("identity_access"),
            _resourcing_criterion("identity_access"),
        ],
    ),
    # --- Logging / monitoring / alarming / reporting -----------------------
    Domain(
        id="situational",
        title="Situational Awareness",
        letter="g",
        note_summary=(
            "Logging, monitoring, alarming, and reporting to maintain near-real-time "
            "awareness of IT/OT/comms cybersecurity status."
        ),
        criteria=[
            Criterion(
                id="situational.logging",
                prompt="Plan to perform logging for system processes and communication.",
                expected_signals=[
                    "what is logged",
                    "retention or collection approach",
                    "covers relevant systems",
                ],
            ),
            Criterion(
                id="situational.monitoring",
                prompt="Plan to monitor logs/SA info to identify Events or Incidents.",
                expected_signals=[
                    "monitoring/alerting process",
                    "event vs incident awareness",
                ],
            ),
            Criterion(
                id="situational.integrated",
                prompt="Plan to establish an integrated picture of cybersecurity Situational Awareness.",
                expected_signals=[
                    "aggregation/correlation across sources",
                    "operational decision support",
                ],
            ),
            _standards_criterion("situational"),
            _resourcing_criterion("situational"),
        ],
    ),
    # --- IR lifecycle + COOP + external reporting (incl. DOE) --------------
    Domain(
        id="incident_response",
        title="Event and Incident Response, Continuity of Operations",
        letter="h",
        note_summary=(
            "Detect events, declare incidents, respond across the incident lifecycle "
            "(triage, handling, communication, recovery); include continuity of operations; "
            "cover external reporting obligations (including to DOE Secretary)."
        ),
        criteria=[
            Criterion(
                id="incident_response.declare",
                prompt="Plan to analyze Events and declare Incidents as warranted.",
                expected_signals=[
                    "event analysis process",
                    "incident declaration criteria",
                ],
            ),
            Criterion(
                id="incident_response.respond",
                prompt="Plan to respond to Cybersecurity Incidents.",
                expected_signals=[
                    "lifecycle phases (triage, handle, communicate, recover)",
                    "reporting (including DOE / Secretary where required)",
                ],
            ),
            Criterion(
                id="incident_response.continuity",
                prompt="Plan to address cybersecurity in continuity of operations.",
                expected_signals=[
                    "continuity / recovery linkage",
                    "maintains critical functions under cyber disruption",
                ],
            ),
            _standards_criterion("incident_response"),
            _resourcing_criterion("incident_response"),
        ],
    ),
    # --- Suppliers / third parties with access to data or systems ----------
    Domain(
        id="supply_chain",
        title="Supply Chain and Third-Party Risk Management",
        letter="i",
        note_summary=(
            "Manage risks from suppliers and third parties with access to data/systems; "
            "procurement specs, provenance, counterfeit/malicious hardware concerns."
        ),
        criteria=[
            Criterion(
                id="supply_chain.supply",
                prompt="Plan to identify and manage Cybersecurity Risks in the Supply Chain.",
                expected_signals=[
                    "supplier risk assessment",
                    "procurement/security requirements",
                    "provenance or quality controls",
                ],
            ),
            Criterion(
                id="supply_chain.third_party",
                prompt="Plan to manage other Third-Party Cybersecurity Risks.",
                expected_signals=[
                    "partners/contractors/service providers",
                    "access control for external parties",
                ],
            ),
            _standards_criterion("supply_chain"),
            _resourcing_criterion("supply_chain"),
        ],
    ),
    # --- Workforce cyber training, awareness, capability retention ---------
    Domain(
        id="training",
        title="Workforce Training and Awareness",
        letter="j",
        note_summary=(
            "Cybersecurity training and awareness for the workforce; assign responsibilities; "
            "develop/retain capabilities; personnel vetting where applicable."
        ),
        criteria=[
            Criterion(
                id="training.training",
                prompt="Plan to provide cybersecurity training for the project workforce.",
                expected_signals=[
                    "training program/cadence",
                    "audience coverage",
                ],
            ),
            Criterion(
                id="training.awareness",
                prompt="Plan to provide cybersecurity awareness activities.",
                expected_signals=[
                    "awareness activities or exercises",
                    "social engineering mitigation",
                ],
            ),
            Criterion(
                id="training.responsibilities",
                prompt="Plan to assign appropriate cybersecurity responsibilities to workforce members.",
                expected_signals=[
                    "role-based cyber responsibilities",
                ],
            ),
            Criterion(
                id="training.capabilities",
                prompt="Plan to develop and retain cybersecurity capabilities in the workforce.",
                expected_signals=[
                    "capability development / retention",
                ],
            ),
            _standards_criterion("training"),
            _resourcing_criterion("training"),
        ],
    ),
    # --- Network / asset / software / data security as an architecture -----
    Domain(
        id="architecture",
        title="Cybersecurity Architecture",
        letter="k",
        note_summary=(
            "Network protections, IT/OT asset security, software security, and data security "
            "as an integrated architecture—not only point solutions."
        ),
        criteria=[
            Criterion(
                id="architecture.network",
                prompt="Plan to implement appropriate network protections.",
                expected_signals=[
                    "segmentation / boundary protections",
                    "network design controls",
                ],
            ),
            Criterion(
                id="architecture.it_security",
                prompt="Plan to implement IT Asset security.",
                expected_signals=["IT hardening / controls"],
            ),
            Criterion(
                id="architecture.ot_security",
                prompt="Plan to implement OT Asset security.",
                expected_signals=["OT-specific protections"],
            ),
            Criterion(
                id="architecture.software",
                prompt="Plan to implement software security.",
                expected_signals=["secure development or software controls"],
            ),
            Criterion(
                id="architecture.data",
                prompt="Plan to implement data security.",
                expected_signals=["data protection / encryption / classification"],
            ),
            _standards_criterion("architecture"),
            _resourcing_criterion("architecture"),
        ],
    ),
    # --- Overall program mgmt (note: last resourcing Q may lack "iv." in PDF)
    Domain(
        id="program_mgmt",
        title="Cybersecurity Program Management",
        letter="l",
        note_summary=(
            "Overall cybersecurity program management: policies/procedures, self-assessment, "
            "sponsorship, resources, roles, and oversight."
        ),
        criteria=[
            Criterion(
                id="program_mgmt.manage",
                prompt="Plan to manage the project's cybersecurity program.",
                expected_signals=[
                    "governance / oversight",
                    "policies and procedures",
                    "sponsorship / resource allocation",
                ],
            ),
            Criterion(
                id="program_mgmt.maintain",
                prompt="Plan to establish and maintain appropriate project cybersecurity management.",
                expected_signals=[
                    "ongoing management activities",
                    "self-assessment or continuous improvement",
                ],
            ),
            _standards_criterion("program_mgmt"),
            _resourcing_criterion("program_mgmt"),
        ],
    ),
]

# Fast lookup helpers used by rules / CLI / future training code.
DOMAIN_BY_ID = {d.id: d for d in DOMAINS}
CRITERION_BY_ID = {c.id: c for d in DOMAINS for c in d.criteria}

# ---------------------------------------------------------------------------
# Lexicons for Stage-1 rules (case-insensitive substring checks)
# ---------------------------------------------------------------------------
# Known standards/frameworks for rule-based detection on *.standards criteria.
KNOWN_STANDARDS = [
    "nist",
    "csf",
    "c2m2",
    "iso 27001",
    "iso27001",
    "iso/iec 27001",
    "nerc cip",
    "nerc",
    "cis controls",
    "cis benchmark",
    "iec 62443",
    "isa/iec 62443",
    "zero trust",
    "mitre att&ck",
    "mitre attack",
    "owasp",
    "cisa",
    "cyote",
    "cie",
    "cce",
    "dercf",
    "cset",
]

# Phrases that suggest an unfilled template (or TBD placeholder) rather than
# a real applicant answer. Used by rules._is_mostly_boilerplate / placeholders.
BOILERPLATE_MARKERS = [
    "provide a high-level description",
    "the project team’s plan to",
    "the project team's plan to",
    "[january/2023]",
    "todo:",
    "tbd",
    "to be determined",
    "n/a",
    "not applicable",
    "insert response",
    "enter response",
    "click here",
]
