"""Stage 1: fast deterministic checklist / rule-based evaluation.

Always runs (no network). Catches structural problems that an LLM might miss
or "hallucinate away":

* Missing Project Title
* Missing domain sections (heading not found)
* Sections that are too short or still look like blank template Notes
* Per-criterion emptiness / keyword gaps (standards, roles, commitment language)

Real plans
----------
Point this at any filled High-Risk plan whose domain headings match
``fixtures/template_high_risk.txt``.

Scoring honesty
---------------
Rules never award ``strong`` — that band is reserved for LLM / human judgment.
Maximum rules score for a criterion is ``adequate``.
"""

from __future__ import annotations

import re

from cyber_plan_evaluator.domains import (
    BOILERPLATE_MARKERS,
    DOMAINS,
    KNOWN_STANDARDS,
    DOMAIN_BY_ID,
)
from cyber_plan_evaluator.extract import ExtractedPlan
from cyber_plan_evaluator.schema import (
    SCORE_NUMERIC,
    CriterionScore,
    DomainScore,
    Finding,
    ScoreLevel,
    Severity,
    StageResult,
)

# ---------------------------------------------------------------------------
# Tunable thresholds (raise/lower carefully — tests encode current behavior)
# ---------------------------------------------------------------------------
MIN_DOMAIN_WORDS = 60  # soft target; below this → DOMAIN_SHORT warning
MIN_DOMAIN_WORDS_HARD_FAIL = 25  # below this → DOMAIN_TOO_SHORT fail
MIN_CRITERION_WORDS = 8  # below this → criterion scored missing
MIN_CRITERION_ANSWER_CHARS = 40  # "substantive length" signal threshold
# Filled high-risk plans are typically much longer than blank template notes alone.
SHORT_PLAN_PAGES = 8

# Roman numerals used by the High-Risk template for sub-questions (i.–viii.).
_ROMAN = r"(?:viii|vii|vi|iv|ix|iii|ii|x|v|i)"
_ROMAN_SPLIT = re.compile(
    rf"(?:^|\n)\s*{_ROMAN}\.\s+",
    re.I,
)
# Bunched PDF numerals like "iv. v. vi. What is..." plus missing numerals
# (program mgmt resourcing has no "iv.") — also split on question stems.
_QUESTION_BOUNDARY = re.compile(
    rf"(?:^|\n)\s*(?:{_ROMAN}\.\s+)*"
    r"(?=What is the project|Which standards|Which cybersecurity)",
    re.I,
)
_NOTE_OR_OUTLINE = re.compile(
    r"^(?:outline|note)\b",
    re.I,
)


def _word_count(text: str) -> int:
    """Count word tokens for length heuristics."""
    return len(re.findall(r"\b\w+\b", text))


def _boilerplate_marker_hits(text: str) -> int:
    """How many ``BOILERPLATE_MARKERS`` appear (short markers use word boundaries)."""
    lower = text.lower()
    hits = 0
    for m in BOILERPLATE_MARKERS:
        if len(m) <= 3:
            # Short tokens like "tbd" / "n/a" need boundaries to avoid false positives.
            if re.search(rf"(?<!\w){re.escape(m)}(?!\w)", lower):
                hits += 1
        elif m in lower:
            hits += 1
    return hits


def _looks_like_template_prompt(text: str) -> bool:
    """True when text is an unfilled question prompt rather than an answer."""
    lower = text.lower().strip()
    if lower.startswith("what is the project") or lower.startswith("which standards"):
        return True
    if lower.startswith("which cybersecurity standards"):
        return True
    # Template note language with almost no applicant prose.
    if "provide a high-level description" in lower and _word_count(text) < 80:
        return True
    if re.match(r"^(outline|note)\b", lower):
        return True
    return False


def _is_empty_or_placeholder(text: str) -> bool:
    """True for blank / TBD / N/A / unfilled prompt style criterion answers."""
    stripped = text.strip()
    if not stripped:
        return True
    if _looks_like_template_prompt(stripped):
        return True
    lower = stripped.lower()
    if lower in {"tbd", "n/a", "na", "none", "todo", "to be determined", "not applicable"}:
        return True
    # Very short + a boilerplate marker ⇒ still a placeholder.
    if _word_count(stripped) < 8 and _boilerplate_marker_hits(stripped) >= 1:
        return True
    return False


def _is_mostly_boilerplate(text: str) -> bool:
    """True when a whole domain section looks like unfilled template prompts/notes."""
    lower = text.lower()
    hits = _boilerplate_marker_hits(text)
    promptish = len(
        re.findall(
            r"provide a high-level description|what is the project team|which standards",
            lower,
        )
    )
    words = _word_count(text)
    if words < 15 and hits >= 1:
        return True
    # Blank template sections are long notes + unanswered prompts.
    if promptish >= 3:
        return True
    if hits >= 3 and words < MIN_DOMAIN_WORDS:
        return True
    return False


def _mentions_standard(text: str) -> bool:
    """True if any string in ``KNOWN_STANDARDS`` appears (case-insensitive)."""
    lower = text.lower()
    return any(s in lower for s in KNOWN_STANDARDS)


def _strip_section_preamble(section_text: str) -> str:
    """Drop domain title / Outline / Note so only Q&A body remains.

    Filled plans sometimes keep the heading line; blank templates keep long
    Note: paragraphs. We skip those until we hit real Q&A content.
    """
    lines = section_text.splitlines()
    body_start = 0
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped:
            continue
        if _NOTE_OR_OUTLINE.match(stripped):
            continue
        # Domain letter + title only (e.g. "i. Supply Chain and Third-Party Risk Management")
        m = re.match(
            rf"^(?:[a-z]\.|{_ROMAN}\.)\s+(.+)$",
            stripped,
            re.I,
        )
        if m:
            rest = m.group(1)
            # Short title-like residue without action verbs ⇒ still preamble.
            if _word_count(rest) <= 8 and not re.search(
                r"\b(will|shall|plan|implement|use|include|establish|maintain)\b",
                rest,
                re.I,
            ):
                continue
            body_start = idx
            break
        if not re.match(rf"^(?:{_ROMAN}|[a-z])\.", stripped, re.I):
            continue
        body_start = idx
        break
    else:
        body_start = 0
    return "\n".join(lines[body_start:]).strip() or section_text


def _split_on_question_stems(body: str) -> list[str]:
    """Split on 'What is the project…' / 'Which standards…' (ignores bunched numerals).

    Best for blank or partially filled templates where the question text remains.
    """
    matches = list(_QUESTION_BOUNDARY.finditer(body))
    if len(matches) < 2:
        return []
    parts: list[str] = []
    for i, m in enumerate(matches):
        start = m.end()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(body)
        chunk = body[start:end].strip()
        # Strip leading roman numerals left over from "iv. What is…"
        chunk = re.sub(rf"^(?:{_ROMAN}\.\s+)+", "", chunk, flags=re.I).strip()
        if chunk:
            parts.append(chunk)
    return parts


def _split_on_roman_numerals(body: str) -> list[str]:
    """Fallback split for filled plans that keep ``i.`` / ``ii.`` answer markers."""
    parts = _ROMAN_SPLIT.split(body)
    # split() keeps text before first roman in parts[0] — drop preamble.
    return [p.strip() for p in parts[1:] if p.strip()]


def _split_subanswers(section_text: str) -> list[str]:
    """Split a domain section into per-criterion answer/prompt chunks.

    Prefer question-stem boundaries when the template prompts are still present
    (handles PDF-bunched ``iv. v. vi.`` and the missing program-mgmt ``iv.``).
    Fall back to roman-numeral splits for filled plans that only keep answers.
    """
    body = _strip_section_preamble(section_text)
    stem_parts = _split_on_question_stems(body)
    if stem_parts:
        return stem_parts
    return _split_on_roman_numerals(body)


# Back-compat alias used in older call sites / tests.
_split_roman_answers = _split_subanswers


def _score_from_rules(
    domain_id: str,
    criterion_id: str,
    answer: str | None,
    section_text: str,
) -> CriterionScore:
    """Score one criterion using keyword / length heuristics.

    ``answer`` is the split sub-question chunk when available; ``None`` means
    the splitter failed and we fall back to the whole section text (weaker).
    """
    # Prefer per-subquestion answer; only fall back to whole section when split failed.
    text = answer if answer is not None else section_text
    lower = text.lower()
    words = _word_count(text)

    signals_met: list[str] = []
    signals_missing: list[str] = []

    # --- Empty / placeholder → missing -------------------------------------
    if not text or _is_empty_or_placeholder(text) or words < MIN_CRITERION_WORDS:
        return CriterionScore(
            criterion_id=criterion_id,
            domain_id=domain_id,
            score=ScoreLevel.missing,
            numeric=SCORE_NUMERIC[ScoreLevel.missing],
            rationale="Answer missing, too short, or appears to be unfilled template text.",
            signals_missing=["substantive response"],
            source="rules",
        )

    # --- Length signal -----------------------------------------------------
    if len(text) >= MIN_CRITERION_ANSWER_CHARS:
        signals_met.append("substantive length")
    else:
        signals_missing.append("substantive length")

    # --- Standards criteria ------------------------------------------------
    if "standards" in criterion_id:
        if _mentions_standard(text):
            signals_met.append("names a recognized standard")
        else:
            signals_missing.append("names a recognized standard")

    # --- Resourcing / roles criteria ---------------------------------------
    if "resourcing" in criterion_id:
        role_hits = bool(
            re.search(
                r"\b(role|roles|responsib|owner|staff|fte|team|ciso|manager|"
                r"personnel|analyst|engineer|lead|coordinator|soc)\b",
                lower,
            )
        )
        if role_hits:
            signals_met.append("mentions roles/resources")
        else:
            signals_missing.append("mentions roles/resources")

    # --- Generic commitment / action language ------------------------------
    if re.search(
        r"\b(will|shall|commit|implement|establish|maintain|policy|procedure|"
        r"use|include|require|cover|assign|own|provide|apply)\b",
        lower,
    ):
        signals_met.append("commitment / action language")
    else:
        signals_missing.append("commitment / action language")

    # --- Optional milestone / timeline signal (bonus, not required) --------
    if re.search(
        r"\b(milestone|timeline|q[1-4]\b|fy\d{2}|by\s+20\d{2}|within\s+\d+\s+(day|week|month))",
        lower,
    ):
        signals_met.append("timeline / milestone")

    # --- Map signal counts → ScoreLevel (never "strong") -------------------
    met = len(signals_met)
    missing = len(signals_missing)
    if met == 0 or (missing >= 2 and met <= 1):
        level = ScoreLevel.inadequate
    elif missing == 0 and met >= 2:
        # Rules can't reliably award "strong" — reserve that for LLM/human.
        level = ScoreLevel.adequate
    elif missing <= 1 and met >= 1:
        level = ScoreLevel.partial
    else:
        level = ScoreLevel.inadequate

    return CriterionScore(
        criterion_id=criterion_id,
        domain_id=domain_id,
        score=level,
        numeric=SCORE_NUMERIC[level],
        rationale=f"Rule signals met={met}, missing={missing}.",
        signals_met=signals_met,
        signals_missing=signals_missing,
        source="rules",
    )


def evaluate_rules(plan: ExtractedPlan) -> StageResult:
    """Run the full Stage-1 checklist over an ``ExtractedPlan``.

    Emits domain scores for **every** rubric domain (missing sections get
    all-criteria ``missing`` stubs) plus document-level findings.
    """
    findings: list[Finding] = []
    domain_scores: list[DomainScore] = []

    # --- Document-level checks ---------------------------------------------
    if plan.page_count and plan.page_count < SHORT_PLAN_PAGES:
        findings.append(
            Finding(
                code="DOC_TOO_SHORT",
                severity=Severity.warning,
                message=(
                    f"Document has only {plan.page_count} pages; "
                    "filled high-risk plans are typically much longer."
                ),
            )
        )

    if not plan.project_title:
        findings.append(
            Finding(
                code="MISSING_PROJECT_TITLE",
                severity=Severity.fail,
                message="Project Title is missing or unfilled.",
            )
        )
    if not plan.sponsoring_office:
        findings.append(
            Finding(
                code="MISSING_SPONSORING_OFFICE",
                severity=Severity.warning,
                message="Sponsoring Program Office is missing or unfilled.",
            )
        )

    # --- Missing domain headings → stub scores + fail findings -------------
    found_ids = set(plan.sections.keys())
    expected_ids = {d.id for d in DOMAINS}
    for missing_id in sorted(expected_ids - found_ids):
        domain = DOMAIN_BY_ID[missing_id]
        findings.append(
            Finding(
                code="MISSING_DOMAIN",
                severity=Severity.fail,
                message=f"Domain not found in document: {domain.title}",
                domain_id=missing_id,
            )
        )
        domain_scores.append(
            DomainScore(
                domain_id=missing_id,
                title=domain.title,
                criterion_scores=[
                    CriterionScore(
                        criterion_id=c.id,
                        domain_id=missing_id,
                        score=ScoreLevel.missing,
                        numeric=0,
                        rationale="Domain section not detected in the document.",
                        source="rules",
                    )
                    for c in domain.criteria
                ],
                mean_numeric=0.0,
                present=False,
                word_count=0,
            )
        )

    # --- Present domains: length / boilerplate + per-criterion scores ------
    for domain in DOMAINS:
        if domain.id not in plan.sections:
            continue
        section = plan.sections[domain.id]
        section_findings: list[Finding] = []

        if section.word_count < MIN_DOMAIN_WORDS_HARD_FAIL:
            section_findings.append(
                Finding(
                    code="DOMAIN_TOO_SHORT",
                    severity=Severity.fail,
                    message=(
                        f"Section '{domain.title}' has only {section.word_count} words "
                        f"(hard min {MIN_DOMAIN_WORDS_HARD_FAIL})."
                    ),
                    domain_id=domain.id,
                )
            )
        elif section.word_count < MIN_DOMAIN_WORDS:
            section_findings.append(
                Finding(
                    code="DOMAIN_SHORT",
                    severity=Severity.warning,
                    message=(
                        f"Section '{domain.title}' is thin ({section.word_count} words; "
                        f"target ≥ {MIN_DOMAIN_WORDS})."
                    ),
                    domain_id=domain.id,
                )
            )
        if _is_mostly_boilerplate(section.text):
            section_findings.append(
                Finding(
                    code="DOMAIN_BOILERPLATE",
                    severity=Severity.fail,
                    message=f"Section '{domain.title}' looks like unfilled template / note text.",
                    domain_id=domain.id,
                )
            )

        # Align split chunks 1:1 with domain.criteria order from the template.
        answers = _split_subanswers(section.text)
        criterion_scores: list[CriterionScore] = []
        for i, criterion in enumerate(domain.criteria):
            if answers:
                answer = answers[i] if i < len(answers) else ""
            else:
                # Could not split sub-questions — score against whole section.
                answer = None
            cs = _score_from_rules(domain.id, criterion.id, answer, section.text)
            if answer == "" and answers:
                # Split worked but this index has no chunk (plan shorter than rubric).
                cs.rationale = (
                    "No matching roman-numeral sub-answer detected for this criterion."
                )
                cs.score = ScoreLevel.missing
                cs.numeric = SCORE_NUMERIC[ScoreLevel.missing]
            criterion_scores.append(cs)

            if cs.score == ScoreLevel.missing:
                section_findings.append(
                    Finding(
                        code="CRITERION_MISSING",
                        severity=Severity.warning,
                        message=f"Likely missing/inadequate answer for: {criterion.prompt}",
                        criterion_id=criterion.id,
                        domain_id=domain.id,
                    )
                )

        mean = (
            sum(c.numeric for c in criterion_scores) / len(criterion_scores)
            if criterion_scores
            else 0.0
        )
        excerpt = section.text[:400].replace("\n", " ")
        domain_scores.append(
            DomainScore(
                domain_id=domain.id,
                title=domain.title,
                criterion_scores=criterion_scores,
                mean_numeric=round(mean, 2),
                findings=section_findings,
                present=True,
                word_count=section.word_count,
                excerpt=excerpt,
                # Preserve comments for reviewers (already stripped from section.text).
                comments=[{"ref": c.ref, "text": c.text} for c in section.comments],
            )
        )
        findings.extend(section_findings)

    # Stable order matching DOMAINS definition (nice for CLI + JSON diffs).
    order = {d.id: i for i, d in enumerate(DOMAINS)}
    domain_scores.sort(key=lambda d: order.get(d.domain_id, 999))

    return StageResult(
        stage="rules",
        ran=True,
        findings=findings,
        domain_scores=domain_scores,
        metadata={
            "min_domain_words": MIN_DOMAIN_WORDS,
            "domains_found": len(found_ids),
            "domains_expected": len(expected_ids),
        },
    )
