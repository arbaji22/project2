"""Extract structured sections from a filled High-Risk cybersecurity plan.

Purpose
-------
Turn a PDF or text export of a DOE IIJA High-Risk Cybersecurity Plan into an
``ExtractedPlan`` with:

* Project Title / Sponsoring Program Office (when present on the cover page)
* One ``ExtractedSection`` per rubric domain (keyed by ``domains.DOMAINS`` ids)
* Reviewer ``Comment N.N:`` blocks stripped from scoring text but preserved

What real inputs look like
--------------------------
Real submissions should follow the same domain **headings** as
``fixtures/template_high_risk.txt`` (e.g. "Asset, Change, and Configuration
Management", "Threat and Vulnerability Management", …). Lettering (a./b./c.)
can vary; we match on titles, not roman/letter prefixes.

Unsupported
-----------
``.docx`` is not supported yet. Export to PDF or plain text first.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import fitz  # PyMuPDF — PDF text extraction

from cyber_plan_evaluator.domains import DOMAINS


@dataclass
class ExtractedComment:
    """Reviewer/side comment under a section, e.g. ``Comment 11.6: …``.

    These are **not** applicant answers and must not influence scores.
    """

    ref: str | None  # e.g. "11.6" when present; None for bare "Comment:"
    text: str  # comment body
    raw: str = ""  # original matched substring (debugging)


@dataclass
class ExtractedSection:
    """One domain's extracted body from the plan."""

    domain_id: str  # matches Domain.id in domains.py
    title: str  # human title
    text: str  # answer body used for scoring (comments already stripped)
    word_count: int = 0
    raw_text: str = ""  # original section slice including Comment blocks
    comments: list[ExtractedComment] = field(default_factory=list)


@dataclass
class ExtractedPlan:
    """Full parse result for one plan file — input to rules + LLM stages."""

    source_path: str  # absolute path string
    full_text: str  # entire extracted document text
    project_title: str | None = None
    sponsoring_office: str | None = None
    sections: dict[str, ExtractedSection] = field(default_factory=dict)
    page_count: int = 0  # PDF pages, or form-feed estimate for text

    def section_text(self, domain_id: str) -> str:
        """Convenience: scoring text for a domain, or empty string if missing."""
        sec = self.sections.get(domain_id)
        return sec.text if sec else ""


# ---------------------------------------------------------------------------
# Comment detection
# ---------------------------------------------------------------------------
# Matches "Comment 11.6: …" or "Comment: …". The body runs until the next
# Comment, a roman-numeral item, a known question stem, Outline/Note, or EOF.
# Multiline (?s) so bodies can span paragraphs.
_COMMENT_BLOCK = re.compile(
    r"(?m)^[ \t]*Comment(?:\s+(?P<ref>\d+(?:\.\d+)*))?\s*:\s*"
    r"(?P<body>.*?)(?="
    r"^[ \t]*Comment(?:\s+\d+(?:\.\d+)*)?\s*:"
    r"|^[ \t]*(?:viii|vii|vi|iv|ix|iii|ii|x|v|i)\.\s+"
    r"|^[ \t]*(?:What is the project|Which standards|Which cybersecurity)\b"
    r"|^[ \t]*[a-z]\.\s+[A-Z]"
    r"|^[ \t]*(?:Outline|Note)\b"
    r"|\Z)",
    re.I | re.S,
)


# ---------------------------------------------------------------------------
# Domain heading → domain_id
# ---------------------------------------------------------------------------
# Template lettering is messy across PDF exports (a/b/c vs roman). Match on
# distinctive title phrases instead. Order in this list does not matter;
# spans are sorted by character position after search.
_DOMAIN_HEADING_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "asset_mgmt",
        re.compile(
            r"(?:^[a-z]\.?\s*)?Asset,?\s+Change,?\s+and\s+Configuration\s+Management",
            re.I | re.M,
        ),
    ),
    (
        "threat_vuln",
        re.compile(
            r"(?:^[a-z]\.?\s*)?Threat\s+and\s+Vulnerability\s+Management",
            re.I | re.M,
        ),
    ),
    (
        "risk_mgmt",
        # Word boundary after Management so we do not steal "… Program Management".
        re.compile(r"(?:^[a-z]\.?\s*)?Risk\s+Management\b", re.I | re.M),
    ),
    (
        "identity_access",
        re.compile(
            r"(?:^[a-z]\.?\s*)?Identity\s+and\s+Access\s+Management",
            re.I | re.M,
        ),
    ),
    (
        "situational",
        re.compile(r"(?:^[a-z]\.?\s*)?Situational\s+Awareness", re.I | re.M),
    ),
    (
        "incident_response",
        re.compile(
            r"(?:^[a-z]\.?\s*)?Event\s+and\s+Incident\s+Response",
            re.I | re.M,
        ),
    ),
    (
        "supply_chain",
        re.compile(
            r"(?:^[a-z]\.?\s*)?Supply\s+Chain\s+and\s+Third[- ]Party",
            re.I | re.M,
        ),
    ),
    (
        "training",
        # Some exports use "Workforce Training"; older wording mentions "recognize".
        re.compile(
            r"(?:^[a-z]\.?\s*)?(?:Workforce\s+)?Training\b|"
            r"prepare\s+the\s+project\s+team\s+to\s+recognize",
            re.I | re.M,
        ),
    ),
    (
        "architecture",
        re.compile(r"(?:^[a-z]\.?\s*)?Cybersecurity\s+Architecture", re.I | re.M),
    ),
    (
        "program_mgmt",
        re.compile(
            r"(?:^[a-z]\.?\s*)?Cybersecurity\s+Program\s+Management",
            re.I | re.M,
        ),
    ),
]

# Cut the document before glossary / appendix material so those pages are not
# mistaken for answers. TOC dotted leaders ("Glossary .... 16") are ignored
# by requiring a real section header newline pattern.
_GLOSSARY_SPLIT = re.compile(
    r"(?:^|\n)\s*5\.?\s+Glossary\s+of\s+Terms\s*\n|"
    r"(?:^|\n)\s*Glossary\s+of\s+Terms\s*\n\s*The\s+Terms\s+defined|"
    r"(?:^|\n)\s*6\.?\s+Appendix\s+1\s+DOE\s+Programs\s*\n|"
    r"(?:^|\n)\s*Appendix\s+1\s+DOE\s+Programs\s*\n\s*The\s+list\s+below",
    re.I,
)


def extract_text_from_pdf(path: Path) -> tuple[str, int]:
    """Extract plain text from every page of a PDF via PyMuPDF.

    Returns ``(joined_text, page_count)``. Layout / columns can scramble order
    slightly; heading regexes are written to tolerate that.
    """
    doc = fitz.open(path)
    pages = [page.get_text("text") for page in doc]
    page_count = len(doc)
    doc.close()
    return "\n".join(pages), page_count


def extract_text_from_file(path: Path) -> tuple[str, int]:
    """Dispatch by file suffix to PDF or UTF-8 text loaders.

    Raises ``ValueError`` for unsupported types (e.g. ``.docx``).
    """
    suffix = path.suffix.lower()
    if suffix == ".pdf":
        return extract_text_from_pdf(path)
    if suffix in {".txt", ".md"}:
        text = path.read_text(encoding="utf-8", errors="replace")
        # Approximate "pages" via form feeds so short-plan heuristics still work.
        return text, max(1, text.count("\f") + 1)
    raise ValueError(f"Unsupported file type: {suffix} (use .pdf, .txt, or .md)")


def _clean_meta_value(raw: str) -> str | None:
    """Normalize a Project Title / Office capture; return None if placeholder-like.

    PDF extractions often glue the next template field onto the same line
    (e.g. office value + "Note: …"). We reject empties, brackets, underscores,
    and obvious bleed of the following field.
    """
    candidate = raw.strip().strip(".:-")
    if not candidate:
        return None
    # Reject empty placeholders and the next template field bleeding onto the line.
    if re.match(r"^\[|^_{2,}|^b\.\s|^c\.\s", candidate, re.I):
        return None
    if re.match(
        r"^(Sponsoring\s+Program\s+Office|Asset,?\s+Change|Note:)\b",
        candidate,
        re.I,
    ):
        return None
    # Truncate absurdly long glued lines at a word boundary.
    if len(candidate) > 80:
        candidate = candidate[:80].rsplit(" ", 1)[0]
        if re.match(r"^Note\b", candidate, re.I):
            return None
    return candidate


def _find_metadata(text: str) -> tuple[str | None, str | None]:
    """Pull Project Title and Sponsoring Program Office from cover-page fields.

    Only same-line values are captured (``[^\\n\\r]*``) so we do not swallow
    following paragraphs when the field is blank.
    """
    title = None
    office = None
    m = re.search(r"Project\s+Title\s*:\s*([^\n\r]*)", text, re.I)
    if m:
        title = _clean_meta_value(m.group(1))

    m = re.search(r"Sponsoring\s+Program\s+Office\s*:\s*([^\n\r]*)", text, re.I)
    if m:
        office = _clean_meta_value(m.group(1))
    return title, office


def _split_into_domain_spans(body: str) -> dict[str, tuple[int, int]]:
    """Locate each domain heading and return ``domain_id -> (start, end)`` spans.

    End is the start of the next domain heading (or EOF). First occurrence of
    each domain wins if a title appears more than once (e.g. TOC + body).
    """
    hits: list[tuple[int, str]] = []
    for domain_id, pattern in _DOMAIN_HEADING_PATTERNS:
        m = pattern.search(body)
        if m:
            hits.append((m.start(), domain_id))

    # Prefer first occurrence of each domain, ordered by position in the file.
    seen: set[str] = set()
    ordered: list[tuple[int, str]] = []
    for pos, did in sorted(hits, key=lambda x: x[0]):
        if did not in seen:
            seen.add(did)
            ordered.append((pos, did))

    spans: dict[str, tuple[int, int]] = {}
    for i, (start, did) in enumerate(ordered):
        end = ordered[i + 1][0] if i + 1 < len(ordered) else len(body)
        spans[did] = (start, end)
    return spans


def _word_count(text: str) -> int:
    """Count alphanumeric word tokens (used for thin-section heuristics)."""
    return len(re.findall(r"\b\w+\b", text))


def extract_comments(text: str) -> tuple[str, list[ExtractedComment]]:
    """Pull out Comment blocks; return ``(scoring_text, comments)``.

    Example forms::

        Comment 11.6: needs more detail on OT inventory
        Comment: general note under this section

    Scoring stages must use the cleaned text only.
    """
    comments: list[ExtractedComment] = []
    for m in _COMMENT_BLOCK.finditer(text):
        body = (m.group("body") or "").strip()
        # Skip empty matches with no ref (noise).
        if not body and not m.group("ref"):
            continue
        comments.append(
            ExtractedComment(
                ref=m.group("ref"),
                text=body,
                raw=m.group(0).strip(),
            )
        )
    cleaned = _COMMENT_BLOCK.sub("", text)
    # Collapse huge blank gaps left by removals.
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()
    return cleaned, comments


def parse_plan(path: Path | str) -> ExtractedPlan:
    """Full extract pipeline: load file → metadata → cut glossary → split domains.

    This is the only function rules/LLM/pipeline need to call for extraction.
    """
    path = Path(path)
    full_text, page_count = extract_text_from_file(path)
    title, office = _find_metadata(full_text)

    # Drop glossary/appendices — not answer content for scoring.
    gloss = _GLOSSARY_SPLIT.search(full_text)
    body = full_text[: gloss.start()] if gloss else full_text

    spans = _split_into_domain_spans(body)
    title_by_id = {d.id: d.title for d in DOMAINS}
    sections: dict[str, ExtractedSection] = {}
    for domain_id, (start, end) in spans.items():
        raw = body[start:end].strip()
        text, comments = extract_comments(raw)
        sections[domain_id] = ExtractedSection(
            domain_id=domain_id,
            title=title_by_id.get(domain_id, domain_id),
            text=text,
            word_count=_word_count(text),
            raw_text=raw,
            comments=comments,
        )

    return ExtractedPlan(
        source_path=str(path.resolve()),
        full_text=full_text,
        project_title=title,
        sponsoring_office=office,
        sections=sections,
        page_count=page_count,
    )
