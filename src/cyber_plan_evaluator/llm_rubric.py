"""Stage 2: rubric-based LLM evaluator (OpenAI-compatible API, including Ollama).

Opt-in via ``CPE_LLM_PROVIDER=ollama`` or ``openai``. When provider is ``none``
(the default), this stage returns ``ran=False`` and the pipeline uses rules only.

How it works
------------
For each of the 10 domains, we send:

* System prompt (score definitions + JSON schema)
* User prompt (domain rubric + truncated section text)

The model must return strict JSON with one score object per criterion id.
Failures for a single domain become ``LLM_ERROR`` findings; other domains
still score so one bad response does not kill the whole plan.

Privacy
-------
Prefer local Ollama for real / sensitive High-Risk submissions.
"""

from __future__ import annotations

import json
import re
from typing import Any

import httpx

from cyber_plan_evaluator.config import Settings, get_settings
from cyber_plan_evaluator.domains import DOMAINS, Domain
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

# Instruct the model: score only from text, ignore Comment lines, JSON only.
SYSTEM_PROMPT = """You are an expert reviewer of DOE IIJA Section 40126 Cybersecurity Plans.
Score each criterion using ONLY the provided section text and rubric.
Do not invent content that is not in the text.
Ignore any lines labeled "Comment" or "Comment N.N:" — those are side notes, not applicant answers.
Return STRICT JSON only — no markdown fences.

Score levels (pick one per criterion):
- missing: blank, boilerplate, or copied template note with no real answer
- inadequate: some text but fails key expected signals
- partial: addresses the question incompletely
- adequate: meets the expected signals with a credible high-level plan
- strong: specific, actionable, milestones/owners/standards clearly tied to the project

JSON schema:
{
  "domain_id": "...",
  "criterion_scores": [
    {
      "criterion_id": "...",
      "score": "missing|inadequate|partial|adequate|strong",
      "rationale": "1-3 sentences",
      "signals_met": ["..."],
      "signals_missing": ["..."]
    }
  ]
}
"""


def _build_user_prompt(domain: Domain, section_text: str, max_chars: int) -> str:
    """Assemble the per-domain user message (rubric + truncated section)."""
    criteria_block = "\n".join(
        f"- id={c.id}\n  question: {c.prompt}\n  expected_signals: {c.expected_signals}"
        for c in domain.criteria
    )
    # Truncate to stay under model context / cost limits (see Settings).
    truncated = section_text[:max_chars]
    return (
        f"Domain: {domain.title} (id={domain.id})\n"
        f"Rubric note summary: {domain.note_summary}\n\n"
        f"Criteria:\n{criteria_block}\n\n"
        f"Section text to evaluate:\n---\n{truncated}\n---"
    )


def _parse_json_payload(content: str) -> dict[str, Any]:
    """Parse model content as JSON, stripping optional markdown fences."""
    content = content.strip()
    if content.startswith("```"):
        content = re.sub(r"^```(?:json)?\s*", "", content)
        content = re.sub(r"\s*```$", "", content)
    return json.loads(content)


def _normalize_score(raw: str) -> ScoreLevel:
    """Map model score strings onto our ScoreLevel enum (with soft aliases)."""
    raw = (raw or "").strip().lower()
    try:
        return ScoreLevel(raw)
    except ValueError:
        # Models sometimes invent synonyms; map common ones instead of crashing.
        mapping = {
            "fail": ScoreLevel.inadequate,
            "poor": ScoreLevel.inadequate,
            "good": ScoreLevel.adequate,
            "excellent": ScoreLevel.strong,
            "complete": ScoreLevel.adequate,
        }
        return mapping.get(raw, ScoreLevel.inadequate)


class LLMClient:
    """Thin OpenAI-compatible chat client used by ``evaluate_llm``.

    Works with Ollama's ``/v1/chat/completions`` and OpenAI's public API.
    """

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()

    @property
    def enabled(self) -> bool:
        """True when Stage 2 should attempt network calls."""
        return self.settings.llm_provider.lower() in {"openai", "ollama"}

    def chat_json(self, system: str, user: str) -> dict[str, Any]:
        """POST one chat completion and parse the assistant message as JSON.

        Retries once without ``response_format`` if the server rejects it
        (some local OpenAI-compat servers do not support JSON mode).
        """
        base = self.settings.llm_base_url.rstrip("/")
        if self.settings.llm_provider.lower() == "openai" and "localhost" in base:
            # Allow intentional local OpenAI-compat proxies; do not auto-rewrite URL.
            pass
        url = f"{base}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self.settings.llm_api_key or 'ollama'}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": self.settings.llm_model,
            "temperature": 0.1,  # low temp for more deterministic rubric scoring
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "response_format": {"type": "json_object"},
        }
        with httpx.Client(timeout=self.settings.llm_timeout_s) as client:
            resp = client.post(url, headers=headers, json=payload)
            # Some local servers reject response_format — retry without it.
            if resp.status_code >= 400 and "response_format" in resp.text.lower():
                payload.pop("response_format", None)
                resp = client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
        content = data["choices"][0]["message"]["content"]
        return _parse_json_payload(content)


def _scores_from_llm_payload(
    domain: Domain, payload: dict[str, Any]
) -> list[CriterionScore]:
    """Convert one domain's LLM JSON into CriterionScore rows for every criterion.

    Missing ids in the payload still get a row (defaults toward inadequate)
    so the ensemble always has a full rubric-shaped list.
    """
    by_id = {
        item.get("criterion_id"): item
        for item in payload.get("criterion_scores", [])
        if isinstance(item, dict)
    }
    results: list[CriterionScore] = []
    for c in domain.criteria:
        item = by_id.get(c.id, {})
        level = _normalize_score(str(item.get("score", "inadequate")))
        results.append(
            CriterionScore(
                criterion_id=c.id,
                domain_id=domain.id,
                score=level,
                numeric=SCORE_NUMERIC[level],
                rationale=str(item.get("rationale", "")),
                signals_met=list(item.get("signals_met") or []),
                signals_missing=list(item.get("signals_missing") or []),
                source="llm",
            )
        )
    return results


def evaluate_llm(
    plan: ExtractedPlan,
    settings: Settings | None = None,
    client: LLMClient | None = None,
) -> StageResult:
    """Score every domain via LLM, or return a skipped StageResult if disabled.

    Parameters
    ----------
    plan:
        Output of ``extract.parse_plan`` (real High-Risk submission or fixture).
    settings / client:
        Injectable for tests; production uses env-backed defaults.
    """
    settings = settings or get_settings()
    client = client or LLMClient(settings)

    if not client.enabled:
        return StageResult(
            stage="llm_rubric",
            ran=False,
            skipped_reason=(
                f"LLM provider is '{settings.llm_provider}'. "
                "Set CPE_LLM_PROVIDER=ollama or openai to enable."
            ),
            findings=[],
            domain_scores=[],
        )

    findings: list[Finding] = []
    domain_scores: list[DomainScore] = []

    for domain in DOMAINS:
        section = plan.sections.get(domain.id)
        # Missing / empty section → all criteria missing (no LLM call wasted).
        if not section or not section.text.strip():
            domain_scores.append(
                DomainScore(
                    domain_id=domain.id,
                    title=domain.title,
                    criterion_scores=[
                        CriterionScore(
                            criterion_id=c.id,
                            domain_id=domain.id,
                            score=ScoreLevel.missing,
                            numeric=0,
                            rationale="Section missing; LLM could not evaluate.",
                            source="llm",
                        )
                        for c in domain.criteria
                    ],
                    mean_numeric=0.0,
                    present=False,
                    word_count=0,
                )
            )
            continue

        try:
            payload = client.chat_json(
                SYSTEM_PROMPT,
                _build_user_prompt(domain, section.text, settings.llm_max_section_chars),
            )
            criterion_scores = _scores_from_llm_payload(domain, payload)
        except Exception as exc:  # noqa: BLE001 — surface as finding, keep pipeline alive
            findings.append(
                Finding(
                    code="LLM_ERROR",
                    severity=Severity.warning,
                    message=f"LLM evaluation failed for {domain.title}: {exc}",
                    domain_id=domain.id,
                )
            )
            # Skip adding a DomainScore for this domain; ensemble falls back to rules.
            continue

        mean = (
            sum(c.numeric for c in criterion_scores) / len(criterion_scores)
            if criterion_scores
            else 0.0
        )
        domain_scores.append(
            DomainScore(
                domain_id=domain.id,
                title=domain.title,
                criterion_scores=criterion_scores,
                mean_numeric=round(mean, 2),
                present=True,
                word_count=section.word_count,
                excerpt=section.text[:400].replace("\n", " "),
                comments=[{"ref": c.ref, "text": c.text} for c in section.comments],
            )
        )

    return StageResult(
        stage="llm_rubric",
        ran=True,
        findings=findings,
        domain_scores=domain_scores,
        metadata={
            "provider": settings.llm_provider,
            "model": settings.llm_model,
            "domains_scored": len(domain_scores),
        },
    )
