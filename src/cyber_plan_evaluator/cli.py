"""Command-line interface for the Cybersecurity Plan Evaluator.

Install registers the ``cpe`` console script (see ``pyproject.toml``)::

    cpe evaluate path/to/plan.pdf --skip-llm -o outputs/report.json
    cpe export-labels outputs/report.json -o data/labeled/dataset.jsonl
    cpe list-rubric

Rich is used for colored tables in the terminal; JSON outputs are plain
Pydantic dumps for tooling / training pipelines.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from cyber_plan_evaluator.pipeline import evaluate_plan
from cyber_plan_evaluator.schema import ScoreLevel

# Typer app = the `cpe` entrypoint. no_args_is_help shows usage when bare `cpe`.
app = typer.Typer(
    name="cpe",
    help="Cybersecurity Plan Evaluator — multi-stage review of DOE IIJA templates.",
    no_args_is_help=True,
)
console = Console()

# Map ScoreLevel → Rich color style for the criterion detail table.
SCORE_STYLE = {
    ScoreLevel.missing: "red",
    ScoreLevel.inadequate: "red",
    ScoreLevel.partial: "yellow",
    ScoreLevel.adequate: "green",
    ScoreLevel.strong: "bright_green",
}


@app.command("evaluate")
def evaluate(
    path: Path = typer.Argument(
        ...,
        exists=True,
        readable=True,
        help="Path to a High-Risk plan (.pdf / .txt / .md). Real submissions OK.",
    ),
    out: Optional[Path] = typer.Option(
        None, "--out", "-o", help="Write full JSON EvaluationReport to this path"
    ),
    skip_llm: bool = typer.Option(
        False, "--skip-llm", help="Run rules stage only (no Ollama/OpenAI call)"
    ),
    labels_out: Optional[Path] = typer.Option(
        None,
        "--labels-out",
        help="Also write flattened multi-score label record (for training)",
    ),
) -> None:
    """Run rules (+ optional LLM rubric) and print a multi-score summary.

    Point ``path`` at any filled plan that follows the High-Risk template
    structure (same domain headings as ``fixtures/template_high_risk.txt``).
    """
    console.print(f"[bold]Evaluating[/bold] {path}")
    report = evaluate_plan(path, skip_llm=skip_llm)

    # --- Header metadata ---------------------------------------------------
    console.print()
    console.print(f"[bold]Project:[/bold] {report.project_title or '(missing)'}")
    console.print(f"[bold]Office:[/bold]  {report.sponsoring_office or '(missing)'}")
    console.print(f"[bold]Summary:[/bold] {report.summary}")
    if report.hard_fail:
        console.print("[bold red]HARD FAIL[/bold red]")
        for r in report.hard_fail_reasons:
            console.print(f"  • {r}")

    # --- Domain roll-up table ----------------------------------------------
    table = Table(title="Domain scores (0–4 mean)")
    table.add_column("Domain")
    table.add_column("Mean", justify="right")
    table.add_column("Present")
    table.add_column("Words", justify="right")
    for d in report.domain_scores:
        # Traffic-light coloring by mean band.
        color = "red" if d.mean_numeric < 2 else ("yellow" if d.mean_numeric < 3 else "green")
        table.add_row(
            d.title,
            f"[{color}]{d.mean_numeric:.2f}[/{color}]",
            "yes" if d.present else "no",
            str(d.word_count),
        )
    console.print(table)

    # --- Per-criterion detail ----------------------------------------------
    detail = Table(title="Criterion scores")
    detail.add_column("Criterion")
    detail.add_column("Score")
    detail.add_column("Source")
    for d in report.domain_scores:
        for cs in d.criterion_scores:
            style = SCORE_STYLE.get(cs.score, "white")
            detail.add_row(cs.criterion_id, f"[{style}]{cs.score.value}[/{style}]", cs.source)
    console.print(detail)

    # --- Stage status line (rules / llm / classifier) ----------------------
    for stage in report.stages:
        status = "ran" if stage.ran else f"skipped ({stage.skipped_reason})"
        console.print(f"[dim]Stage {stage.stage}: {status}[/dim]")

    # --- Optional file outputs ---------------------------------------------
    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        console.print(f"Wrote report → {out}")

    if labels_out:
        labels_out.parent.mkdir(parents=True, exist_ok=True)
        labels_out.write_text(
            json.dumps(report.to_label_record(), indent=2), encoding="utf-8"
        )
        console.print(f"Wrote labels → {labels_out}")


@app.command("export-labels")
def export_labels(
    report_json: Path = typer.Argument(
        ..., exists=True, help="Prior evaluate --out JSON report"
    ),
    out: Path = typer.Option(..., "--out", "-o", help="Label JSONL/JSON path"),
) -> None:
    """Flatten an evaluation JSON into a multi-score training record.

    If ``out`` ends in ``.jsonl``, append one line (useful for building a
    dataset across many plans). Otherwise overwrite a pretty-printed JSON file.
    """
    from cyber_plan_evaluator.schema import EvaluationReport

    report = EvaluationReport.model_validate_json(report_json.read_text(encoding="utf-8"))
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.suffix == ".jsonl":
        # Append mode: one plan per line for streaming training loaders.
        with out.open("a", encoding="utf-8") as f:
            f.write(json.dumps(report.to_label_record()) + "\n")
    else:
        out.write_text(json.dumps(report.to_label_record(), indent=2), encoding="utf-8")
    console.print(f"Exported labels → {out}")


@app.command("list-rubric")
def list_rubric() -> None:
    """Print the domain × criterion rubric derived from the DOE High-Risk template."""
    from cyber_plan_evaluator.domains import DOMAINS

    for d in DOMAINS:
        console.print(f"\n[bold]{d.title}[/bold] ({d.id})")
        console.print(f"  [dim]{d.note_summary}[/dim]")
        for c in d.criteria:
            console.print(f"  • {c.id}: {c.prompt}")


if __name__ == "__main__":
    # Allows `python -m cyber_plan_evaluator.cli` during development.
    app()
