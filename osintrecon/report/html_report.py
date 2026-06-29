"""Render a ReconResult to a self-contained HTML report and to JSON."""

from __future__ import annotations

import json
from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape

from osintrecon.models import ReconResult

_env = Environment(
    loader=PackageLoader("osintrecon.report", "templates"),
    autoescape=select_autoescape(["html", "xml"]),
)


def render_html(result: ReconResult) -> str:
    """Return the rendered HTML report as a string."""
    template = _env.get_template("report.html.j2")
    error_items = [e for e in result.errors if e.kind == "error"]
    skipped_items = [e for e in result.errors if e.kind == "skipped"]
    return template.render(
        result=result,
        errors=error_items,
        skipped=skipped_items,
    )


def write_json(result: ReconResult, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(result.to_serializable(), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return path


def write_html(result: ReconResult, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_html(result), encoding="utf-8")
    return path


def write_reports(
    result: ReconResult,
    output_dir: Path,
    *,
    formats: tuple[str, ...] = ("html", "json"),
    stem: str | None = None,
) -> dict[str, Path]:
    """Write the requested report formats; return a {format: path} map."""
    output_dir = Path(output_dir)
    stem = stem or _default_stem(result)
    written: dict[str, Path] = {}
    if "html" in formats:
        written["html"] = write_html(result, output_dir / f"{stem}.html")
    if "json" in formats:
        written["json"] = write_json(result, output_dir / f"{stem}.json")
    return written


def _default_stem(result: ReconResult) -> str:
    safe_domain = result.domain.replace("/", "_").replace(":", "_")
    timestamp = result.started_at.strftime("%Y%m%dT%H%M%SZ")
    return f"{safe_domain}_{timestamp}"
