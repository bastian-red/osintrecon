"""Command-line interface (Typer + Rich)."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

from osintrecon import __version__
from osintrecon.aggregator import run_recon
from osintrecon.config import Config
from osintrecon.models import ReconResult
from osintrecon.report import write_reports
from osintrecon.sources import ALL_SOURCES
from osintrecon.sources.subdomains import resolve_subdomains

app = typer.Typer(
    add_completion=False,
    help="Educational OSINT reconnaissance tool for domains.",
    no_args_is_help=True,
)
console = Console()

_VALID_FORMATS = {"html", "json"}


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"osintrecon {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    _version: bool = typer.Option(
        False, "--version", callback=_version_callback, is_eager=True,
        help="Show version and exit.",
    ),
) -> None:
    """Educational OSINT reconnaissance tool. Authorized use only."""


@app.command()
def recon(
    domain: str = typer.Argument(..., help="Target domain, e.g. example.com"),
    output: Path = typer.Option(
        Path("out"), "--output", "-o", help="Directory for report files."
    ),
    formats: str = typer.Option(
        "html,json", "--format", "-f",
        help="Comma-separated report formats: html, json.",
    ),
    resolve: bool = typer.Option(
        False, "--resolve",
        help="Resolve A records for each discovered subdomain (slower).",
    ),
    no_vt: bool = typer.Option(
        False, "--no-vt", help="Disable the VirusTotal source."
    ),
    no_shodan: bool = typer.Option(
        False, "--no-shodan", help="Disable the Shodan source."
    ),
    no_whois: bool = typer.Option(
        False, "--no-whois", help="Disable the WHOIS source."
    ),
) -> None:
    """Run reconnaissance against DOMAIN and write a unified report."""
    domain = domain.strip().lower().strip(".")
    if not domain or " " in domain:
        console.print("[red]Invalid domain.[/red]")
        raise typer.Exit(code=2)

    fmt_tuple = _parse_formats(formats)

    config = Config.from_env()
    if no_vt:
        config.disabled_sources.add("virustotal")
    if no_shodan:
        config.disabled_sources.add("shodan")
    if no_whois:
        config.disabled_sources.add("whois")

    console.print(
        Panel.fit(
            f"[bold]osintrecon[/bold] target: [cyan]{domain}[/cyan]\n"
            "For authorized, educational use only.",
            border_style="blue",
        )
    )

    total = len(ALL_SOURCES)
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task("Querying sources...", total=total)

        def _on_done(source_name: str) -> None:
            progress.update(
                task, advance=1, description=f"Finished [bold]{source_name}[/bold]"
            )

        result = run_recon(domain, config, progress_callback=_on_done)

        if resolve and result.subdomains:
            progress.update(task, description="Resolving subdomains...")
            resolve_subdomains(result.subdomains, config)

    _print_summary(result)

    written = write_reports(result, output, formats=fmt_tuple)
    for fmt, path in written.items():
        console.print(f"  [green]{fmt.upper()}[/green] -> {path}")


def _parse_formats(raw: str) -> tuple[str, ...]:
    items = [f.strip().lower() for f in raw.split(",") if f.strip()]
    invalid = [f for f in items if f not in _VALID_FORMATS]
    if invalid or not items:
        console.print(
            f"[red]Invalid --format value(s): {', '.join(invalid) or '(empty)'}. "
            f"Use any of: {', '.join(sorted(_VALID_FORMATS))}.[/red]"
        )
        raise typer.Exit(code=2)
    # Preserve a stable order regardless of input ordering.
    return tuple(f for f in ("html", "json") if f in items)


def _print_summary(result: ReconResult) -> None:
    table = Table(title=f"Recon summary: {result.domain}", show_lines=False)
    table.add_column("Section", style="bold")
    table.add_column("Result", justify="right")

    a_count = len(result.dns.a) if result.dns else 0
    table.add_row("DNS A records", str(a_count))
    table.add_row("WHOIS registrar", _short(_registrar(result)))
    table.add_row("Subdomains", str(len(result.subdomains)))
    table.add_row("Certificates", str(len(result.certificates)))
    table.add_row("Shodan hosts", str(len(result.shodan)))

    errors = [e for e in result.errors if e.kind == "error"]
    skipped = [e for e in result.errors if e.kind == "skipped"]
    table.add_row("Errors", f"[red]{len(errors)}[/red]" if errors else "0")
    table.add_row("Skipped sources", str(len(skipped)))
    console.print(table)

    for note in skipped:
        console.print(f"  [yellow]skipped[/yellow] {note.source}: {note.message}")
    for err in errors:
        console.print(f"  [red]error[/red] {err.source}: {err.message}")


def _registrar(result: ReconResult) -> Optional[str]:
    return result.whois.registrar if result.whois else None


def _short(value: Optional[str], width: int = 28) -> str:
    if not value:
        return "-"
    return value if len(value) <= width else value[: width - 1] + "…"


if __name__ == "__main__":
    app()
