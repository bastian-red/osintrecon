"""Tests for report generation (HTML rendering + JSON serialization)."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from osintrecon.models import (
    Certificate,
    DnsRecords,
    ReconResult,
    ShodanHost,
    SourceError,
    Subdomain,
    WhoisInfo,
)
from osintrecon.report.html_report import render_html, write_reports


def _sample_result() -> ReconResult:
    start = datetime(2026, 6, 26, 12, 0, 0, tzinfo=timezone.utc)
    end = datetime(2026, 6, 26, 12, 0, 5, tzinfo=timezone.utc)
    return ReconResult(
        domain="example.com",
        started_at=start,
        finished_at=end,
        dns=DnsRecords(a=["93.184.216.34"], mx=["10 mail.example.com."]),
        whois=WhoisInfo(
            registrar="Example Registrar",
            creation_date=datetime(1995, 8, 14, tzinfo=timezone.utc),
            name_servers=["a.iana-servers.net"],
        ),
        subdomains=[Subdomain("www.example.com", {"crtsh", "virustotal"})],
        certificates=[Certificate(id=1, common_name="example.com", issuer="R3")],
        shodan=[ShodanHost(ip="93.184.216.34", ports=[80, 443])],
        errors=[
            SourceError("shodan", "no SHODAN_API_KEY configured", kind="skipped"),
            SourceError("whois", "TimeoutError: slow", kind="error"),
        ],
    )


def test_render_html_includes_key_sections():
    html = render_html(_sample_result())
    assert "example.com" in html
    assert "www.example.com" in html
    assert "Example Registrar" in html
    assert "93.184.216.34" in html
    # Skipped vs error notes are both surfaced.
    assert "no SHODAN_API_KEY configured" in html
    assert "TimeoutError: slow" in html
    # Source badges for the subdomain.
    assert "crtsh" in html and "virustotal" in html


def test_write_reports_creates_files(tmp_path):
    result = _sample_result()
    written = write_reports(result, tmp_path, formats=("html", "json"))

    assert set(written) == {"html", "json"}
    assert written["html"].exists()
    assert written["json"].exists()
    # Stable, timestamped stem.
    assert written["html"].name == "example.com_20260626T120000Z.html"


def test_json_round_trips_sets_and_datetimes(tmp_path):
    result = _sample_result()
    path = write_reports(result, tmp_path, formats=("json",))["json"]
    data = json.loads(path.read_text(encoding="utf-8"))

    assert data["domain"] == "example.com"
    # set -> sorted list
    assert data["subdomains"][0]["sources"] == ["crtsh", "virustotal"]
    # datetime -> ISO string
    assert data["started_at"].startswith("2026-06-26T12:00:00")
    assert data["whois"]["creation_date"].startswith("1995-08-14")


def test_write_reports_respects_format_selection(tmp_path):
    result = _sample_result()
    written = write_reports(result, tmp_path, formats=("json",))
    assert set(written) == {"json"}
