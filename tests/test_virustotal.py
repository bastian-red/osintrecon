"""Tests for the VirusTotal source: header, pagination, key gating."""

from __future__ import annotations

import responses

from osintrecon.sources.virustotal import VT_SUBDOMAINS_URL, VirusTotalSource
from tests.conftest import load_fixture

_BASE = VT_SUBDOMAINS_URL.format(domain="example.com")


@responses.activate
def test_virustotal_paginates_and_dedupes(config_with_keys):
    # Two responses on the same path are returned in registration order.
    responses.add(responses.GET, _BASE, json=load_fixture("vt_page1.json"), status=200)
    responses.add(responses.GET, _BASE, json=load_fixture("vt_page2.json"), status=200)

    result = VirusTotalSource(config_with_keys).run("example.com")

    assert result.error is None
    names = {s.name for s in result.subdomains}
    assert names == {"www.example.com", "api.example.com", "vpn.example.com"}
    assert all(s.sources == {"virustotal"} for s in result.subdomains)

    # API key is sent in the x-apikey header on every request.
    assert len(responses.calls) == 2
    for call in responses.calls:
        assert call.request.headers["x-apikey"] == "vt-test-key"


def test_virustotal_skipped_without_key(config):
    result = VirusTotalSource(config).run("example.com")

    assert result.subdomains == []
    assert result.error is not None
    assert result.error.kind == "skipped"
    assert "VIRUSTOTAL_API_KEY" in result.error.message


@responses.activate
def test_virustotal_http_error_becomes_source_error(config_with_keys):
    responses.add(responses.GET, _BASE, status=401)
    result = VirusTotalSource(config_with_keys).run("example.com")

    assert result.error is not None
    assert result.error.kind == "error"
