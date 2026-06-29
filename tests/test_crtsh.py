"""Tests for the crt.sh source: parsing, wildcard stripping, scope, dedup."""

from __future__ import annotations

import responses

from osintrecon.sources.crtsh import CRTSH_URL, CrtShSource
from tests.conftest import load_fixture


@responses.activate
def test_crtsh_parses_and_dedupes(config):
    responses.add(
        responses.GET,
        CRTSH_URL,
        json=load_fixture("crtsh_example.json"),
        status=200,
    )
    result = CrtShSource(config).run("example.com")

    assert result.error is None
    names = {s.name for s in result.subdomains}
    # Wildcards stripped, out-of-scope (unrelated.org) dropped, apex kept once.
    assert names == {
        "example.com",
        "www.example.com",
        "api.example.com",
        "mail.example.com",
    }
    # Every subdomain is attributed to the crtsh source.
    assert all(s.sources == {"crtsh"} for s in result.subdomains)
    # One Certificate per log entry.
    assert len(result.certificates) == 3
    assert {c.id for c in result.certificates} == {1001, 1002, 1003}


@responses.activate
def test_crtsh_http_error_becomes_source_error(config):
    responses.add(responses.GET, CRTSH_URL, status=502)
    result = CrtShSource(config).run("example.com")

    assert result.subdomains == []
    assert result.error is not None
    assert result.error.kind == "error"
    assert result.error.source == "crtsh"


@responses.activate
def test_crtsh_disabled_is_skipped(config):
    config.disabled_sources.add("crtsh")
    result = CrtShSource(config).run("example.com")

    assert result.error is not None
    assert result.error.kind == "skipped"
    assert len(responses.calls) == 0
