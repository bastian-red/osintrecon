"""Tests for the DNS source using a monkeypatched resolver."""

from __future__ import annotations

import dns.resolver
import pytest

from osintrecon.sources.dns_records import DnsSource


class _FakeRdata:
    def __init__(self, text: str) -> None:
        self._text = text

    def to_text(self) -> str:
        return self._text


def _make_resolve(answers: dict[str, list[str]]):
    def _resolve(self, name, rdtype):  # noqa: ANN001 - matches dnspython signature
        if rdtype in answers:
            return [_FakeRdata(t) for t in answers[rdtype]]
        raise dns.resolver.NoAnswer()

    return _resolve


def test_dns_collects_present_records(monkeypatch, config):
    monkeypatch.setattr(
        dns.resolver.Resolver,
        "resolve",
        _make_resolve(
            {
                "A": ["93.184.216.34"],
                "MX": ["10 mail.example.com."],
                "TXT": ['"v=spf1 -all"'],
            }
        ),
    )
    result = DnsSource(config).run("example.com")

    assert result.error is None
    assert result.dns.a == ["93.184.216.34"]
    assert result.dns.mx == ["10 mail.example.com."]
    # Surrounding quotes are stripped from TXT values.
    assert result.dns.txt == ["v=spf1 -all"]
    # Record types with no answer come back empty, not missing.
    assert result.dns.aaaa == []
    assert result.dns.ns == []


def test_dns_nxdomain_yields_empty_records(monkeypatch, config):
    def _raise(self, name, rdtype):  # noqa: ANN001
        raise dns.resolver.NXDOMAIN()

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", _raise)
    result = DnsSource(config).run("nope.invalid")

    assert result.error is None
    assert result.dns.is_empty()


def test_dns_unexpected_error_becomes_source_error(monkeypatch, config):
    def _boom(self, name, rdtype):  # noqa: ANN001
        raise RuntimeError("resolver exploded")

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", _boom)
    result = DnsSource(config).run("example.com")

    assert result.dns is None
    assert result.error is not None
    assert result.error.kind == "error"
