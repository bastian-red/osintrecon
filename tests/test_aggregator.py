"""Tests for the aggregator: merge, cross-source dedup, error isolation."""

from __future__ import annotations

from osintrecon.aggregator import run_recon
from osintrecon.config import Config
from osintrecon.models import Certificate, DnsRecords, Subdomain
from osintrecon.sources.base import Source, SourceResult


class _StaticSource(Source):
    """Test double returning a canned SourceResult."""

    name = "static"

    def __init__(self, config, result):  # noqa: ANN001
        super().__init__(config)
        self._result = result

    def collect(self, domain):  # noqa: ANN001
        return self._result


def test_aggregator_merges_subdomains_across_sources():
    cfg = Config()
    src_a = type("SrcA", (_StaticSource,), {"name": "crtsh"})
    src_b = type("SrcB", (_StaticSource,), {"name": "virustotal"})

    res_a = SourceResult(
        dns=DnsRecords(a=["1.1.1.1"]),
        subdomains=[
            Subdomain("www.example.com", {"crtsh"}),
            Subdomain("a.example.com", {"crtsh"}),
        ],
        certificates=[Certificate(id=1, not_after="2025-05-01T00:00:00")],
    )
    res_b = SourceResult(
        subdomains=[
            Subdomain("www.example.com", {"virustotal"}),
            Subdomain("b.example.com", {"virustotal"}),
        ],
    )

    result = run_recon(
        "example.com",
        cfg,
        sources=[
            lambda c: src_a(c, res_a),
            lambda c: src_b(c, res_b),
        ],
    )

    by_name = {s.name: s for s in result.subdomains}
    assert set(by_name) == {"www.example.com", "a.example.com", "b.example.com"}
    # The shared subdomain carries both sources.
    assert by_name["www.example.com"].sources == {"crtsh", "virustotal"}
    # Subdomains are sorted by name.
    assert [s.name for s in result.subdomains] == sorted(by_name)
    assert result.dns.a == ["1.1.1.1"]
    assert len(result.certificates) == 1
    assert result.finished_at is not None


def test_aggregator_isolates_failing_source():
    cfg = Config()

    class Boom(_StaticSource):
        name = "boom"

        def collect(self, domain):  # noqa: ANN001
            raise RuntimeError("kaboom")

    good = SourceResult(subdomains=[Subdomain("ok.example.com", {"good"})])

    result = run_recon(
        "example.com",
        cfg,
        sources=[
            lambda c: type("Good", (_StaticSource,), {"name": "good"})(c, good),
            lambda c: Boom(c, SourceResult()),
        ],
    )

    # The good source still contributed despite the other blowing up.
    assert [s.name for s in result.subdomains] == ["ok.example.com"]
    errors = [e for e in result.errors if e.kind == "error"]
    assert any(e.source == "boom" for e in errors)
