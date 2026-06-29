"""Tests for WHOIS normalization (list vs scalar dates, dedup)."""

from __future__ import annotations

from datetime import datetime

import osintrecon.sources.whois_lookup as whois_lookup
from osintrecon.sources.whois_lookup import WhoisSource


def test_whois_normalizes_lists_and_scalars(monkeypatch, config):
    record = {
        "registrar": "Example Registrar, Inc.",
        # python-whois often returns a list of dates; pick the first datetime.
        "creation_date": [
            datetime(1995, 8, 14, 4, 0, 0),
            datetime(1995, 8, 14, 4, 0, 0),
        ],
        "expiration_date": datetime(2030, 8, 13, 4, 0, 0),
        "updated_date": None,
        "name_servers": ["A.IANA-SERVERS.NET", "a.iana-servers.net"],
        "emails": "abuse@example.com",
        "status": ["clientTransferProhibited", "clientTransferProhibited"],
    }
    monkeypatch.setattr(whois_lookup.whois, "whois", lambda domain: record)

    result = WhoisSource(config).run("example.com")

    assert result.error is None
    info = result.whois
    assert info.registrar == "Example Registrar, Inc."
    assert info.creation_date == datetime(1995, 8, 14, 4, 0, 0)
    assert info.expiration_date == datetime(2030, 8, 13, 4, 0, 0)
    assert info.updated_date is None
    # Name servers lowercased and de-duplicated.
    assert info.name_servers == ["a.iana-servers.net"]
    # Scalar email coerced to a one-item list.
    assert info.emails == ["abuse@example.com"]
    assert info.status == ["clienttransferprohibited"]


def test_whois_failure_becomes_source_error(monkeypatch, config):
    def _boom(domain):
        raise ConnectionError("whois server unreachable")

    monkeypatch.setattr(whois_lookup.whois, "whois", _boom)
    result = WhoisSource(config).run("example.com")

    assert result.whois is None
    assert result.error is not None
    assert result.error.kind == "error"
