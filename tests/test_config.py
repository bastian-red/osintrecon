"""Tests for Config: env parsing and source availability toggles."""

from __future__ import annotations

from osintrecon.config import Config
from osintrecon.sources.shodan_host import ShodanSource
from osintrecon.sources.virustotal import VirusTotalSource


def test_from_env_reads_and_strips_keys(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "  vt123  ")
    monkeypatch.setenv("SHODAN_API_KEY", "shodan456")
    cfg = Config.from_env(load_env_file=False)

    assert cfg.virustotal_api_key == "vt123"
    assert cfg.shodan_api_key == "shodan456"
    assert cfg.has_virustotal() and cfg.has_shodan()


def test_from_env_treats_blank_as_absent(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "   ")
    monkeypatch.delenv("SHODAN_API_KEY", raising=False)
    cfg = Config.from_env(load_env_file=False)

    assert cfg.virustotal_api_key is None
    assert cfg.shodan_api_key is None
    assert not cfg.has_virustotal()
    assert not cfg.has_shodan()


def test_availability_reflects_keys_and_toggles():
    no_keys = Config()
    assert "VIRUSTOTAL_API_KEY" in (VirusTotalSource(no_keys).available() or "")
    assert "SHODAN_API_KEY" in (ShodanSource(no_keys).available() or "")

    with_keys = Config(virustotal_api_key="x", shodan_api_key="y")
    assert VirusTotalSource(with_keys).available() is None
    assert ShodanSource(with_keys).available() is None

    # An explicit disable wins even when the key is present.
    with_keys.disabled_sources.add("virustotal")
    assert VirusTotalSource(with_keys).available() == "disabled by user"
