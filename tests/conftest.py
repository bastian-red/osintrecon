"""Shared fixtures for the test suite."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from osintrecon.config import Config

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def config() -> Config:
    """A Config with no API keys and no .env loading (offline, deterministic)."""
    return Config(virustotal_api_key=None, shodan_api_key=None)


@pytest.fixture
def config_with_keys() -> Config:
    return Config(virustotal_api_key="vt-test-key", shodan_api_key="shodan-test-key")


def load_fixture(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))
