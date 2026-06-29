"""Runtime configuration: API keys, HTTP defaults and source toggles.

Keys are read from the environment (and from a local ``.env`` file when
``python-dotenv`` is available). Key-gated sources self-skip when their key is
missing, so the tool always runs with whatever credentials are present.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Optional

try:  # python-dotenv is a hard dependency, but keep config importable without it.
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover - defensive only
    def load_dotenv(*_args, **_kwargs) -> bool:
        return False


USER_AGENT = "osintrecon/0.1 (+https://github.com/; educational OSINT tool)"
DEFAULT_HTTP_TIMEOUT = 20.0
DEFAULT_DNS_TIMEOUT = 5.0


@dataclass
class Config:
    virustotal_api_key: Optional[str] = None
    shodan_api_key: Optional[str] = None
    http_timeout: float = DEFAULT_HTTP_TIMEOUT
    dns_timeout: float = DEFAULT_DNS_TIMEOUT
    user_agent: str = USER_AGENT
    # Sources the user explicitly disabled (e.g. via --no-shodan).
    disabled_sources: set[str] = field(default_factory=set)

    @classmethod
    def from_env(cls, *, load_env_file: bool = True) -> "Config":
        if load_env_file:
            load_dotenv()
        return cls(
            virustotal_api_key=_clean(os.getenv("VIRUSTOTAL_API_KEY")),
            shodan_api_key=_clean(os.getenv("SHODAN_API_KEY")),
        )

    def has_virustotal(self) -> bool:
        return bool(self.virustotal_api_key)

    def has_shodan(self) -> bool:
        return bool(self.shodan_api_key)

    def is_enabled(self, source_name: str) -> bool:
        return source_name not in self.disabled_sources


def _clean(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    value = value.strip()
    return value or None
