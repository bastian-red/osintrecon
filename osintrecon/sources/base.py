"""The Source contract shared by every data source.

A source never raises out of :meth:`run`: any network or parsing failure is
captured and returned as a :class:`SourceError` inside :class:`SourceResult`.
This way one failing or missing source never aborts the whole run (graceful
degradation). Subclasses implement :meth:`collect`, which *may* raise; the base
:meth:`run` wrapper turns exceptions into errors.
"""

from __future__ import annotations

import abc
from dataclasses import dataclass, field
from typing import Optional

from osintrecon.config import Config
from osintrecon.models import (
    Certificate,
    DnsRecords,
    ShodanHost,
    SourceError,
    Subdomain,
    WhoisInfo,
)


@dataclass
class SourceResult:
    """Partial result contributed by a single source."""

    dns: Optional[DnsRecords] = None
    whois: Optional[WhoisInfo] = None
    subdomains: list[Subdomain] = field(default_factory=list)
    certificates: list[Certificate] = field(default_factory=list)
    shodan: list[ShodanHost] = field(default_factory=list)
    error: Optional[SourceError] = None


class Source(abc.ABC):
    """Base class for all data sources."""

    #: Stable, lowercase identifier used in reports and CLI flags.
    name: str = "source"
    #: Whether this source needs an API key to do anything useful.
    requires_api_key: bool = False

    def __init__(self, config: Config) -> None:
        self.config = config

    def available(self) -> Optional[str]:
        """Return ``None`` when runnable, otherwise a skip reason string."""
        if not self.config.is_enabled(self.name):
            return "disabled by user"
        return None

    @abc.abstractmethod
    def collect(self, domain: str) -> SourceResult:
        """Do the actual work. May raise; :meth:`run` handles exceptions."""

    def run(self, domain: str) -> SourceResult:
        skip_reason = self.available()
        if skip_reason is not None:
            kind = "skipped" if skip_reason != "disabled by user" else "skipped"
            return SourceResult(
                error=SourceError(source=self.name, message=skip_reason, kind=kind)
            )
        try:
            return self.collect(domain)
        except Exception as exc:  # noqa: BLE001 - sources must degrade gracefully
            return SourceResult(
                error=SourceError(
                    source=self.name,
                    message=f"{type(exc).__name__}: {exc}",
                    kind="error",
                )
            )
