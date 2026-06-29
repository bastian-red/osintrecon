"""Dataclasses describing the result of a reconnaissance run.

These are plain containers; all population logic lives in the sources and the
aggregator. ``to_serializable`` flattens the model into JSON-friendly types
(sets become sorted lists, datetimes become ISO-8601 strings).
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Any, Optional


@dataclass
class DnsRecords:
    a: list[str] = field(default_factory=list)
    aaaa: list[str] = field(default_factory=list)
    mx: list[str] = field(default_factory=list)
    ns: list[str] = field(default_factory=list)
    txt: list[str] = field(default_factory=list)
    cname: list[str] = field(default_factory=list)
    soa: list[str] = field(default_factory=list)

    def is_empty(self) -> bool:
        return not any(
            (self.a, self.aaaa, self.mx, self.ns, self.txt, self.cname, self.soa)
        )


@dataclass
class WhoisInfo:
    registrar: Optional[str] = None
    creation_date: Optional[datetime] = None
    expiration_date: Optional[datetime] = None
    updated_date: Optional[datetime] = None
    name_servers: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    status: list[str] = field(default_factory=list)


@dataclass
class Subdomain:
    name: str
    sources: set[str] = field(default_factory=set)
    resolved_ips: list[str] = field(default_factory=list)


@dataclass
class Certificate:
    id: Optional[int] = None
    issuer: Optional[str] = None
    common_name: Optional[str] = None
    name_values: list[str] = field(default_factory=list)
    not_before: Optional[str] = None
    not_after: Optional[str] = None


@dataclass
class ShodanHost:
    ip: str
    ports: list[int] = field(default_factory=list)
    hostnames: list[str] = field(default_factory=list)
    org: Optional[str] = None
    os: Optional[str] = None
    vulns: list[str] = field(default_factory=list)


@dataclass
class SourceError:
    source: str
    message: str
    # "error" for a real failure, "skipped" when a key-gated source has no key.
    kind: str = "error"


@dataclass
class ReconResult:
    domain: str
    started_at: datetime
    finished_at: Optional[datetime] = None
    dns: Optional[DnsRecords] = None
    whois: Optional[WhoisInfo] = None
    subdomains: list[Subdomain] = field(default_factory=list)
    certificates: list[Certificate] = field(default_factory=list)
    shodan: list[ShodanHost] = field(default_factory=list)
    errors: list[SourceError] = field(default_factory=list)

    @property
    def duration_seconds(self) -> Optional[float]:
        if self.finished_at is None:
            return None
        return (self.finished_at - self.started_at).total_seconds()

    def to_serializable(self) -> dict[str, Any]:
        """Return a dict using only JSON-native types."""
        return _to_serializable(self)


def _to_serializable(value: Any) -> Any:
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {
            f.name: _to_serializable(getattr(value, f.name))
            for f in dataclasses.fields(value)
        }
    if isinstance(value, dict):
        return {k: _to_serializable(v) for k, v in value.items()}
    if isinstance(value, (set, frozenset)):
        return sorted(_to_serializable(v) for v in value)
    if isinstance(value, (list, tuple)):
        return [_to_serializable(v) for v in value]
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    return value
