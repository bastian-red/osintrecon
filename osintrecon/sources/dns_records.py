"""DNS record enumeration via dnspython."""

from __future__ import annotations

import dns.exception
import dns.resolver

from osintrecon.models import DnsRecords
from osintrecon.sources.base import Source, SourceResult

# Mapping of DnsRecords field -> DNS record type to query.
_RECORD_TYPES = {
    "a": "A",
    "aaaa": "AAAA",
    "mx": "MX",
    "ns": "NS",
    "txt": "TXT",
    "cname": "CNAME",
    "soa": "SOA",
}


class DnsSource(Source):
    name = "dns"
    requires_api_key = False

    def _resolver(self) -> dns.resolver.Resolver:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = self.config.dns_timeout
        resolver.timeout = self.config.dns_timeout
        return resolver

    def collect(self, domain: str) -> SourceResult:
        resolver = self._resolver()
        records = DnsRecords()
        for field_name, rdtype in _RECORD_TYPES.items():
            values = self._query(resolver, domain, rdtype)
            setattr(records, field_name, values)
        return SourceResult(dns=records)

    @staticmethod
    def _query(
        resolver: dns.resolver.Resolver, domain: str, rdtype: str
    ) -> list[str]:
        try:
            answers = resolver.resolve(domain, rdtype)
        except (
            dns.resolver.NXDOMAIN,
            dns.resolver.NoAnswer,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
        ):
            return []
        return sorted(rdata.to_text().strip('"') for rdata in answers)
