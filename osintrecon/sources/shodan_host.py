"""Host data via the Shodan API (key-gated).

Resolves the domain's A records, then looks up each IP in Shodan. The number of
IPs is capped to keep API credit usage bounded.
"""

from __future__ import annotations

from typing import Optional

import dns.exception
import dns.resolver
import shodan

from osintrecon.models import ShodanHost
from osintrecon.sources.base import Source, SourceResult

_MAX_HOSTS = 3


class ShodanSource(Source):
    name = "shodan"
    requires_api_key = True

    def available(self) -> Optional[str]:
        base = super().available()
        if base is not None:
            return base
        if not self.config.has_shodan():
            return "no SHODAN_API_KEY configured"
        return None

    def collect(self, domain: str) -> SourceResult:
        ips = self._resolve_ips(domain)
        if not ips:
            return SourceResult(shodan=[])

        api = shodan.Shodan(self.config.shodan_api_key)
        hosts: list[ShodanHost] = []
        for ip in ips[:_MAX_HOSTS]:
            data = api.host(ip)
            hosts.append(
                ShodanHost(
                    ip=data.get("ip_str", ip),
                    ports=sorted(data.get("ports", []) or []),
                    hostnames=sorted(data.get("hostnames", []) or []),
                    org=data.get("org"),
                    os=data.get("os"),
                    vulns=sorted(data.get("vulns", []) or []),
                )
            )
        return SourceResult(shodan=hosts)

    def _resolve_ips(self, domain: str) -> list[str]:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = self.config.dns_timeout
        resolver.timeout = self.config.dns_timeout
        try:
            answers = resolver.resolve(domain, "A")
        except (
            dns.resolver.NXDOMAIN,
            dns.resolver.NoAnswer,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
        ):
            return []
        return sorted(rdata.to_text() for rdata in answers)
