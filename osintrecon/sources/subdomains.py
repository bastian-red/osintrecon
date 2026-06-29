"""Subdomain post-processing: optional DNS liveness resolution.

Subdomain discovery and cross-source de-duplication happen in the aggregator.
This module adds an optional pass that resolves each discovered subdomain's A
records, both to confirm it is live and to enrich the report with IPs.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import dns.exception
import dns.resolver

from osintrecon.config import Config
from osintrecon.models import Subdomain

_MAX_WORKERS = 20


def resolve_subdomains(
    subdomains: list[Subdomain], config: Config
) -> list[Subdomain]:
    """Populate ``resolved_ips`` for each subdomain (in place) and return it."""
    if not subdomains:
        return subdomains

    def _resolve(sub: Subdomain) -> None:
        sub.resolved_ips = _resolve_a(sub.name, config)

    workers = min(_MAX_WORKERS, len(subdomains))
    with ThreadPoolExecutor(max_workers=workers) as executor:
        list(executor.map(_resolve, subdomains))
    return subdomains


def _resolve_a(name: str, config: Config) -> list[str]:
    resolver = dns.resolver.Resolver()
    resolver.lifetime = config.dns_timeout
    resolver.timeout = config.dns_timeout
    try:
        answers = resolver.resolve(name, "A")
    except (
        dns.resolver.NXDOMAIN,
        dns.resolver.NoAnswer,
        dns.resolver.NoNameservers,
        dns.exception.Timeout,
    ):
        return []
    except Exception:  # noqa: BLE001 - resolution is best-effort
        return []
    return sorted(rdata.to_text() for rdata in answers)
