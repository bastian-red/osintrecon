"""Orchestrate sources concurrently and merge their results.

Sources are I/O-bound (network calls), so they run in a thread pool. Each
source returns a :class:`SourceResult` that never raises; the aggregator merges
the partial results into a single :class:`ReconResult`, deduplicating
subdomains across sources and collecting per-source errors/skips.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Iterable, Optional

from osintrecon.config import Config
from osintrecon.models import ReconResult, Subdomain
from osintrecon.sources import ALL_SOURCES
from osintrecon.sources.base import Source, SourceResult


def run_recon(
    domain: str,
    config: Config,
    sources: Optional[Iterable[type[Source]]] = None,
    *,
    progress_callback=None,
) -> ReconResult:
    """Run all enabled sources against ``domain`` and merge the results.

    ``progress_callback`` (optional) is called with the source name each time a
    source finishes, for CLI progress reporting.
    """
    source_classes = list(sources if sources is not None else ALL_SOURCES)
    instances = [cls(config) for cls in source_classes]

    result = ReconResult(domain=domain, started_at=_now())

    max_workers = max(1, len(instances))
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {
            executor.submit(inst.run, domain): inst for inst in instances
        }
        for future in as_completed(futures):
            inst = futures[future]
            partial = future.result()
            _merge(result, partial)
            if progress_callback is not None:
                progress_callback(inst.name)

    _finalize(result)
    result.finished_at = _now()
    return result


def _merge(result: ReconResult, partial: SourceResult) -> None:
    if partial.dns is not None:
        result.dns = partial.dns
    if partial.whois is not None:
        result.whois = partial.whois
    if partial.certificates:
        result.certificates.extend(partial.certificates)
    if partial.shodan:
        result.shodan.extend(partial.shodan)
    if partial.subdomains:
        _merge_subdomains(result, partial.subdomains)
    if partial.error is not None:
        result.errors.append(partial.error)


def _merge_subdomains(result: ReconResult, new: list[Subdomain]) -> None:
    index = {sub.name: sub for sub in result.subdomains}
    for sub in new:
        existing = index.get(sub.name)
        if existing is None:
            merged = Subdomain(
                name=sub.name,
                sources=set(sub.sources),
                resolved_ips=list(sub.resolved_ips),
            )
            index[sub.name] = merged
            result.subdomains.append(merged)
        else:
            existing.sources.update(sub.sources)
            for ip in sub.resolved_ips:
                if ip not in existing.resolved_ips:
                    existing.resolved_ips.append(ip)


def _finalize(result: ReconResult) -> None:
    result.subdomains.sort(key=lambda s: s.name)
    result.certificates.sort(key=lambda c: (c.not_after or "", c.id or 0))


def _now() -> datetime:
    return datetime.now(timezone.utc)
