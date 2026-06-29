"""Data sources. One module per source, all implementing the Source contract."""

from osintrecon.sources.base import Source, SourceResult
from osintrecon.sources.crtsh import CrtShSource
from osintrecon.sources.dns_records import DnsSource
from osintrecon.sources.shodan_host import ShodanSource
from osintrecon.sources.virustotal import VirusTotalSource
from osintrecon.sources.whois_lookup import WhoisSource

# Default ordering used by the aggregator/CLI.
ALL_SOURCES: list[type[Source]] = [
    DnsSource,
    WhoisSource,
    CrtShSource,
    VirusTotalSource,
    ShodanSource,
]

__all__ = [
    "Source",
    "SourceResult",
    "DnsSource",
    "WhoisSource",
    "CrtShSource",
    "VirusTotalSource",
    "ShodanSource",
    "ALL_SOURCES",
]
