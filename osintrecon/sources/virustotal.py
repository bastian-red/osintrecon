"""Subdomain enumeration via the VirusTotal v3 API (key-gated)."""

from __future__ import annotations

from typing import Optional

import requests

from osintrecon.models import Subdomain
from osintrecon.sources.base import Source, SourceResult

VT_SUBDOMAINS_URL = "https://www.virustotal.com/api/v3/domains/{domain}/subdomains"
_PAGE_LIMIT = 40
_MAX_PAGES = 10  # safety cap to bound free-tier usage


class VirusTotalSource(Source):
    name = "virustotal"
    requires_api_key = True

    def available(self) -> Optional[str]:
        base = super().available()
        if base is not None:
            return base
        if not self.config.has_virustotal():
            return "no VIRUSTOTAL_API_KEY configured"
        return None

    def collect(self, domain: str) -> SourceResult:
        headers = {
            "x-apikey": self.config.virustotal_api_key or "",
            "User-Agent": self.config.user_agent,
            "Accept": "application/json",
        }
        url: Optional[str] = VT_SUBDOMAINS_URL.format(domain=domain)
        params: Optional[dict] = {"limit": _PAGE_LIMIT}
        names: set[str] = set()

        for _ in range(_MAX_PAGES):
            if not url:
                break
            response = requests.get(
                url,
                headers=headers,
                params=params,
                timeout=self.config.http_timeout,
            )
            response.raise_for_status()
            payload = response.json()
            for item in payload.get("data", []):
                identifier = (item.get("id") or "").lower().strip(".")
                if identifier:
                    names.add(identifier)
            url = payload.get("links", {}).get("next")
            params = None  # the "next" link already encodes pagination params

        subdomains = [
            Subdomain(name=name, sources={self.name}) for name in sorted(names)
        ]
        return SourceResult(subdomains=subdomains)
