"""Certificate transparency search via crt.sh.

crt.sh exposes a JSON endpoint that returns logged certificates matching a
query. Querying ``%.domain`` returns certificates for the domain and its
subdomains; we extract both the certificate metadata and the subdomain names
found in each certificate's ``name_value`` field.
"""

from __future__ import annotations

import requests

from osintrecon.models import Certificate, Subdomain
from osintrecon.sources.base import Source, SourceResult

CRTSH_URL = "https://crt.sh/"


class CrtShSource(Source):
    name = "crtsh"
    requires_api_key = False

    def collect(self, domain: str) -> SourceResult:
        response = requests.get(
            CRTSH_URL,
            params={"q": f"%.{domain}", "output": "json"},
            headers={"User-Agent": self.config.user_agent},
            timeout=self.config.http_timeout,
        )
        response.raise_for_status()
        entries = response.json()
        return _parse(entries, domain, self.name)


def _parse(entries: list[dict], domain: str, source_name: str) -> SourceResult:
    certificates: list[Certificate] = []
    names: set[str] = set()
    domain = domain.lower().strip(".")

    for entry in entries:
        name_values = _clean_names(entry.get("name_value", ""), domain)
        names.update(name_values)
        certificates.append(
            Certificate(
                id=entry.get("id"),
                issuer=entry.get("issuer_name"),
                common_name=(entry.get("common_name") or "").lower() or None,
                name_values=sorted(name_values),
                not_before=entry.get("not_before"),
                not_after=entry.get("not_after"),
            )
        )

    subdomains = [
        Subdomain(name=name, sources={source_name}) for name in sorted(names)
    ]
    return SourceResult(subdomains=subdomains, certificates=certificates)


def _clean_names(raw: str, domain: str) -> set[str]:
    """Split a multi-line name_value, drop wildcards and out-of-scope names."""
    cleaned: set[str] = set()
    for line in raw.splitlines():
        name = line.strip().lower().lstrip("*.").strip(".")
        if not name:
            continue
        if name == domain or name.endswith("." + domain):
            cleaned.add(name)
    return cleaned
