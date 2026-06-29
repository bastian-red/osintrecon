"""WHOIS lookup via python-whois, normalizing its loose return shapes."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

import whois

from osintrecon.models import WhoisInfo
from osintrecon.sources.base import Source, SourceResult


class WhoisSource(Source):
    name = "whois"
    requires_api_key = False

    def collect(self, domain: str) -> SourceResult:
        record = whois.whois(domain)
        info = WhoisInfo(
            registrar=_first_str(_get(record, "registrar")),
            creation_date=_first_datetime(_get(record, "creation_date")),
            expiration_date=_first_datetime(_get(record, "expiration_date")),
            updated_date=_first_datetime(_get(record, "updated_date")),
            name_servers=_str_list(_get(record, "name_servers")),
            emails=_str_list(_get(record, "emails")),
            status=_str_list(_get(record, "status")),
        )
        return SourceResult(whois=info)


def _get(record: Any, key: str) -> Any:
    # python-whois returns a dict subclass; attribute and item access both work.
    try:
        return record.get(key)
    except AttributeError:  # pragma: no cover - defensive
        return getattr(record, key, None)


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [v for v in value if v is not None]
    return [value]


def _first_str(value: Any) -> Optional[str]:
    items = _as_list(value)
    return str(items[0]).strip() if items else None


def _first_datetime(value: Any) -> Optional[datetime]:
    for item in _as_list(value):
        if isinstance(item, datetime):
            return item
    return None


def _str_list(value: Any) -> list[str]:
    seen: dict[str, None] = {}
    for item in _as_list(value):
        text = str(item).strip().lower()
        if text:
            seen.setdefault(text, None)
    return list(seen)
