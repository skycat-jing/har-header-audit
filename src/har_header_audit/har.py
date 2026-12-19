"""Reading HAR 1.2 captures into a small, flat structure."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from urllib.parse import urlparse


class HarError(ValueError):
    """The file is not a usable HAR capture."""


@dataclass(frozen=True)
class HarEntry:
    index: int
    method: str
    url: str
    status: int
    mime_type: str
    response_headers: Dict[str, str]
    request_headers: Dict[str, str] = field(default_factory=dict)
    response_body_size: int = 0
    started_at: Optional[str] = None

    @property
    def host(self) -> str:
        return urlparse(self.url).hostname or ""

    @property
    def path(self) -> str:
        return urlparse(self.url).path or "/"

    @property
    def scheme(self) -> str:
        return urlparse(self.url).scheme

    @property
    def is_html(self) -> bool:
        return "html" in self.mime_type.lower()

    def header(self, name: str) -> Optional[str]:
        return self.response_headers.get(name.lower())

    def label(self) -> str:
        return f"{self.method} {self.url}"


def _headers(raw: Optional[List[dict]]) -> Dict[str, str]:
    result: Dict[str, str] = {}
    for item in raw or []:
        name = str(item.get("name", "")).lower()
        if not name:
            continue
        value = str(item.get("value", ""))
        # Repeated headers such as Set-Cookie must all survive.
        if name in result:
            result[name] = result[name] + "\n" + value
        else:
            result[name] = value
    return result


def read_entries(document: dict) -> List[HarEntry]:
    try:
        raw_entries = document["log"]["entries"]
    except (KeyError, TypeError):
        raise HarError("not a HAR file: missing log.entries") from None

    if not isinstance(raw_entries, list):
        raise HarError("log.entries is not a list")

    entries: List[HarEntry] = []
    for index, raw in enumerate(raw_entries):
        if not isinstance(raw, dict):
            continue
        request = raw.get("request") or {}
        response = raw.get("response") or {}
        content = response.get("content") or {}
        try:
            status = int(response.get("status") or 0)
        except (TypeError, ValueError):
            status = 0
        entries.append(
            HarEntry(
                index=index,
                method=str(request.get("method", "GET")).upper(),
                url=str(request.get("url", "")),
                status=status,
                mime_type=str(content.get("mimeType", "")),
                response_headers=_headers(response.get("headers")),
                request_headers=_headers(request.get("headers")),
                response_body_size=int(content.get("size") or 0),
                started_at=raw.get("startedDateTime"),
            )
        )
    return entries


def load_har(path: str) -> List[HarEntry]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            document = json.load(handle)
    except OSError as exc:
        raise HarError(f"cannot read {path}: {exc.strerror}") from None
    except json.JSONDecodeError as exc:
        raise HarError(f"{path} is not valid JSON: {exc.msg} at line {exc.lineno}") from None
    return read_entries(document)


def documents_only(entries: List[HarEntry]) -> List[HarEntry]:
    """Keep the page loads; the header rules are about documents, not assets."""

    return [e for e in entries if e.is_html or e.status == 0]
