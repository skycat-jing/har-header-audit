"""Header and cookie rules, written against what browsers actually enforce."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence

from har_header_audit.har import HarEntry

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


@dataclass(frozen=True)
class Finding:
    entry_index: int
    url: str
    code: str
    severity: str
    title: str
    detail: str

    def __str__(self) -> str:
        return f"[{self.severity}] {self.code} {self.url}: {self.title}"


def _parse_set_cookie(raw: str) -> List[Dict[str, str]]:
    """Split a possibly multi-valued Set-Cookie header into parsed cookies."""

    cookies: List[Dict[str, str]] = []
    for line in raw.split("\n"):
        parts = [p.strip() for p in line.split(";") if p.strip()]
        if not parts or "=" not in parts[0]:
            continue
        name, _, value = parts[0].partition("=")
        attrs: Dict[str, str] = {}
        for attr in parts[1:]:
            key, _, val = attr.partition("=")
            attrs[key.strip().lower()] = val.strip()
        cookies.append({"name": name.strip(), "value": value, "attrs": attrs})
    return cookies


def _header_tokens(value: Optional[str]) -> List[str]:
    if not value:
        return []
    return [token.strip().lower() for token in value.replace(",", " ").split() if token.strip()]


def _check_headers(entry: HarEntry) -> List[Finding]:
    findings: List[Finding] = []
    https = entry.scheme == "https"

    hsts = entry.header("strict-transport-security")
    if https and not hsts:
        findings.append(
            Finding(
                entry.index, entry.url, "H001", "medium",
                "Missing Strict-Transport-Security",
                "Without HSTS a first visit over http can be downgraded and stripped.",
            )
        )
    elif hsts and "max-age" not in hsts.lower():
        findings.append(
            Finding(
                entry.index, entry.url, "H002", "medium",
                "HSTS without max-age",
                f"Header {hsts!r} has no max-age, so browsers ignore it.",
            )
        )

    csp = entry.header("content-security-policy")
    if not csp:
        findings.append(
            Finding(
                entry.index, entry.url, "H003", "medium",
                "Missing Content-Security-Policy",
                "No CSP means any injected script runs with the page's origin.",
            )
        )
    else:
        lowered = csp.lower()
        if "unsafe-inline" in lowered:
            findings.append(
                Finding(
                    entry.index, entry.url, "H004", "medium",
                    "CSP allows 'unsafe-inline'",
                    "Inline script is allowed, which removes most XSS protection.",
                )
            )
        if "unsafe-eval" in lowered:
            findings.append(
                Finding(
                    entry.index, entry.url, "H005", "low",
                    "CSP allows 'unsafe-eval'",
                    "eval and Function() stay usable, widening the injection surface.",
                )
            )
        if "*" in lowered.split("default-src")[-1] and "default-src" in lowered:
            findings.append(
                Finding(
                    entry.index, entry.url, "H006", "low",
                    "CSP default-src is a wildcard",
                    "Any origin may load resources; the policy mostly documents intent.",
                )
            )

    xfo = entry.header("x-frame-options")
    frame_ancestors = "frame-ancestors" in (csp or "").lower()
    if not xfo and not frame_ancestors:
        findings.append(
            Finding(
                entry.index, entry.url, "H007", "medium",
                "Page can be framed",
                "Neither X-Frame-Options nor CSP frame-ancestors is set, so clickjacking "
                "protection is missing.",
            )
        )
    elif xfo and xfo.strip().lower() not in {"deny", "sameorigin"}:
        findings.append(
            Finding(
                entry.index, entry.url, "H008", "low",
                "Weak X-Frame-Options value",
                f"Value {xfo!r} is not DENY or SAMEORIGIN.",
            )
        )

    xcto = entry.header("x-content-type-options")
    if xcto is None:
        findings.append(
            Finding(
                entry.index, entry.url, "H009", "low",
                "Missing X-Content-Type-Options",
                "Without nosniff browsers may guess a content type and execute uploads.",
            )
        )
    elif xcto.strip().lower() != "nosniff":
        findings.append(
            Finding(
                entry.index, entry.url, "H010", "low",
                "X-Content-Type-Options is not nosniff",
                f"Value {xcto!r} does not stop MIME sniffing.",
            )
        )

    referrer = entry.header("referrer-policy")
    if referrer is None:
        findings.append(
            Finding(
                entry.index, entry.url, "H011", "low",
                "Missing Referrer-Policy",
                "Full URLs, including tokens in query strings, leak to other origins.",
            )
        )
    else:
        weak = {"unsafe-url", "no-referrer-when-downgrade"}
        if referrer.strip().lower() in weak:
            findings.append(
                Finding(
                    entry.index, entry.url, "H012", "low",
                    "Permissive Referrer-Policy",
                    f"Value {referrer!r} sends the full URL to other sites.",
                )
            )

    permissions = entry.header("permissions-policy")
    if permissions is None:
        findings.append(
            Finding(
                entry.index, entry.url, "H013", "info",
                "Missing Permissions-Policy",
                "Camera, microphone and geolocation stay available to any embedded frame.",
            )
        )

    server = entry.header("server")
    powered = entry.header("x-powered-by")
    if server and any(ch.isdigit() for ch in server):
        findings.append(
            Finding(
                entry.index, entry.url, "H014", "info",
                "Server header exposes a version",
                f"Value {server!r} tells an attacker which patches to try.",
            )
        )
    if powered:
        findings.append(
            Finding(
                entry.index, entry.url, "H015", "info",
                "X-Powered-By exposes the stack",
                f"Value {powered!r} is unnecessary and helps fingerprinting.",
            )
        )

    cors = entry.header("access-control-allow-origin")
    if cors == "*" and (entry.header("access-control-allow-credentials") or "").lower() == "true":
        findings.append(
            Finding(
                entry.index, entry.url, "H016", "high",
                "Wildcard CORS with credentials",
                "Browsers reject this combination, but the intent usually means a "
                "reflected origin elsewhere; verify the API's real CORS rule.",
            )
        )
    elif cors == "*" and "json" in entry.mime_type.lower():
        findings.append(
            Finding(
                entry.index, entry.url, "H017", "info",
                "Wildcard CORS on a JSON response",
                "Any site can read this response. Fine for public data, not for user data.",
            )
        )

    return findings


def _check_cookies(entry: HarEntry) -> List[Finding]:
    findings: List[Finding] = []
    raw = entry.header("set-cookie")
    if not raw:
        return findings

    for cookie in _parse_set_cookie(raw):
        name = cookie["name"]
        attrs = cookie["attrs"]
        if "secure" not in attrs and entry.scheme == "https":
            findings.append(
                Finding(
                    entry.index, entry.url, "C001", "medium",
                    f"Cookie {name} without Secure",
                    "The cookie can be sent over plain http and captured on the wire.",
                )
            )
        if "httponly" not in attrs:
            findings.append(
                Finding(
                    entry.index, entry.url, "C002", "medium",
                    f"Cookie {name} without HttpOnly",
                    "Any script on the page can read this cookie.",
                )
            )
        same_site = attrs.get("samesite", "")
        if not same_site:
            findings.append(
                Finding(
                    entry.index, entry.url, "C003", "low",
                    f"Cookie {name} without SameSite",
                    "Modern browsers default to Lax, but older ones send it cross-site.",
                )
            )
        elif same_site.lower() == "none" and "secure" not in attrs:
            findings.append(
                Finding(
                    entry.index, entry.url, "C004", "high",
                    f"Cookie {name} is SameSite=None without Secure",
                    "Browsers drop this cookie outright, so the session may break.",
                )
            )
        if not attrs.get("domain") and not attrs.get("path"):
            findings.append(
                Finding(
                    entry.index, entry.url, "C005", "info",
                    f"Cookie {name} relies on default scope",
                    "No Domain or Path is set; the cookie applies to this path only.",
                )
            )
        if attrs.get("max-age") == "0" or "expires" in attrs and "1970" in attrs.get("expires", ""):
            findings.append(
                Finding(
                    entry.index, entry.url, "C006", "info",
                    f"Cookie {name} is cleared here",
                    "Expiry in the past deletes the cookie; useful to know when tracing "
                    "a logout flow.",
                )
            )

    return findings


def _check_cache(entry: HarEntry) -> List[Finding]:
    findings: List[Finding] = []
    cache = (entry.header("cache-control") or "").lower()
    if entry.status >= 400:
        return findings

    sensitive = any(
        token in entry.path.lower()
        for token in ("/account", "/user", "/profile", "/settings", "/admin", "/billing")
    )
    if sensitive and "no-store" not in cache and "private" not in cache:
        findings.append(
            Finding(
                entry.index, entry.url, "K001", "medium",
                "Sensitive page may be cached",
                f"Cache-Control is {cache or 'unset'!r}; shared caches may store this page.",
            )
        )

    if entry.method == "GET" and entry.status == 200 and entry.response_body_size == 0:
        findings.append(
            Finding(
                entry.index, entry.url, "K002", "info",
                "Response body was not captured",
                "HAR has no content for this entry; header checks still apply, body "
                "checks cannot run.",
            )
        )
    return findings


def audit_entry(entry: HarEntry) -> List[Finding]:
    return _check_headers(entry) + _check_cookies(entry) + _check_cache(entry)


def audit_entries(
    entries: Iterable[HarEntry], include_assets: bool = False
) -> List[Finding]:
    findings: List[Finding] = []
    for entry in entries:
        if not include_assets and not (entry.is_html or entry.status == 0):
            continue
        if entry.scheme not in {"http", "https"}:
            continue
        findings.extend(audit_entry(entry))
    return sorted(
        findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.entry_index, f.code)
    )


def summarize(findings: Sequence[Finding]) -> str:
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in findings:
        counts[finding.severity] += 1
    return (
        f"{counts['high']} high, {counts['medium']} medium, "
        f"{counts['low']} low, {counts['info']} info"
    )
