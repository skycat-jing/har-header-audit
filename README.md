# har-header-audit

A HAR file is what DevTools gives you when you save a page load: every request, every
response header. It is the easiest way to capture "what does this site actually send"
from a browser you already control, including behind a login. `har-header-audit` reads
that file and reports the security problems the headers reveal.

It never replays requests. It reads the capture you already have, so it works offline
and on internal sites you cannot reach from CI.

## What it checks

Headers, on HTML documents:

- HSTS present and carrying `max-age` (H001, H002)
- Content-Security-Policy present, and whether it falls back on `unsafe-inline`,
  `unsafe-eval` or a wildcard `default-src` (H003-H006)
- Clickjacking protection through `X-Frame-Options` or CSP `frame-ancestors`
  (H007, H008)
- `X-Content-Type-Options: nosniff` (H009, H010)
- `Referrer-Policy` present and not `unsafe-url` (H011, H012)
- `Permissions-Policy` (H013)
- Version disclosure in `Server` and `X-Powered-By` (H014, H015)
- Wildcard CORS, especially next to `Access-Control-Allow-Credentials` (H016, H017)

Cookies, from every `Set-Cookie`:

- `Secure` on https responses (C001)
- `HttpOnly` (C002)
- `SameSite` present, and not `None` without `Secure` (C003, C004)
- Default scope and deletion cookies, for tracing logout flows (C005, C006)

Caching:

- Account, user, admin and billing pages without `no-store` or `private` (K001)
- Entries where the body was not captured, so body checks cannot run (K002)

## Install

```bash
pip install .
```

Python 3.9 or newer, no dependencies.

## Use

1. Open the page in Chrome or Firefox DevTools, Network tab, reload, right-click,
   "Save all as HAR".
2. Run:

```console
$ har-header-audit capture.har
medium  H001  https://example.com/login
        Missing Strict-Transport-Security
        Without HSTS a first visit over http can be downgraded and stripped.
medium  C002  https://example.com/login
        Cookie sid without HttpOnly
        Any script on the page can read this cookie.

0 high, 2 medium, 3 low, 2 info
```

Flags:

- `--assets` audits scripts, styles and XHR too, not just documents.
- `--json` prints machine-readable findings.
- `--fail-on medium` exits 1 when a medium or worse finding exists:

```yaml
- name: Header audit
  run: har-header-audit capture.har --fail-on high
```

## Library

```python
from har_header_audit import load_har, audit_entries

for finding in audit_entries(load_har("capture.har")):
    print(finding.severity, finding.code, finding.title)
```

## Notes

- HAR files contain cookies and tokens. Do not commit captures to a repository; the
  rules only read headers, but the file itself holds the session.
- The rules describe what the capture shows. A missing header on a redirect response
  may be harmless; read findings next to the entry's status code.
- CSP quality beyond the three checks above is out of scope. This is a fast triage,
  not a replacement for a policy review.

## Tests

```bash
python -m unittest discover -s tests
```

## License

MIT
