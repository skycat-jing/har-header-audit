import json
import os
import tempfile
import unittest

from har_header_audit.har import HarError, documents_only, load_har, read_entries
from har_header_audit.rules import audit_entries, audit_entry, summarize


def make_entry(url="https://example.com/", status=200, mime="text/html", headers=None, method="GET"):
    return {
        "startedDateTime": "2026-12-19T00:00:00Z",
        "request": {"method": method, "url": url, "headers": []},
        "response": {
            "status": status,
            "headers": [{"name": k, "value": v} for k, v in (headers or {}).items()],
            "content": {"mimeType": mime, "size": 120},
        },
    }


GOOD_HEADERS = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=()",
    "X-Frame-Options": "DENY",
}


class HarReadingTests(unittest.TestCase):
    def test_reads_entries(self):
        doc = {"log": {"entries": [make_entry()]}}
        entries = read_entries(doc)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].host, "example.com")
        self.assertTrue(entries[0].is_html)

    def test_missing_log_is_error(self):
        with self.assertRaises(HarError):
            read_entries({"nope": 1})

    def test_load_from_disk(self):
        doc = {"log": {"entries": [make_entry()]}}
        with tempfile.NamedTemporaryFile("w", suffix=".har", delete=False) as handle:
            json.dump(doc, handle)
            path = handle.name
        try:
            self.assertEqual(len(load_har(path)), 1)
        finally:
            os.unlink(path)

    def test_invalid_json_is_error(self):
        with tempfile.NamedTemporaryFile("w", suffix=".har", delete=False) as handle:
            handle.write("{not json")
            path = handle.name
        try:
            with self.assertRaises(HarError):
                load_har(path)
        finally:
            os.unlink(path)

    def test_documents_only_filters_assets(self):
        doc = {"log": {"entries": [make_entry(), make_entry(url="https://example.com/a.css", mime="text/css")]}}
        self.assertEqual(len(documents_only(read_entries(doc))), 1)


class RuleTests(unittest.TestCase):
    def _codes(self, headers, url="https://example.com/"):
        entry = read_entries({"log": {"entries": [make_entry(url=url, headers=headers)]}})[0]
        return {f.code for f in audit_entry(entry)}

    def test_good_headers_produce_no_high_findings(self):
        entry = read_entries({"log": {"entries": [make_entry(headers=GOOD_HEADERS)]}})[0]
        high = [f for f in audit_entry(entry) if f.severity == "high"]
        self.assertEqual(high, [])

    def test_missing_hsts_on_https(self):
        codes = self._codes({})
        self.assertIn("H001", codes)

    def test_no_hsts_required_on_http(self):
        codes = self._codes({}, url="http://example.com/")
        self.assertNotIn("H001", codes)

    def test_csp_unsafe_inline(self):
        codes = self._codes({"Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline'"})
        self.assertIn("H004", codes)

    def test_frame_ancestors_satisfies_framing(self):
        codes = self._codes({"Content-Security-Policy": "frame-ancestors 'self'"})
        self.assertNotIn("H007", codes)

    def test_cookie_without_secure_and_httponly(self):
        codes = self._codes({"Set-Cookie": "sid=abc; Path=/"})
        self.assertIn("C001", codes)
        self.assertIn("C002", codes)

    def test_cookie_samesite_none_without_secure(self):
        codes = self._codes({"Set-Cookie": "sid=abc; SameSite=None; Path=/"})
        self.assertIn("C004", codes)

    def test_multiple_set_cookie_headers_are_split(self):
        entry = read_entries(
            {
                "log": {
                    "entries": [
                        make_entry(
                            headers={
                                "Set-Cookie": "a=1; Secure; HttpOnly; SameSite=Lax\nb=2; Path=/",
                            }
                        )
                    ]
                }
            }
        )[0]
        codes = [f.code for f in audit_entry(entry)]
        self.assertIn("C001", codes)

    def test_wildcard_cors_with_credentials(self):
        codes = self._codes(
            {
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Credentials": "true",
            }
        )
        self.assertIn("H016", codes)

    def test_sensitive_page_cacheable(self):
        codes = self._codes({}, url="https://example.com/account/settings")
        self.assertIn("K001", codes)

    def test_summary_counts_all_severities(self):
        doc = {"log": {"entries": [make_entry()]}}
        findings = audit_entries(read_entries(doc))
        text = summarize(findings)
        self.assertIn("high", text)
        self.assertIn("info", text)

    def test_assets_skipped_by_default(self):
        doc = {"log": {"entries": [make_entry(url="https://example.com/app.js", mime="application/javascript")]}}
        self.assertEqual(audit_entries(read_entries(doc)), [])
        self.assertTrue(audit_entries(read_entries(doc), include_assets=True))


if __name__ == "__main__":
    unittest.main()
