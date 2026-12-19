import importlib.util
import pathlib
import urllib.error
import urllib.request
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "update_165_feed.py"
SPEC = importlib.util.spec_from_file_location("privacy_guard_165_feed", SCRIPT)
FEED = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FEED)


class FeedUpdaterSecurityTests(unittest.TestCase):
    def test_only_https_gov_tw_hosts_are_accepted(self):
        allowed = [
            "https://data.gov.tw/api/v2/rest/dataset/176455",
            "https://opdadm.moi.gov.tw/resource.csv",
            "https://gov.tw/",
        ]
        rejected = [
            "http://data.gov.tw/",
            "https://data.gov.tw.attacker.example/",
            "https://evilgov.tw/",
            "https://user@data.gov.tw/",
            "https://data.gov.tw:8443/",
            "file:///etc/passwd",
        ]
        for url in allowed:
            with self.subTest(url=url):
                self.assertTrue(FEED.is_government_https(url))
        for url in rejected:
            with self.subTest(url=url):
                self.assertFalse(FEED.is_government_https(url))

    def test_redirect_handler_rejects_external_redirect_before_following(self):
        handler = FEED.GovernmentRedirectHandler()
        request = urllib.request.Request("https://data.gov.tw/")
        with self.assertRaises(urllib.error.URLError):
            handler.redirect_request(
                request, None, 302, "Found", {}, "https://attacker.example/steal"
            )
        allowed = handler.redirect_request(
            request, None, 302, "Found", {}, "https://opdadm.moi.gov.tw/data.csv"
        )
        self.assertIsNotNone(allowed)
        self.assertEqual(allowed.full_url, "https://opdadm.moi.gov.tw/data.csv")

    def test_external_resource_is_rejected_before_network_access(self):
        class NoNetwork:
            def open(self, *args, **kwargs):
                raise AssertionError("network must not be accessed for untrusted URL")

        with self.assertRaises(SystemExit):
            FEED.get("https://attacker.example/data.csv", "text/csv", opener=NoNetwork())

    def test_domain_normalization_rejects_url_syntax_and_ip_literals(self):
        self.assertEqual(FEED.normalize_source_domain("Example.COM"), "example.com")
        self.assertEqual(FEED.normalize_source_domain("example.com."), "example.com")
        for value in [
            "",
            "example.com/path",
            "https://example.com",
            "user@example.com",
            "*.example.com",
            "127.0.0.1",
            "999.999.999.999",
            "bad..example",
            "-bad.example",
            "bad-.example",
            "bad.example:443",
            "bad.example?x=1",
        ]:
            with self.subTest(value=value):
                self.assertIsNone(FEED.normalize_source_domain(value))

    def test_dataset_finder_only_returns_the_expected_dataset_id(self):
        payload = {
            "data": [
                {"datasetId": "other", "title": "wrong"},
                {"nested": {"datasetId": "176455", "title": "165 official"}},
            ]
        }
        found = FEED.find_dataset(payload)
        self.assertIsNotNone(found)
        self.assertEqual(found["datasetId"], "176455")
        self.assertIsNone(FEED.find_dataset({"datasetId": "999"}))


if __name__ == "__main__":
    unittest.main()
