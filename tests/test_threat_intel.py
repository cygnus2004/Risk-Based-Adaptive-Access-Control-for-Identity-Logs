import io
import os
import tempfile
import unittest
from unittest.mock import patch

import threat_intel


class TestThreatIntel(unittest.TestCase):
    def test_parse_entries_comments_and_cidrs(self):
        ips, nets = threat_intel._parse_entries([
            "# comment line",
            "203.0.113.50 # inline comment",
            "198.51.100.0/24",
            "not/a/cidr",
            "",
        ])
        self.assertEqual(ips, {"203.0.113.50"})
        self.assertEqual(len(nets), 1)

    def test_cidr_matching_and_invalid_ip(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = os.path.join(tmp, "base.txt")
            cache = os.path.join(tmp, "cache.txt")
            with open(base, "w", encoding="utf-8") as f:
                f.write("203.0.113.50\n")
            with open(cache, "w", encoding="utf-8") as f:
                f.write("# feed\n198.51.100.0/24\n")

            try:
                threat_intel.reload_threat_intel(base_path=base, cache_path=cache)
                self.assertEqual(threat_intel.check_threat_intel({"source_ip": "203.0.113.50"}), 80)
                self.assertEqual(threat_intel.check_threat_intel({"source_ip": "198.51.100.42"}), 80)
                self.assertEqual(threat_intel.check_threat_intel({"source_ip": "1.2.3.4"}), 0)
                self.assertEqual(threat_intel.check_threat_intel({"source_ip": "AWS Internal"}), 0)
                self.assertEqual(threat_intel.check_threat_intel({"source_ip": None}), 0)
            finally:
                threat_intel.reload_threat_intel()

    def test_refresh_threat_feed_writes_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = os.path.join(tmp, "base.txt")
            cache = os.path.join(tmp, "cache.txt")
            with open(base, "w", encoding="utf-8") as f:
                f.write("203.0.113.50\n")

            fake_resp = io.BytesIO(b"# remote feed\n192.0.2.10\n198.51.100.0/24\n")
            fake_resp.__enter__ = lambda self: self
            fake_resp.__exit__ = lambda self, *args: None

            try:
                with patch("urllib.request.urlopen", return_value=fake_resp):
                    ip_count, cidr_count = threat_intel.refresh_threat_feed(
                        url="https://example.test/feed.txt",
                        cache_path=cache,
                        base_path=base,
                    )
                self.assertEqual(ip_count, 2)
                self.assertEqual(cidr_count, 1)
                self.assertEqual(threat_intel.check_threat_intel({"source_ip": "192.0.2.10"}), 80)
            finally:
                threat_intel.reload_threat_intel()


if __name__ == "__main__":
    unittest.main()
