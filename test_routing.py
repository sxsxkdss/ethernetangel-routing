import base64
import json
from pathlib import Path
import unittest
from unittest.mock import patch
import ethernetangel as e


class Routing(unittest.TestCase):
    def test_domain_boundaries(self):
        self.assertTrue(e.matches("www.youtube.com", {"youtube.com"}))
        self.assertFalse(e.matches("notyoutube.com", {"youtube.com"}))
        self.assertFalse(e.matches("youtube.com.ru", {"youtube.com"}))
        self.assertEqual(e.exclude({"a.net", "b.a.net", "c.net"}, {"a.net"}), {"c.net"})
        with self.assertRaises(ValueError):
            e.exclude({"a.net"}, {"x.a.net"})

    def test_inputs(self):
        self.assertEqual(e.parse(b"! filter\n||domain.net^\n", True, 1), {"domain.net"})
        for data in [
            b"! Number of entries: 2\n||a.ru^",
            b"<html>502</html>",
            b"||*.com^",
            b"||a.ru^$third-party",
        ]:
            with self.assertRaises(ValueError):
                e.parse(data, True, 1)

    def test_tracker_priority(self):
        for host in e.BT_HOSTS:
            self.assertEqual(
                e.decide(host, set(), set(), {host, host.split(".", 1)[1]}), "direct"
            )
            self.assertEqual(e.decide(host, {host}, set(), {host}), "block")
        self.assertEqual(
            e.decide("www.rutracker.org", set(), set(), {"rutracker.org"}), "proxy"
        )
        self.assertEqual(e.decide("example.org", set(), set(), set()), "direct")

    def test_app_headers(self):
        self.assertNotIn("routing", e.header())
        self.assertNotIn("proxy_hide_header", e.header())
        self.assertEqual(len(e.app_headers()), 8)
        self.assertIn(
            "qbittorrent", e.app_headers()["per-app-proxy-list-linux-add"].split(",")
        )
        self.assertIn(
            "qbittorrent.exe",
            e.app_headers()["per-app-proxy-list-windows-add"].split(","),
        )
        self.assertIn(
            "org.proninyaroslav.libretorrent",
            e.app_headers()["per-app-proxy-list"].split(","),
        )
        for key, val in e.app_headers().items():
            if "mode" in key:
                self.assertEqual(val, "bypass")
        with patch.dict(e.BT_APPS, {"linux": ["bad;"]}), self.assertRaises(ValueError):
            e.header()

    def test_dist(self):
        root = Path("dist")
        if not root.is_dir():
            self.skipTest("build first")
        link = (root / "routing.txt").read_text().strip()
        head = "happ://routing/onadd/"
        self.assertTrue(link.startswith(head))
        p = json.loads(base64.b64decode(link[len(head) :], validate=True))
        self.assertEqual(p, json.loads((root / "profile.json").read_text()))
        self.assertEqual(p["Geoipurl"], e.BASE+"/geoip.dat")
        self.assertEqual(p["Geositeurl"], e.BASE+"/geosite.dat")
        self.assertEqual((root/"torrent-apps.conf").read_text(),e.header())
        self.assertFalse(p["GlobalProxy"])
        self.assertEqual(p["RouteOrder"], "block-direct-proxy")
        self.assertIn("geosite:ea-bt", p["DirectSites"])
        self.assertIn(e.bt_records(), (root / "geosite.dat").read_bytes())
        self.assertIn(link, (root / "index.html").read_text())
        for file in ("geosite.dat", "geoip.dat"):
            raw = (root / file).read_bytes()
            for group in (
                ["EA-BLOCK", "EA-PROXY", "EA-DIRECT", "EA-BT"]
                if file == "geosite.dat"
                else ["PRIVATE", "TELEGRAM"]
            ):
                self.assertIn(e.field(1, group.encode()), raw)


if __name__ == "__main__":
    unittest.main()
