import base64
import hashlib
import runet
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
            args = (
                runet.Names(),
                runet.Names({host, host.split(".", 1)[1]}),
                runet.Names(exact={host}),
            )
            self.assertEqual(e.decide(host, set(), *args), "direct")
            self.assertEqual(e.decide(host, {host}, *args), "block")
            self.assertEqual(e.decide("www." + host, set(), *args), "proxy")
        self.assertEqual(
            e.decide("example.org", set(), runet.Names(), runet.Names(), runet.Names()),
            "direct",
        )

    def test_merge_precedence(self):
        groups = {key: runet.Names() for key in runet.SELECTED}
        groups["ru-blocked"].suffix.update({"example.com", "blocked.net", "manual.net"})
        groups["github"].exact.add("files.cdn.net")
        groups[runet.INSIDE].suffix.add("inside.example.com")
        groups[runet.TRACKERS].exact.update({"bt.example.com", "blocked.net"})
        cfg = dict(block=[], proxy=[], allow=[], direct=["manual.net"])
        rules = e.merge_rules(cfg, set(), {"blocked.net"}, set(), groups)
        for host, expected in {
            "bt.example.com": "direct",
            "x.bt.example.com": "proxy",
            "inside.example.com": "direct",
            "a.inside.example.com": "direct",
            "blocked.net": "block",
            "manual.net": "direct",
            "files.cdn.net": "proxy",
            "other.files.cdn.net": "direct",
        }.items():
            self.assertEqual(e.decide(host, *rules), expected, host)

    def test_regional_parent_keeps_specific_proxy(self):
        groups = {key: runet.Names() for key in runet.SELECTED}
        groups[runet.INSIDE].suffix.update({"spb.ru", "nov.ru", "manual.net"})
        groups["github"].exact.add("files.host.nov.ru")
        cfg = dict(block=[], proxy=[], allow=[], direct=["manual.net"])
        rules = e.merge_rules(
            cfg, set(), set(), {"demo.spb.ru", "a.manual.net"}, groups
        )
        for host, expected in {
            "spb.ru": "direct",
            "nov.ru": "direct",
            "other.spb.ru": "direct",
            "demo.spb.ru": "proxy",
            "a.demo.spb.ru": "proxy",
            "files.host.nov.ru": "proxy",
            "other.host.nov.ru": "direct",
            "a.manual.net": "direct",
        }.items():
            self.assertEqual(e.decide(host, *rules), expected, host)

    def test_selected_sections(self):
        data = e.geosite("keep", runet.Names({"example.org"}, {"exact.example.net"}))
        data += e.geosite("ru-blocked-all", runet.Names({"unused.net"}))
        self.assertEqual(
            runet.extract(data, {"keep"}, e.valid),
            {"keep": runet.Names({"example.org"}, {"exact.example.net"})},
        )
        with self.assertRaises(ValueError):
            runet.extract(data, {"missing"}, e.valid)
        with self.assertRaises(ValueError):
            runet.extract(data + data, {"keep"}, e.valid)

    def test_bad_source(self):
        for buf in (b"\x80", b"\x0a\x7fabc", b"\x00", b"\x0f"):
            with self.assertRaises(ValueError):
                list(runet.fields(memoryview(buf)))
        with self.assertRaisesRegex(ValueError, "checksum"):
            runet.verified(b"invalid", b"0" * 64 + b"  geosite.dat", e.valid)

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
        self.assertEqual(p["Geoipurl"], e.BASE + "/geoip.dat")
        self.assertEqual(p["Geositeurl"], e.BASE + "/geosite.dat")
        self.assertEqual((root / "torrent-apps.conf").read_text(), e.header())
        self.assertFalse(p["GlobalProxy"])
        self.assertEqual(p["RouteOrder"], "block-direct-proxy")
        self.assertIn("geosite:ea-bt", p["DirectSites"])
        site = (root / "geosite.dat").read_bytes()
        stats = json.loads((root / "stats.json").read_text())
        self.assertEqual(set(stats["runet_categories"]), runet.SELECTED)
        self.assertEqual(
            hashlib.sha256(site).hexdigest(), stats["output_sha256"]["geosite.dat"]
        )
        groups = runet.extract(
            site, {"ea-bt", "ea-direct", "ea-proxy", "ea-block"}, e.valid
        )
        self.assertTrue(e.BT_HOSTS.issubset(groups["ea-bt"].exact))
        self.assertEqual(len(groups["ea-proxy"]), stats["counts"]["proxy"])
        self.assertEqual(len(groups["ea-block"]), stats["counts"]["block"])
        for host, expected in e.PROBES.items():
            got = e.decide(
                host,
                groups["ea-block"].suffix,
                groups["ea-direct"],
                groups["ea-proxy"],
                groups["ea-bt"],
            )
            self.assertEqual(got, expected, host)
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
