#!/usr/bin/env python3
"""Ethernet Angel · Happ."""

import base64
import json
from pathlib import Path
import time

GEOIP_URL = "https://github.com"
GEOSITE_URL = "https://github.com"


def build(out: Path, cfg: dict):
    block_sites = [f"domain:{d}" for d in cfg.get("block", [])]
    direct_sites = [
        "geosite:direct",
        "geosite:private",
        "geosite:category-ru",
        *[f"domain:{d}" for d in cfg.get("direct", [])],
    ]
    proxy_sites = [
        "geosite:youtube",
        "geosite:telegram",
        "geosite:discord",
        "geosite:google-play",
        *[f"domain:{d}" for d in cfg.get("proxy", [])],
    ]

    p = {
        "Name": "ethernetangel",
        "GlobalProxy": False,
        "RouteOrder": "block-direct-proxy",
        "RemoteDNSType": "DoH",
        "RemoteDNSDomain": "https://dns.google",
        "RemoteDNSIP": "8.8.8.8",
        "DomesticDNSType": "UDP",
        "DomesticDNSDomain": "77.88.8.8",
        "DomesticDNSIP": "77.88.8.8",
        "DnsHosts": {"dns.google": "8.8.8.8"},
        "Geoipurl": GEOIP_URL,
        "Geositeurl": GEOSITE_URL,
        "LastUpdated": str(int(time.time())),
        "DirectSites": direct_sites,
        "DirectIp": ["geoip:private", "geoip:direct"],
        "ProxySites": proxy_sites,
        "ProxyIp": ["geoip:telegram"],
        "BlockSites": block_sites,
        "BlockIp": [],
        "DomainStrategy": "IPIfNonMatch",
        "FakeDNS": False,
    }

    link = (
        "happ://routing/onadd/"
        + base64.b64encode(json.dumps(p, separators=(",", ":")).encode()).decode()
    )

    out.mkdir(parents=True, exist_ok=True)
    (out / "routing.txt").write_text(link + "\n")
    (out / "profile.json").write_text(json.dumps(p, indent=2, ensure_ascii=False) + "\n")
    stats = {"counts": {"block": len(block_sites), "direct": len(direct_sites), "proxy": len(proxy_sites)}}
    (out / "stats.json").write_text(json.dumps(stats, indent=2) + "\n")

    print("OK, link length:", len(link))
    return link


if __name__ == "__main__":
    build(Path("dist"), json.loads(Path("rules.json").read_text()))
