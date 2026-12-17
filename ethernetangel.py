#!/usr/bin/env python3
"""Ethernet Angel · Happ. GitHub Actions / Python 3.10+."""

import argparse
import base64
import concurrent.futures
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import time
import urllib.request

import runet

REPO = os.environ.get("GITHUB_REPOSITORY", "sxsxkdss/ethernetangel-routing")
BASE = f"https://raw.githubusercontent.com/{REPO}/dist"
SOURCE = {
    "runet.dat": runet.URL,
    "runet.sha256": runet.URL + ".sha256sum",
    "multi.txt": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/multi.txt",
    "tif.mini.txt": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.mini.txt",
    "refilter.txt": "https://raw.githubusercontent.com/1andrevich/Re-filter-lists/main/domains_all.lst",
    "telegram.txt": "https://core.telegram.org/resources/cidr.txt",
}
# Only specific announce and DHT hosts. A tracker site may also serve web pages.
BT_HOSTS = frozenset("""
router.bittorrent.com router.utorrent.com dht.transmissionbt.com dht.libtorrent.org
dht.aelitis.com router.bitcomet.com tracker.opentrackr.org tracker.opentrackr.com
tracker.openbittorrent.com open.stealth.si open.demonii.com tracker.torrent.eu.org
tracker-udp.gbitt.info open.tracker.cl exodus.desync.com tracker.qu.ax
tracker.dler.org tracker.dler.com tracker2.dler.org tracker.bittor.pw
tracker.torrents.observer tracker.renfei.net tracker.openwebtorrent.com
tracker.webtorrent.dev tracker.btorrent.xyz tracker.fastcast.nz ipv4announce.sktorrent.eu
bt1.archive.org bt2.archive.org bttracker.debian.org torrent.ubuntu.com
tracker.rutor.info tracker.rutor.is tracker.rutracker.org bt.rutracker.org
bt.t-ru.org bt2.t-ru.org bt3.t-ru.org bt4.t-ru.org
""".split())
BT_APPS = {
    "linux": """qbittorrent qbittorrent-nox transmission-gtk transmission-qt transmission-daemon
                 transmission-cli deluge deluge-gtk deluged rtorrent ktorrent fragments
                 tixati biglybt webtorrent""".split(),
    "windows": """qbittorrent.exe utorrent.exe bittorrent.exe utweb.exe btweb.exe
                   transmission-qt.exe transmission-daemon.exe deluge.exe deluged.exe
                   tixati.exe biglybt.exe bitcomet.exe bitcomet_x64.exe webtorrent.exe""".split(),
    "macos": "qbittorrent transmission transmission-daemon deluge deluged utorrent bittorrent webtorrent".split(),
    "android": """org.proninyaroslav.libretorrent com.delphicoder.flud com.delphicoder.flud.paid
                   com.utorrent.client com.utorrent.client.pro com.bittorrent.client
                   com.bittorrent.client.pro com.biglybt.android.client""".split(),
}
PROBES = {
    "github.com": "proxy",
    "githubassets.com": "proxy",
    "play.googleapis.com": "proxy",
    "audio-ak-spotify-com.akamaized.net": "proxy",
    "ai.google.dev": "proxy",
    "claude.app": "proxy",
    "www.youtube.com": "proxy",
    "rr1.googlevideo.com": "proxy",
    "i.ytimg.com": "proxy",
    "youtubei.googleapis.com": "proxy",
    "web.telegram.org": "proxy",
    "discord.com": "proxy",
    "chatgpt.com": "proxy",
    "ads.youtube.com": "block",
    "ad.doubleclick.net": "block",
    "www.google-analytics.com": "block",
    "tracker.opentrackr.org": "direct",
    "ipv4announce.sktorrent.eu": "direct",
    "bt.rutracker.org": "direct",
    "router.bittorrent.com": "direct",
    "bt.t-ru.org": "direct",
    "tracker.openwebtorrent.com": "direct",
    "bttracker.debian.org": "direct",
    "example.org": "direct",
    "gosuslugi.ru": "direct",
    "sberbank.ru": "direct",
}
DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}")


def valid(s):
    return len(s) <= 253 and DOMAIN.fullmatch(s) is not None


def require(ok, message):
    if not ok:
        raise ValueError(message)


def load(name, cache):
    limit = (128 if name == "runet.dat" else 24) * 1024 * 1024
    if cache:
        return (cache / name).read_bytes()
    for attempt in range(3):
        try:
            with urllib.request.urlopen(SOURCE[name], timeout=90) as resp:
                data = resp.read(limit + 1)
                require(
                    len(data) <= limit and resp.url.startswith("https://"),
                    name,
                )
                return data
        except OSError:
            if attempt == 2:
                raise
            time.sleep(2**attempt)


def parse(data, ad, minimum):
    lines = data.decode("utf-8-sig").lower().splitlines()
    result = set()
    seen = 0
    for line in lines:
        s = line.strip()
        if not s or s.startswith(("!", "[", "#")):
            continue
        seen += 1
        if ad:
            if not (s.startswith("||") and s.endswith("^")):
                continue
            s = s[2:-1]
        if valid(s):
            result.add(s)
    require(
        minimum <= len(result) <= 500000 and len(result) >= 0.95 * seen,
        f"Некорректный список ({len(result)}/{seen})",
    )
    if ad:
        count = re.search(rb"(?im)^! number of entries:\s*(\d+)", data)
        if count:
            require(int(count[1]) == seen, "Неполная загрузка фильтра")
    return result


def matches(s, rules):
    while True:
        if s in rules:
            return True
        if "." not in s:
            return False
        s = s.split(".", 1)[1]


def exclude(rules, allowed):
    # A suffix rule cannot express a hole, so never silently unblock a whole parent.
    baseline = rules - allowed
    for name in allowed:
        require(
            not matches(name.split(".", 1)[1], baseline),
            f"{name} перекрыт родительским правилом. Проверь исключение.",
        )
    return {s for s in rules if not matches(s, allowed)}


def varint(n):
    v = bytearray()
    while n >= 128:
        v.append(128 | (n & 127))
        n >>= 7
    v.append(n)
    return bytes(v)


def field(tag, data):
    return bytes([8 * tag + 2]) + varint(len(data)) + data


def group(code, records, code_tag):
    encoded = code.lower().encode()
    return field(
        1,
        field(1, encoded)
        + b"".join(field(2, r) for r in records)
        + field(code_tag, encoded),
    )


def matches_names(host, names):
    return host in names.exact or matches(host, names.suffix)


def decide(host, block, direct, proxy, trackers):
    if matches(host, block):
        return "block"
    if matches_names(host, trackers) or matches_names(host, direct):
        return "direct"
    return "proxy" if matches_names(host, proxy) else "direct"


def merge_rules(cfg, ads, threat, filtered, groups):
    manual = set(cfg["direct"])
    # Only manual allow/direct overrides HaGeZi. Remote lists cannot unblock a host.
    block = exclude(ads | threat | set(cfg["block"]), set(cfg["allow"]) | manual)
    direct = runet.Names(suffix=manual.copy())
    direct.include(groups[runet.INSIDE])
    trackers = runet.Names(exact=set(BT_HOSTS))
    trackers.include(groups[runet.TRACKERS])
    proxy = runet.Names(suffix=filtered | set(cfg["proxy"]))
    for key in runet.PROXY:
        proxy.include(groups[key])

    # A regional zone such as spb.ru also hosts unrelated sites. Keep its
    # apex direct without overriding a more specific proxy destination.
    for host in proxy.suffix | proxy.exact:
        parent = host.partition(".")[2]
        while "." in parent:
            if parent in direct.suffix and parent not in manual:
                direct.suffix.remove(parent)
                direct.exact.add(parent)
            parent = parent.partition(".")[2]

    # Remove shadowed proxy suffixes. A full-host exception still allows
    # subdomains to match their own proxy rule.
    def overridden(host):
        return any(
            matches(host, items) for items in (block, direct.suffix, trackers.suffix)
        )

    proxy.suffix = {host for host in proxy.suffix if not overridden(host)}
    proxy.exact = {
        host
        for host in proxy.exact
        if host not in direct.exact
        and host not in trackers.exact
        and not overridden(host)
        and not matches(host, proxy.suffix)
    }
    return block, direct, proxy, trackers


def geosite(code, names):
    records = (
        bytes([8, kind]) + field(2, host.encode())
        for kind, values in ((2, names.suffix), (3, names.exact))
        for host in sorted(values)
    )
    return group(code, records, 4)


def geoip(code, networks):
    return group(
        code,
        (
            field(1, x.network_address.packed) + b"\x10" + varint(x.prefixlen)
            for x in map(ipaddress.ip_network, networks)
        ),
        5,
    )


def profile(base, stamp):
    return dict(
        Name="ethernetangel",
        GlobalProxy=False,
        RouteOrder="block-direct-proxy",
        RemoteDNSType="DoH",
        RemoteDNSDomain="https://cloudflare-dns.com/dns-query",
        RemoteDNSIP="1.1.1.1",
        DomesticDNSType="DoH",
        DomesticDNSDomain="https://dns.google/dns-query",
        DomesticDNSIP="8.8.8.8",
        DnsHosts={"dns.google": "8.8.8.8", "cloudflare-dns.com": "1.1.1.1"},
        Geoipurl=base + "/geoip.dat",
        Geositeurl=base + "/geosite.dat",
        LastUpdated=str(stamp),
        DirectSites=["geosite:ea-bt", "geosite:ea-direct"],
        DirectIp=["geoip:private"],
        ProxySites=["geosite:ea-proxy"],
        ProxyIp=["geoip:telegram"],
        BlockSites=["geosite:ea-block"],
        BlockIp=[],
        DomainStrategy="AsIs",
        FakeDNS=False,
        UseChunkFiles=False,
    )


def build(out, base, cfg, cache=None):
    require(re.fullmatch(r"https://[a-zA-Z0-9./_-]+", base), "Нужен базовый URL HTTPS")
    require(
        set(cfg) == {"direct", "allow", "proxy", "block"}, "Неверные ключи rules.json"
    )
    for names in cfg.values():
        require(
            isinstance(names, list) and all(valid(s) for s in names),
            "Проверь домены rules.json",
        )
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        raw = dict(zip(SOURCE, pool.map(lambda key: load(key, cache), SOURCE)))
    ads = parse(raw["multi.txt"], True, 70000)
    threat = parse(raw["tif.mini.txt"], True, 25000)
    filtered = parse(raw["refilter.txt"], False, 15000)
    telegram = raw["telegram.txt"].decode().split()
    require(
        5 <= len(telegram) <= 100
        and all(
            ipaddress.ip_network(net).is_global
            and ipaddress.ip_network(net).prefixlen >= (24 if ":" in net else 16)
            for net in telegram
        ),
        "Некорректный список Telegram",
    )
    groups = runet.verified(raw["runet.dat"], raw["runet.sha256"], valid)
    block, direct, proxy, trackers = merge_rules(cfg, ads, threat, filtered, groups)

    def route(s):
        return decide(s, block, direct, proxy, trackers)

    require(
        all(
            valid(host) and route(host) != "proxy"
            for host in trackers.suffix | trackers.exact
        ),
        "Проверь BitTorrent",
    )
    require(
        all(route(host) != "proxy" for host in direct.suffix | direct.exact),
        "Проверь прямые маршруты",
    )
    for s, expected in PROBES.items():
        require(route(s) == expected, f"{s} → {route(s)} вместо {expected}")
    require(
        not (block | proxy.suffix | direct.suffix | trackers.suffix)
        & {"com.ru", "co.uk", "com.ua", "com.au", "co.jp", "org.uk"},
        "Слишком широкое правило",
    )
    site = (
        geosite("EA-BLOCK", runet.Names(suffix=block))
        + geosite("EA-PROXY", proxy)
        + geosite("EA-DIRECT", direct)
        + geosite("EA-BT", trackers)
    )
    require(len(site) < 24 * 1024 * 1024, "Слишком большой geosite")
    ip = geoip("TELEGRAM", telegram) + geoip(
        "PRIVATE",
        [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "100.64.0.0/10",
            "224.0.0.0/4",
            "::1/128",
            "fc00::/7",
            "fe80::/10",
            "ff00::/8",
        ],
    )
    p = profile(base, int(time.time()))
    link = (
        "happ://routing/onadd/"
        + base64.b64encode(json.dumps(p, separators=(",", ":")).encode()).decode()
    )
    require(len(link) < 3000, "Слишком длинный заголовок")
    counts = dict(
        block=len(block),
        proxy=len(proxy),
        telegram=len(telegram),
        torrent_hosts=len(trackers.suffix | trackers.exact),
        direct=len(direct),
        bytes=len(site),
    )
    stats = dict(
        counts=counts,
        sources=SOURCE,
        direct_torrent_hosts=sorted(trackers.suffix | trackers.exact),
        direct_exact=sorted(direct.exact),
        runet_categories={k: len(groups[k]) for k in sorted(groups)},
        output_sha256={
            "geosite.dat": hashlib.sha256(site).hexdigest(),
            "geoip.dat": hashlib.sha256(ip).hexdigest(),
        },
        checks=PROBES,
        sha256={k: hashlib.sha256(v).hexdigest() for k, v in raw.items()},
    )
    out.mkdir(exist_ok=True, parents=True)
    (out / "torrent-apps.conf").write_text(header())
    (out / "geosite.dat").write_bytes(site)
    (out / "geoip.dat").write_bytes(ip)
    (out / "routing.txt").write_text(link + "\n")
    (out / "index.html").write_text(
        '<!doctype html><html lang="ru"><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        "<title>ethernetangel</title><style>body{background:#070707;color:#aaa;"
        "text-align:center;margin:26vh auto;font:18px Georgia,serif}a{color:#eee}"
        "small{display:block;margin:2em}</style><h2>ethernetangel</h2>"
        f'<a href="{link}">Добавить правила в Happ</a>'
        '<small><a href="routing.txt">Скопировать ссылку вручную</a></small></html>'
    )
    (out / "profile.json").write_text(json.dumps(p, indent=2) + "\n")
    (out / "stats.json").write_text(json.dumps(stats, indent=2) + "\n")
    (out / "LICENSE").write_bytes(
        Path(__file__).with_name("LICENSE").read_bytes()
        if Path(__file__).with_name("LICENSE").is_file()
        else Path("/usr/share/common-licenses/GPL-3").read_bytes()
    )
    for name, data in raw.items():
        if name not in ("runet.dat", "runet.sha256"):
            (out / name).write_bytes(data)
    print(counts, flush=True)
    return link


def app_headers():
    result = {}
    for platform, applications in BT_APPS.items():
        suffix = "" if platform == "android" else "-" + platform
        key = "per-app-proxy-list" + suffix + ("-add" if suffix else "")
        result["per-app-proxy-mode" + suffix] = "bypass"
        require(
            all(re.fullmatch(r"[a-z0-9._-]+", entry) for entry in applications),
            "Недопустимый ID",
        )
        result[key] = ",".join(applications)
    return result


def header():
    return "".join(
        f'add_header {name} "{value}";\n' for name, value in app_headers().items()
    )


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument(
        "--cache",
        type=Path,
        help="Local input directory with all files in SOURCE, including runet.dat and runet.sha256",
    )
    opt = cli.parse_args()
    build(Path("dist"), BASE, json.loads(Path("rules.json").read_text()), opt.cache)
