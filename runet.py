"""Small, validated subset of Runet Freedom GeoSite for the Happ build."""

from dataclasses import dataclass, field
import hashlib
import re

URL = "https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/geosite.dat"
PROXY = frozenset("""
ru-blocked github youtube discord telegram whatsapp spotify google-play openai
anthropic google-gemini netflix reddit twitch twitter meta instagram
github-copilot soundcloud xai
""".split())
INSIDE = "ru-available-only-inside"
TRACKERS = "category-public-tracker"
SELECTED = PROXY | {INSIDE, TRACKERS}


@dataclass
class Names:
    suffix: set[str] = field(default_factory=set)
    exact: set[str] = field(default_factory=set)

    def __len__(self):
        return len(self.suffix) + len(self.exact)

    def include(self, other):
        self.suffix.update(other.suffix)
        self.exact.update(other.exact)


# Xray common/geodata/geodat.proto. Skip unselected categories without
# materializing millions of domain records. Only varints and bytes are used.
def fields(buf):
    pos = 0

    def integer():
        nonlocal pos
        value = 0
        for shift in range(0, 64, 7):
            if pos >= len(buf):
                break
            byte = buf[pos]
            pos += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise ValueError("Invalid GeoSite varint")

    while pos < len(buf):
        tag = integer()
        if tag < 8:
            raise ValueError("Invalid field number")
        if tag & 7 == 0:
            yield tag >> 3, integer()
        elif tag & 7 == 2:
            size = integer()
            if size > len(buf) - pos:
                raise ValueError("Truncated GeoSite field")
            yield tag >> 3, buf[pos : pos + size]
            pos += size
        else:
            raise ValueError("Unsupported GeoSite wire type")


def extract(data, selected, valid):
    result = {}
    for key, entry in fields(memoryview(data)):
        if key != 1:
            continue
        items = fields(entry)
        first = next(items, None)
        if first is None or first[0] != 1 or not isinstance(first[1], memoryview):
            raise ValueError("Missing GeoSite section name")
        name = first[1].tobytes().decode("ascii").lower()
        if name not in selected:
            continue
        if name in result:
            raise ValueError(f"Duplicate GeoSite section: {name}")
        names = Names()
        for key, record in items:
            if key != 2:
                continue
            domain = dict(fields(record))
            kind = domain.get(1, 0)
            if kind not in (2, 3):
                continue  # Do not import foreign regex or substring rules.
            host = domain[2].tobytes().decode("utf-8").lower()
            if valid(host):
                (names.exact if kind == 3 else names.suffix).add(host)
        if not names:
            raise ValueError(f"Empty GeoSite section: {name}")
        result[name] = names
    missing = selected - result.keys()
    if missing:
        raise ValueError(f"Missing GeoSite sections: {sorted(missing)}")
    return result


def verified(data, checksum, valid):
    expected = re.fullmatch(rb"([0-9a-f]{64})\s+\*?geosite\.dat", checksum.strip())
    if not expected or hashlib.sha256(data).hexdigest().encode() != expected[1]:
        raise ValueError("Runet Freedom geosite.dat checksum mismatch")
    groups = extract(data, SELECTED, valid)
    for name, lo, hi in [
        ("ru-blocked", 15000, 300000),
        (INSIDE, 100, 5000),
        (TRACKERS, 50, 5000),
    ]:
        if not lo <= len(groups[name]) <= hi:
            raise ValueError(f"Unexpected size of {name}")
    return groups
