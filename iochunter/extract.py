"""Find indicators in text, including defanged ones such as hxxp://evil[.]com."""

import ipaddress
import re
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from urllib.parse import urlsplit

TLDS = frozenset(
    resources.files("iochunter").joinpath("data/tlds.txt").read_text("utf-8").split()
)
# Real top-level domains that are far more often file extensions in reports.
FILE_LIKE_TLDS = frozenset({"zip", "py", "sh", "md", "rs", "so", "ps", "mov"})

_DOT = r"(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\[\.|\.\]|\\\.|\.)"
_AT = r"(?:@|\[@\]|\(@\)|\[at\]|\(at\))"
_LABEL = r"\w(?:[\w-]{0,61}\w)?"
_DOMAIN = rf"{_LABEL}(?:{_DOT}{_LABEL})+"

_PATTERN = re.compile(
    rf"""
    (?P<url>\b(?:h(?:tt|xx)ps?|f[tx]p)(?:://|\[:\]//|:\[//\]|\[://\])[^\s<>"'`|]+)
  | (?P<email>(?<![\w.+-])[\w.+-]{{1,64}}{_AT}{_DOMAIN})
  | (?P<hash>(?<!\w)(?:[0-9a-f]{{64}}|[0-9a-f]{{40}}|[0-9a-f]{{32}})(?!\w))
  | (?P<cve>\bCVE-\d{{4}}-\d{{4,7}}\b)
  | (?P<ipv6>(?<![\w:.])[23f][0-9a-f]{{2,3}}:(?:[0-9a-f]{{0,4}}:){{1,6}}[0-9a-f]{{0,4}}(?![\w:]))
  | (?P<ipv4>(?<![\w.])\d{{1,3}}(?:{_DOT}\d{{1,3}}){{3}}(?!\w|\.\d|/\d{{1,2}}\b))
  | (?P<domain>(?<![\w@.%-]){_DOMAIN}(?![\w(@]))
    """,
    re.IGNORECASE | re.VERBOSE,
)
_DOT_RE = re.compile(_DOT, re.IGNORECASE)
_AT_RE = re.compile(_AT, re.IGNORECASE)
_DEFANGED_RE = re.compile(r"[\[({\\\]]|^hxx|^fxp", re.IGNORECASE)
_HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256"}


@dataclass(frozen=True)
class Match:
    start: int
    end: int
    type: str
    value: str


def refang(text: str) -> str:
    if not _DEFANGED_RE.search(text):
        return text
    text = re.sub(r"\[:\]|\[://\]|\[//\]", lambda m: m[0][1:-1], text)
    text = re.sub(r"^hxxp", "http", text, flags=re.IGNORECASE)
    text = re.sub(r"^fxp", "ftp", text, flags=re.IGNORECASE)
    return _DOT_RE.sub(".", text)


def defang(value: str, kind: str) -> str:
    if kind == "url":
        scheme, _, rest = value.partition("://")
        host, slash, path = rest.partition("/")
        scheme = scheme.replace("http", "hxxp").replace("ftp", "fxp")
        return f"{scheme}://{host.replace('.', '[.]')}{slash}{path}"
    if kind == "email":
        return value.replace("@", "[@]").replace(".", "[.]")
    if kind in ("ip", "domain"):
        return value.replace(".", "[.]")
    return value


@lru_cache(maxsize=50_000)  # logs repeat the same hosts
def normalize_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def is_private(value: str) -> bool:
    ip = normalize_ip(value)
    return ip is not None and not ipaddress.ip_address(ip).is_global


@lru_cache(maxsize=50_000)  # logs repeat the same hosts
def normalize_domain(value: str) -> str | None:
    value = value.strip(".").lower()
    try:
        # Underscores are legal in DNS names but rejected by some IDNA codecs.
        value = value if value.isascii() else value.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    if len(value) > 253 or "." not in value:
        return None
    return value if value.rsplit(".", 1)[1] in TLDS else None


def normalize_url(value: str) -> str | None:
    try:
        parts = urlsplit(value)
        host, port = parts.hostname or "", parts.port
    except ValueError:
        return None
    clean = normalize_ip(host) or normalize_domain(host)
    if not clean:
        return None
    netloc = f"[{clean}]" if ":" in clean else clean
    if port:
        netloc += f":{port}"
    query = f"?{parts.query}" if parts.query else ""
    return f"{parts.scheme.lower()}://{netloc}{parts.path or '/'}{query}"


def url_host(url: str) -> str:
    return urlsplit(url).hostname or ""


def _trim(raw: str) -> str:
    """Drop sentence punctuation and unbalanced brackets from the end of a URL."""
    pairs = {")": "(", "]": "[", "}": "{"}
    while raw:
        last = raw[-1]
        if last in ".,;:!?*" or (
            last in pairs and raw.count(last) > raw.count(pairs[last])
        ):
            raw = raw[:-1]
        else:
            break
    return raw


def find(text: str, strict: bool = True):
    """Yield a Match for each indicator, in order.

    strict drops names like setup.py that look like files. Feed matching turns
    it off, because there a false candidate simply matches nothing.
    """
    for m in _PATTERN.finditer(text):
        kind, raw, end = m.lastgroup, m[0], m.end()
        value = None
        if kind == "url":
            raw = _trim(raw)
            end = m.start() + len(raw)
            value = normalize_url(refang(raw))
        elif kind == "email":
            local, domain = _AT_RE.split(raw, maxsplit=1)
            domain = normalize_domain(refang(domain))
            value = f"{local.lower()}@{domain}" if domain else None
        elif kind == "hash":
            kind = _HASH_TYPES[len(raw)]
            value = raw.lower() if len(set(raw.lower())) > 1 else None
        elif kind == "cve":
            value = raw.upper()
        elif kind in ("ipv4", "ipv6"):
            kind, value = "ip", normalize_ip(refang(raw))
        elif kind == "domain":
            clean = refang(raw)
            value = normalize_domain(clean)
            if value and strict and raw == clean and value.count(".") == 1:
                if value.rsplit(".", 1)[1] in FILE_LIKE_TLDS:
                    value = None
        if value:
            yield Match(m.start(), end, kind, value)


def parse_one(text: str) -> tuple[str, str] | None:
    """Return (type, value) if text is exactly one indicator, otherwise None."""
    text = text.strip()
    for m in find(text, strict=False):
        if m.start == 0 and m.end == len(text):
            return m.type, m.value
        break
    return None


def candidates(kind: str, value: str) -> list[str]:
    """Values to look for in the feeds: the indicator, its host, parent domains."""
    found = [value]
    host = None
    if kind == "url":
        host = url_host(value)
        found.append(host)
    elif kind == "email":
        host = value.rsplit("@", 1)[1]
        found.append(host)
    elif kind == "domain":
        host = value
    if host and not normalize_ip(host):
        labels = host.split(".")
        found += [".".join(labels[i:]) for i in range(1, len(labels) - 1)]
    return found
