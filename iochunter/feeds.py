"""Threat feed downloads. Each feed fails on its own without affecting the rest."""

import csv
import io
import logging
import threading
import time
from dataclasses import dataclass
from typing import Callable

import requests

from . import __version__
from .extract import parse_one

log = logging.getLogger(__name__)

MINUTE, HOUR, DAY = 60, 3600, 86400
MIN_INTERVAL = 5 * MINUTE  # abuse.ch asks clients not to fetch more often
ROLLING_AGE = 30 * DAY
MAX_BYTES = 100 * 1024 * 1024
USER_AGENT = f"iochunter/{__version__}"


class FeedError(Exception):
    """A problem whose message is safe to show: it must never contain a key."""


@dataclass(frozen=True)
class Feed:
    id: str
    name: str
    about: str
    interval: int
    fetch: Callable[[str], list[tuple[str, str, str]]]
    needs_key: bool = False
    rolling: bool = False  # adds to earlier results instead of replacing them
    may_be_empty: bool = False


def http(method, url, **kwargs) -> bytes:
    # Redirects are refused so that a key can never be forwarded to another host.
    headers = {"User-Agent": USER_AGENT, **kwargs.pop("headers", {})}
    try:
        with requests.request(
            method, url, headers=headers, timeout=(10, 60),
            allow_redirects=False, stream=True, **kwargs,
        ) as r:
            if r.status_code in (401, 403):
                raise FeedError("Access refused. Check the key, if this feed uses one.")
            if r.status_code == 429:
                raise FeedError("Too many requests. Try again later.")
            if r.status_code != 200:
                raise FeedError(f"The feed server answered with status {r.status_code}.")
            body = bytearray()
            for chunk in r.iter_content(65536):
                body += chunk
                if len(body) > MAX_BYTES:
                    raise FeedError("The feed is larger than 100 MB.")
            return bytes(body)
    except requests.RequestException as e:
        # str(e) can contain the URL, and some feed URLs contain the key.
        raise FeedError(f"Could not reach the feed ({type(e).__name__}).") from None


def parse_lines(body: bytes, context: str):
    lines = [s for s in map(str.strip, body.decode("utf-8", "replace").splitlines()) if s]
    lines = [s for s in lines if not s.startswith("#")]
    rows = [(*hit, context) for hit in map(parse_one, lines) if hit]
    if lines and not rows:
        raise FeedError("The download held no indicators. The feed format may have changed.")
    return rows


def parse_urlhaus(body: bytes):
    rows = []
    lines = (s for s in body.decode("utf-8", "replace").splitlines() if not s.startswith("#"))
    for record in csv.reader(io.StringIO("\n".join(lines))):
        if len(record) >= 7 and (hit := parse_one(record[2])):
            tags = "" if record[6] == "None" else record[6]
            rows.append((*hit, ", ".join(filter(None, [record[5], tags]))))
    return rows


def _abusech(url, key, **kwargs):
    body = http("POST", url, headers={"Auth-Key": key}, **kwargs)
    try:
        data = requests.models.complexjson.loads(body)
    except ValueError:
        raise FeedError("The feed server sent an unreadable answer.") from None
    status = data.get("query_status")
    if status in ("no_result", "no_results"):
        return []
    if status != "ok":
        raise FeedError("abuse.ch rejected the request. Check the key.")
    return data.get("data") or []


def parse_threatfox(records):
    rows = []
    for r in records:
        value, port = str(r.get("ioc") or ""), ""
        if r.get("ioc_type") == "ip:port":
            value, _, port = value.rpartition(":")
            value = value.strip("[]")
        if hit := parse_one(value):
            detail = [r.get("malware_printable"), r.get("threat_type")]
            detail.append(f"port {port}" if port else "")
            if r.get("confidence_level") is not None:
                detail.append(f"{r['confidence_level']}% confidence")
            rows.append((*hit, ", ".join(filter(None, detail))))
    return rows


def parse_bazaar(records):
    rows = []
    for r in records:
        for field in ("sha256_hash", "sha1_hash", "md5_hash"):
            if hit := parse_one(str(r.get(field) or "")):
                rows.append((*hit, r.get("signature") or "malware sample"))
    return rows


FEEDS = [
    Feed("openphish", "OpenPhish", "Phishing URLs", 12 * HOUR,
         lambda _: parse_lines(http("GET", "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"), "phishing")),
    Feed("blocklist-de", "blocklist.de", "IPs reported for attacking servers", 12 * HOUR,
         lambda _: parse_lines(http("GET", "https://lists.blocklist.de/lists/all.txt"), "reported attacker")),
    Feed("feodo", "Feodo Tracker", "Botnet control servers", HOUR,
         lambda _: parse_lines(http("GET", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"), "botnet control server"),
         may_be_empty=True),
    Feed("urlhaus", "URLhaus", "URLs that spread malware", HOUR,
         lambda key: parse_urlhaus(http("GET", f"https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv")),
         needs_key=True),
    Feed("threatfox", "ThreatFox", "Malware IPs, domains, URLs and hashes", HOUR,
         lambda key: parse_threatfox(_abusech("https://threatfox-api.abuse.ch/api/v1/", key, json={"query": "get_iocs", "days": 7})),
         needs_key=True, rolling=True),
    Feed("malwarebazaar", "MalwareBazaar", "Hashes of new malware samples", HOUR,
         lambda key: parse_bazaar(_abusech("https://mb-api.abuse.ch/api/v1/", key, data={"query": "get_recent", "selector": "100"})),
         needs_key=True, rolling=True, may_be_empty=True),
]


class FeedUpdater:
    def __init__(self, store, abusech_key=""):
        self.store = store
        self.key = abusech_key
        self.feeds = {f.id: f for f in FEEDS}
        self._locks = {f.id: threading.Lock() for f in FEEDS}

    def update(self, feed_id) -> None:
        """Download one feed. Raises FeedError; earlier data is kept on failure."""
        feed = self.feeds[feed_id]
        if feed.needs_key and not self.key:
            raise FeedError("This feed needs a free abuse.ch key.")
        if not self._locks[feed_id].acquire(blocking=False):
            raise FeedError("This feed is already updating.")
        try:
            state = self.store.feed_states().get(feed_id)
            if state and not state["error"] and time.time() - state["attempted"] < MIN_INTERVAL:
                raise FeedError("Updated less than 5 minutes ago. Try again shortly.")
            try:
                rows = feed.fetch(self.key)
                if not rows and not feed.may_be_empty:
                    raise FeedError("The feed was empty, so the earlier data was kept.")
            except FeedError as e:
                self.store.set_feed_state(feed_id, str(e))
                raise
            except Exception as e:
                log.error("Feed %s failed: %s", feed_id, type(e).__name__)
                message = "The feed could not be read. Its format may have changed."
                self.store.set_feed_state(feed_id, message)
                raise FeedError(message) from None
            self.store.save(
                feed_id, rows, replace=not feed.rolling,
                max_age=ROLLING_AGE if feed.rolling else None,
            )
            self.store.set_feed_state(feed_id)
        finally:
            self._locks[feed_id].release()

    def due(self):
        states, now = self.store.feed_states(), time.time()
        for feed in FEEDS:
            if feed.needs_key and not self.key:
                continue
            state = states.get(feed.id)
            wait = min(feed.interval, HOUR) if state and state["error"] else feed.interval
            if not state or now - state["attempted"] >= wait:
                yield feed.id

    def run_forever(self):
        while True:
            try:
                for feed_id in list(self.due()):
                    try:
                        self.update(feed_id)
                    except FeedError as e:
                        log.warning("%s: %s", feed_id, e)
            except Exception:
                log.exception("Automatic feed update failed")
            time.sleep(MINUTE)
