import io
import time

import pytest

from iochunter import feeds, reputation
from iochunter.app import create_app
from iochunter.extract import candidates, find, parse_one
from iochunter.feeds import Feed, FeedError, FeedUpdater
from iochunter.scan import scan_file
from iochunter.store import MANUAL, Store

H = {"X-IOCHunter": "1"}
MD5 = "44d88612fea8a8f36de82e1278abb02f"


def got(text, **kw):
    return [(m.type, m.value) for m in find(text, **kw)]


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "t.db")


@pytest.fixture
def client(store):
    return create_app(store).test_client()


@pytest.mark.parametrize("text, expected", [
    ("hxxps://Evil[.]com/A?b=1.", [("url", "https://evil.com/A?b=1")]),
    ("(see http://evil.com/a_(b))", [("url", "http://evil.com/a_(b)")]),
    ("hxxp[://]evil[.]com", [("url", "http://evil.com/")]),
    ("http://[2001:db8::1]:8080/x", [("url", "http://[2001:db8::1]:8080/x")]),
    ("bad[.]example[.]org, 8.8.8[.]8", [("domain", "bad.example.org"), ("ip", "8.8.8.8")]),
    ("evil[dot]com", [("domain", "evil.com")]),
    ("Joe[@]evil[.]com", [("email", "joe@evil.com")]),
    ("1.2.3.4:443", [("ip", "1.2.3.4")]),
    ("2606:4700::1111", [("ip", "2606:4700::1111")]),
    (MD5.upper(), [("md5", MD5)]),
    ("cve-2021-44228", [("cve", "CVE-2021-44228")]),
    ("bücher.de", [("domain", "xn--bcher-kva.de")]),
])
def test_finds(text, expected):
    assert got(text) == expected


@pytest.mark.parametrize("text", [
    "999.1.1.1", "1.2.3.4.5", "v1.2.3.4", "10.0.0.0/8", "12:34:56", "std::vector",
    "setup.py run.sh report.docx kernel32.dll", "e.g. this", "0" * 32, "a" * 33, "os.name()",
])
def test_ignores(text):
    assert got(text) == []


def test_spans_point_at_the_original_text():
    text = "ğ see hxxp://evil[.]com/x, now"
    m = next(find(text))
    assert text[m.start:m.end] == "hxxp://evil[.]com/x"


def test_defanged_file_like_domain_is_kept():
    assert got("update[.]zip") == [("domain", "update.zip")]


def test_long_input_is_fast():
    start = time.time()
    for text in ("a" * 500_000, "a." * 250_000, "a-" * 250_000, "1." * 250_000, "f00:" * 125_000):
        got(text)
    assert time.time() - start < 10


def test_candidates_include_host_and_parents_but_not_the_tld():
    assert candidates("url", "http://a.b.evil.com/x") == [
        "http://a.b.evil.com/x", "a.b.evil.com", "b.evil.com", "evil.com"]


def test_parse_one_rejects_extra_text():
    assert parse_one("evil.com and more") is None


def test_scan_text_hash_and_binary(store):
    store.save(MANUAL, [("domain", "evil.com", "note"), ("ip", "5.6.7.8", "")])
    log = b"ok good.org\nGET cdn.evil.com\nagain cdn.evil.com 5.6.7.8\n"
    r = scan_file(store, io.BytesIO(log))
    assert [(h["value"], h["count"]) for h in r["hits"]] == [("cdn.evil.com", 2), ("5.6.7.8", 1)]
    assert [line["number"] for line in r["hits"][0]["lines"]] == [2, 3]

    r = scan_file(store, io.BytesIO("x evil.com\n".encode("utf-16")))
    assert r["hits"][0]["value"] == "evil.com"

    binary = b"MZ\0evil.com"
    digest = scan_file(store, io.BytesIO(binary))["hashes"]["sha256"]
    store.save(MANUAL, [("sha256", digest, "")])
    r = scan_file(store, io.BytesIO(binary))
    assert not r["text"] and [h["whole_file"] for h in r["hits"]] == [True]


def test_scan_counts_across_batches(store, monkeypatch):
    monkeypatch.setattr("iochunter.scan.BATCH", 2)
    store.save(MANUAL, [("domain", "evil.com", "")])
    log = "".join(f"evil.com site{i}.org\n" for i in range(9)).encode()
    hit, = scan_file(store, io.BytesIO(log))["hits"]
    assert hit["count"] == 9 and [x["number"] for x in hit["lines"]] == [1, 2, 3, 4, 5]


def test_store_replace_and_expire(store):
    store.save("a", [("ip", "1.1.1.1", ""), ("ip", "2.2.2.2", "")])
    time.sleep(0.01)
    store.save("a", [("ip", "2.2.2.2", "")], replace=True)
    assert store.counts() == {"a": 1}
    time.sleep(0.02)
    store.save("a", [("ip", "3.3.3.3", "")], max_age=0.01)
    assert list(store.match(["2.2.2.2", "3.3.3.3"])) == ["3.3.3.3"]


def test_feed_parsers():
    assert feeds.parse_lines(b"# c\n1.2.3.4\n\nhttp://evil.com/a\n", "x") == [
        ("ip", "1.2.3.4", "x"), ("url", "http://evil.com/a", "x")]
    assert feeds.parse_lines(b"# empty\n", "x") == []
    with pytest.raises(FeedError):
        feeds.parse_lines(b"<html>\nmoved\n", "x")
    row = b'# head\n"1","2027-01-01","http://evil.com/a,b","online","","malware_download","elf,mirai","l","r"\n'
    assert feeds.parse_urlhaus(row) == [("url", "http://evil.com/a,b", "malware_download, elf,mirai")]
    assert feeds.parse_threatfox([{"ioc": "1.2.3.4:80", "ioc_type": "ip:port",
        "malware_printable": "Mirai", "confidence_level": 75}]) == [
        ("ip", "1.2.3.4", "Mirai, port 80, 75% confidence")]
    assert feeds.parse_bazaar([{"md5_hash": MD5, "signature": None}]) == [
        ("md5", MD5, "malware sample")]


def test_failed_update_keeps_data_and_hides_key(store, monkeypatch):
    store.save("urlhaus", [("ip", "1.1.1.1", "")])

    def boom(*a, **k):
        raise feeds.requests.ConnectionError("https://host/SECRET/recent.csv")
    monkeypatch.setattr(feeds.requests, "request", boom)
    with pytest.raises(FeedError) as e:
        FeedUpdater(store, "SECRET").update("urlhaus")
    assert "SECRET" not in str(e.value)
    assert "SECRET" not in store.feed_states()["urlhaus"]["error"]
    assert store.counts() == {"urlhaus": 1}


def test_update_saves_then_waits(store):
    u = FeedUpdater(store)
    u.feeds["openphish"] = Feed("openphish", "", "", 1, lambda _: [("ip", "1.1.1.1", "")])
    u.update("openphish")
    assert store.counts() == {"openphish": 1}
    with pytest.raises(FeedError, match="5 minutes"):
        u.update("openphish")
    with pytest.raises(FeedError, match="key"):
        u.update("threatfox")


def test_api_refuses_other_sites(client):
    assert client.post("/api/extract", json={"text": "x"}).status_code == 403
    assert client.get("/api/status", headers={"Host": "evil.com"}).status_code == 403
    assert client.get("/api/status").status_code == 200


def test_api_flow(client):
    r = client.post("/api/my-list", json={"values": ["evil[.]com", "junk"], "note": "n"}, headers=H)
    assert r.json == {"added": 1, "skipped": 1}
    text = "go to hxxp://www.evil[.]com/x from 192.168.1.5"
    r = client.post("/api/extract", json={"text": text}, headers=H).json
    assert "".join(s["text"] for s in r["segments"]) == text
    assert [i["value"] for i in r["items"]] == [
        "http://www.evil.com/x", "www.evil.com", "192.168.1.5"]
    assert r["items"][0]["matches"][0]["source_name"] == "My list"
    assert r["items"][2]["private"]
    r = client.post("/api/scan", data=b"hit evil.com", headers=H).json
    assert len(r["hits"]) == 1
    client.delete("/api/my-list", json={"value": "evil.com"}, headers=H)
    assert client.get("/api/my-list").json == {"items": []}


@pytest.mark.parametrize("payload", [{}, [], {"text": 5}, {"text": " "}])
def test_extract_bad_input(client, payload):
    assert client.post("/api/extract", json=payload, headers=H).status_code == 400


class Answer:
    def __init__(self, data, status=200):
        self.data, self.status_code = data, status

    def json(self):
        return self.data


def test_lookup_caches_and_skips_private(store, monkeypatch):
    calls = []

    def fake(method, url, **k):
        calls.append(url)
        if "virustotal" in url:
            return Answer({"data": {"id": "8.8.8.8", "attributes": {
                "last_analysis_stats": {"malicious": 5, "harmless": 60}}}})
        return Answer({}, 429)
    monkeypatch.setattr(reputation.requests, "request", fake)
    keys = {"VIRUSTOTAL_API_KEY": "k", "ABUSEIPDB_API_KEY": "k"}
    vt, abuse = reputation.look_up(store, keys, "ip", "8.8.8.8")
    assert vt["verdict"] == "malicious" and "limit" in abuse["error"]
    reputation.look_up(store, keys, "ip", "8.8.8.8")
    assert len(calls) == 3  # VirusTotal cached; the failed one is retried
    assert reputation.look_up(store, keys, "ip", "10.0.0.1") == []
    assert reputation.look_up(store, keys, "url", "http://192.168.0.1/") == []
    assert len(calls) == 3
