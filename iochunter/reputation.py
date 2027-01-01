"""Reputation lookups against outside services, using the user's own API keys."""

import base64

import requests

from .extract import is_private, url_host
from .feeds import USER_AGENT

CACHE_AGE = 24 * 3600
HASHES = ("md5", "sha1", "sha256")


class LookupFailed(Exception):
    """A problem whose message is safe to show."""


def _request(method, url, headers, **kwargs):
    try:
        r = requests.request(
            method, url, headers={"User-Agent": USER_AGENT, "Accept": "application/json", **headers},
            timeout=(10, 30), allow_redirects=False, **kwargs,
        )
    except requests.RequestException as e:
        raise LookupFailed(f"Could not reach the service ({type(e).__name__}).") from None
    if r.status_code in (401, 403):
        raise LookupFailed("The service refused the key.")
    if r.status_code == 429:
        raise LookupFailed("The request limit is used up. Try again later.")
    if r.status_code == 404:
        return None
    if r.status_code != 200:
        raise LookupFailed(f"The service answered with status {r.status_code}.")
    try:
        return r.json()
    except ValueError:
        raise LookupFailed("The service sent an unreadable answer.") from None


def _result(verdict, summary, details=(), link=None):
    return {"verdict": verdict, "summary": summary, "details": list(details), "link": link}


def virustotal(key, kind, value):
    path = {"ip": "ip_addresses", "domain": "domains", "url": "urls"}.get(kind, "files")
    ident = value
    if kind == "url":
        ident = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
    data = _request("GET", f"https://www.virustotal.com/api/v3/{path}/{ident}", {"x-apikey": key})
    if data is None:
        return _result("unknown", "VirusTotal has no record of it.")
    item = data["data"]
    attributes = item["attributes"]
    stats = attributes.get("last_analysis_stats") or {}
    bad, odd = stats.get("malicious", 0), stats.get("suspicious", 0)
    total = bad + odd + stats.get("harmless", 0) + stats.get("undetected", 0)
    if not total:
        verdict = "unknown"
    elif bad >= 3:
        verdict = "malicious"
    else:
        verdict = "suspicious" if bad or odd else "clean"
    details = [attributes.get("meaningful_name"), attributes.get("as_owner"),
               attributes.get("registrar"), attributes.get("country")]
    page = {"ip": "ip-address", "domain": "domain", "url": "url"}.get(kind, "file")
    return _result(verdict, f"{bad} of {total} engines flag it as malicious.",
                   filter(None, details), f"https://www.virustotal.com/gui/{page}/{item['id']}")


def abuseipdb(key, kind, value):
    data = _request("GET", "https://api.abuseipdb.com/api/v2/check", {"Key": key},
                    params={"ipAddress": value, "maxAgeInDays": 90})
    if data is None:
        return _result("unknown", "AbuseIPDB has no record of it.")
    d = data["data"]
    score, reports = d.get("abuseConfidenceScore") or 0, d.get("totalReports") or 0
    verdict = "malicious" if score >= 75 else "suspicious" if score >= 25 else "clean"
    if not reports:
        verdict = "unknown"
    details = [d.get("isp"), d.get("usageType"), d.get("countryCode"),
               "Tor exit node" if d.get("isTor") else None,
               "on AbuseIPDB's whitelist" if d.get("isWhitelisted") else None]
    return _result(verdict, f"Abuse score {score} of 100, from {reports} reports in 90 days.",
                   filter(None, details), f"https://www.abuseipdb.com/check/{value}")


def threatfox(key, kind, value):
    query = ({"query": "search_hash", "hash": value} if kind in HASHES
             else {"query": "search_ioc", "search_term": value})
    data = _request("POST", "https://threatfox-api.abuse.ch/api/v1/", {"Auth-Key": key}, json=query)
    status = (data or {}).get("query_status")
    if data is None or status in ("no_result", "no_results"):
        return _result("unknown", "ThreatFox has no record of it.")
    if status != "ok":
        raise LookupFailed("ThreatFox rejected the request.")
    records = data.get("data") or []
    if not records:
        return _result("unknown", "ThreatFox has no record of it.")
    names = sorted({r.get("malware_printable") or "unnamed malware" for r in records})
    return _result("malicious", f"Listed {len(records)} times, linked to {', '.join(names[:3])}.",
                   [], f"https://threatfox.abuse.ch/ioc/{records[0].get('id')}/")


PROVIDERS = {
    "virustotal": ("VirusTotal", "VIRUSTOTAL_API_KEY", virustotal, ("ip", "domain", "url", *HASHES)),
    "abuseipdb": ("AbuseIPDB", "ABUSEIPDB_API_KEY", abuseipdb, ("ip",)),
    "threatfox": ("ThreatFox", "ABUSECH_AUTH_KEY", threatfox, ("ip", "domain", "url", *HASHES)),
}


def look_up(store, keys, kind, value) -> list[dict]:
    host = url_host(value) if kind == "url" else value
    if kind in ("ip", "url") and is_private(host):
        return []  # internal addresses mean nothing to outside services
    results = []
    for pid, (name, env, call, kinds) in PROVIDERS.items():
        if kind not in kinds or not keys.get(env):
            continue
        result = store.cached_lookup(value, pid, CACHE_AGE)
        if result is None:
            try:
                result = call(keys[env], kind, value)
                store.cache_lookup(value, pid, result)
            except LookupFailed as e:
                result = {"error": str(e)}
            except (KeyError, TypeError, AttributeError):
                result = {"error": "The service sent an unexpected answer."}
        results.append({"provider": name, **result})
    return results
