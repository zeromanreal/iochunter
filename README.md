# iochunter

A local web app for working with indicators of compromise (IOCs): malicious IPs, domains, URLs, email addresses and file hashes.

**Use it in your browser: https://zeromanreal.github.io/iochunter/**

![Indicators highlighted in an incident note](docs/extract.png)

- **Extract** indicators from a report, email or log. Defanged forms such as `hxxp://evil[.]com` are understood. Copy the results or save them as CSV.
- **Scan files** for known indicators, by file hash and by the text inside.
- **Look up** an indicator in VirusTotal, AbuseIPDB and ThreatFox with your own keys.
- **Feeds** download public threat lists and keep them up to date. You can add your own list too.

## Browser version or installed version

| | Browser | Installed |
| --- | --- | --- |
| Extract and scan | Yes, inside your browser | Yes, on your computer |
| Look up | Links to each service | Results in the app, with your keys |
| Feeds | OpenPhish, when you press Update | Six feeds, refreshed automatically |
| Your own list | Saved in that browser | Saved in the database |

## Install

You need Python 3.10 or newer.

```
git clone https://github.com/zeromanreal/iochunter
cd iochunter
python -m venv .venv
```

Activate the environment: `.venv\Scripts\activate` on Windows, `source .venv/bin/activate` on macOS and Linux. Then:

```
pip install -e .
iochunter
```

Your browser opens at http://127.0.0.1:8765. Run `iochunter --help` for the options.

## Keys

Extracting, scanning and three of the feeds work without any key. For the rest, copy `.env.example` to `.env`, fill in the keys you have and restart iochunter.

| Variable | Turns on | Where to get it |
| --- | --- | --- |
| `ABUSECH_AUTH_KEY` | URLhaus, ThreatFox and MalwareBazaar feeds, ThreatFox lookups | https://auth.abuse.ch |
| `VIRUSTOTAL_API_KEY` | VirusTotal lookups | https://www.virustotal.com |
| `ABUSEIPDB_API_KEY` | AbuseIPDB lookups | https://www.abuseipdb.com |

Check each provider's terms before using its data or API. OpenPhish's feed is for personal use only and may not be republished, so the browser version has each visitor load it themselves.

## Feeds

| Feed | Contents | Key | Refresh |
| --- | --- | --- | --- |
| OpenPhish | Phishing URLs | No | 12 hours |
| blocklist.de | IPs reported for attacks | No | 12 hours |
| Feodo Tracker | Botnet control servers | No | 1 hour |
| URLhaus | Malware URLs | Yes | 1 hour |
| ThreatFox | IPs, domains, URLs, hashes | Yes | 1 hour |
| MalwareBazaar | Malware sample hashes | Yes | 1 hour |

Feeds refresh only while iochunter is running. If a download fails, the earlier data is kept.

## Privacy and safety

- iochunter only answers on your own computer, and has no login. Do not put it behind a public proxy.
- Files you scan are never sent anywhere or kept.
- Look up sends the indicator to every service you have a key for. Private addresses are never sent.
- Results are cached for 24 hours in `iochunter-data`, next to the feed data.

## How matching works

- A domain also matches if a parent domain is listed: `cdn.evil.com` matches `evil.com`.
- A URL or email also matches if its domain or IP is listed.
- It does not work the other way: if only `http://site.com/bad` is listed, `site.com` alone does not match, because many listed URLs sit on legitimate sites.
- Names such as `setup.py` are treated as files, not domains, unless they are defanged.
- Binary and compressed files are checked by hash only.

A match is a lead to investigate, not proof. No match does not mean something is safe.

## Development

```
pip install -e ".[dev]"
python -m pytest
```

The browser version lives in `site/`. Build it with `python site/build.py _site`. Every push to `main` runs the tests and publishes it to GitHub Pages. `site/extract.js` follows the same rules as `iochunter/extract.py`, and the tests (which need Node.js) fail if the two disagree.

## License

MIT, see [LICENSE](LICENSE). The bundled Atkinson Hyperlegible fonts are under the SIL Open Font License, in `iochunter/static/fonts`.
