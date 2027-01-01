"""The web app: a small JSON API and the page that uses it."""

import tempfile
from urllib.parse import urlsplit

from flask import Flask, jsonify, request
from werkzeug.exceptions import HTTPException

from . import extract, reputation
from .feeds import FEEDS, FeedError, FeedUpdater
from .scan import scan_file
from .store import MANUAL

MAX_UPLOAD = 100 * 1024 * 1024
MAX_TEXT = 2_000_000
PREVIEW = 200_000
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


def create_app(store, keys=None, updater=None):
    keys = keys or {}
    updater = updater or FeedUpdater(store, keys.get("ABUSECH_AUTH_KEY", ""))
    app = Flask(__name__, static_folder="static", static_url_path="/static")
    app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD
    source_names = {f.id: f.name for f in FEEDS} | {MANUAL: "My list"}

    def fail(message, status=400):
        return jsonify(error=message), status

    def named(matches):
        return [{**m, "source_name": source_names.get(m["source"], m["source"])} for m in matches]

    def body():
        data = request.get_json(silent=True)
        return data if isinstance(data, dict) else {}

    @app.before_request
    def only_local():
        # The Host check stops DNS rebinding. The custom header forces a CORS
        # preflight, so other websites cannot make the browser change anything.
        try:
            host = urlsplit(f"//{request.host}").hostname
        except ValueError:
            host = None
        if host not in LOCAL_HOSTS:
            return fail("iochunter only answers on this computer.", 403)
        if request.method not in ("GET", "HEAD") and request.headers.get("X-IOCHunter") != "1":
            return fail("Request refused.", 403)

    @app.after_request
    def headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(HTTPException)
    def http_error(e):
        if e.code == 413:
            return fail("The file is larger than 100 MB.", 413)
        return fail(e.name, e.code)

    @app.get("/")
    def index():
        return app.send_static_file("index.html")

    @app.get("/api/status")
    def status():
        counts, states = store.counts(), store.feed_states()
        feeds = []
        for f in FEEDS:
            state = states.get(f.id) or {}
            feeds.append({
                "id": f.id, "name": f.name, "about": f.about, "count": counts.get(f.id, 0),
                "updated": state.get("updated"), "error": state.get("error"),
                "locked": f.needs_key and not updater.key, "may_be_empty": f.may_be_empty,
            })
        providers = [{"name": name, "env": env, "ready": bool(keys.get(env))}
                     for name, env, _, _ in reputation.PROVIDERS.values()]
        return jsonify(feeds=feeds, providers=providers, total=sum(counts.values()))

    @app.post("/api/extract")
    def extract_text():
        text = body().get("text")
        if not isinstance(text, str) or not text.strip():
            return fail("Paste some text first.")
        if len(text) > MAX_TEXT:
            return fail("That is over 2 million characters. Use Scan files instead.")
        items, segments, cursor = {}, [], 0

        def add(kind, value):
            item = items.setdefault((kind, value), {
                "type": kind, "value": value, "defanged": extract.defang(value, kind),
                "count": 0, "private": kind == "ip" and extract.is_private(value)})
            item["count"] += 1

        for m in extract.find(text):
            add(m.type, m.value)
            if m.type == "url":
                host = extract.url_host(m.value)
                add("ip" if extract.normalize_ip(host) else "domain", host)
            if m.end <= PREVIEW:
                segments.append({"text": text[cursor:m.start]})
                segments.append({"text": text[m.start:m.end], "type": m.type, "value": m.value})
                cursor = m.end
        segments.append({"text": text[cursor:max(cursor, PREVIEW)]})

        wanted = {key: extract.candidates(*key) for key in items}
        known = store.match(v for vs in wanted.values() for v in vs)
        for key, item in items.items():
            item["matches"] = named(m for v in wanted[key] for m in known.get(v, []))
        return jsonify(items=list(items.values()), segments=segments,
                       shortened=len(text) > PREVIEW)

    @app.post("/api/scan")
    def scan():
        with tempfile.TemporaryFile() as f:
            while chunk := request.stream.read(1 << 20):
                f.write(chunk)
            f.seek(0)
            result = scan_file(store, f)
        for hit in result["hits"]:
            hit["matches"] = named(hit["matches"])
        return jsonify(result)

    @app.post("/api/lookup")
    def lookup():
        parsed = extract.parse_one(str(body().get("value") or ""))
        if not parsed or parsed[0] in ("email", "cve"):
            return fail("Enter one IP, domain, URL or file hash (MD5, SHA-1 or SHA-256).")
        kind, value = parsed
        wanted = extract.candidates(kind, value)
        known = store.match(wanted)
        host = extract.url_host(value) if kind == "url" else value
        return jsonify(
            type=kind, value=value, defanged=extract.defang(value, kind),
            private=extract.is_private(host),
            matches=named(m for v in wanted for m in known.get(v, [])),
            results=reputation.look_up(store, keys, kind, value),
        )

    @app.post("/api/feeds/<feed_id>/update")
    def update_feed(feed_id):
        if feed_id not in updater.feeds:
            return fail("There is no such feed.", 404)
        try:
            updater.update(feed_id)
        except FeedError as e:
            return fail(str(e), 502)
        return jsonify(ok=True)

    @app.get("/api/my-list")
    def my_list():
        return jsonify(items=store.list_source(MANUAL))

    @app.post("/api/my-list")
    def add_to_list():
        data = body()
        values, note = data.get("values"), str(data.get("note") or "")[:200]
        if not isinstance(values, list):
            return fail("Nothing to add.")
        rows = [(*hit, note) for v in values[:10_000]
                if (hit := extract.parse_one(str(v))) and hit[0] != "cve"]
        if not rows:
            return fail("No IP, domain, URL, email or hash found.")
        store.save(MANUAL, rows)
        return jsonify(added=len(rows), skipped=len(values) - len(rows))

    @app.delete("/api/my-list")
    def remove_from_list():
        store.remove(MANUAL, str(body().get("value") or ""))
        return jsonify(ok=True)

    return app
