"""Check a file against the stored indicators, by its hash and by its contents."""

import codecs
import hashlib
import io

from .extract import candidates, find

MAX_LINES_KEPT = 5
MAX_LINE = 1_000_000
BATCH = 20_000  # different indicators held in memory at once


def _encoding(head: bytes) -> str | None:
    """Pick a text encoding, or None for a binary file."""
    if head.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return "utf-16"
    return None if b"\0" in head else "utf-8-sig"


def scan_file(store, stream) -> dict:
    hashers = {n: hashlib.new(n, usedforsecurity=False) for n in ("md5", "sha1", "sha256")}
    size = 0
    while chunk := stream.read(1 << 20):
        size += len(chunk)
        for h in hashers.values():
            h.update(chunk)
    hashes = {n: h.hexdigest() for n, h in hashers.items()}

    stream.seek(0)
    encoding = _encoding(stream.read(8192))
    stream.seek(0)

    hits: dict[tuple[str, str], dict] = {}
    known = store.match(hashes.values())
    for name, digest in hashes.items():
        if digest in known:
            hits[name, digest] = {"type": name, "value": digest, "whole_file": True, "count": 1,
                                  "lines": [], "matches": known[digest]}
    lines = 0
    if encoding:
        text = io.TextIOWrapper(stream, encoding=encoding, errors="replace")
        batch: dict[tuple[str, str], dict] = {}
        try:
            while line := text.readline(MAX_LINE):
                lines += 1
                for m in find(line, strict=False):
                    found = batch.setdefault((m.type, m.value), {"count": 0, "lines": []})
                    found["count"] += 1
                    if len(found["lines"]) < MAX_LINES_KEPT:
                        snippet = line[max(0, m.start - 80) : m.end + 120].strip()
                        found["lines"].append({"number": lines, "text": snippet})
                if len(batch) >= BATCH:
                    _match_batch(store, batch, hits)
                    batch.clear()
            _match_batch(store, batch, hits)
        finally:
            text.detach()

    ordered = sorted(hits.values(), key=lambda h: (not h["whole_file"], -h["count"]))
    return {"size": size, "lines": lines, "text": bool(encoding), "hashes": hashes, "hits": ordered}


def _match_batch(store, batch, hits):
    """Keep only what the feeds know, so memory use does not grow with the file."""
    wanted = {key: candidates(*key) for key in batch}
    known = store.match(v for vs in wanted.values() for v in vs)
    for key, found in batch.items():
        matches = [m for v in wanted[key] for m in known.get(v, [])]
        if not matches:
            continue
        hit = hits.setdefault(key, {"type": key[0], "value": key[1], "whole_file": False,
                                    "count": 0, "lines": [], "matches": matches})
        hit["count"] += found["count"]
        hit["lines"] = (hit["lines"] + found["lines"])[:MAX_LINES_KEPT]
