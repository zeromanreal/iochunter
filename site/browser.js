"use strict";

/* Answers the requests that app.js makes, inside the browser. It replaces the
   Python server on GitHub Pages. Nothing that is pasted or scanned is sent out. */
const Browser = (() => {
  const STORE_KEY = "iochunter";
  const OPENPHISH = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt";
  const PREVIEW = 200_000;
  const MAX_LINES = 5;
  const MAX_LINE = 1_000_000;
  const now = () => Date.now() / 1000;

  let state = { mine: [], feed: null };
  let index = new Map();

  function load() {
    try {
      const saved = JSON.parse(localStorage.getItem(STORE_KEY));
      if (saved && Array.isArray(saved.mine)) state = saved;
    } catch { /* storage is off or damaged: start empty */ }
    reindex();
  }

  function reindex() {
    index = new Map();
    const add = (row, source) => {
      if (!index.has(row.value)) index.set(row.value, []);
      index.get(row.value).push({ value: row.value, type: row.type, context: row.context, source_name: source });
    };
    for (const row of state.mine) add(row, "My list");
    for (const row of state.feed?.rows || []) add({ ...row, context: "phishing" }, "OpenPhish");
  }

  function save() {
    reindex();
    try {
      localStorage.setItem(STORE_KEY, JSON.stringify(state));
    } catch {
      throw new Error("This browser did not save the list. It will be gone when you close the page.");
    }
  }

  const matches = (kind, value) => Extract.candidates(kind, value).flatMap((v) => index.get(v) || []);

  function status() {
    const mine = state.mine.length;
    const count = state.feed?.rows.length || 0;
    return {
      total: mine + count, providers: [],
      feeds: [{ id: "openphish", name: "OpenPhish", count, updated: state.feed?.updated, error: null,
        about: "Phishing URLs, for personal use only under OpenPhish's terms" }],
    };
  }

  function extract({ text }) {
    if (!text.trim()) throw new Error("Paste some text first.");
    if (text.length > 2_000_000) throw new Error("That is over 2 million characters. Use Scan files instead.");
    const items = new Map();
    const segments = [];
    let cursor = 0;
    const add = (type, value) => {
      const key = type + " " + value;
      if (!items.has(key)) {
        items.set(key, { type, value, count: 0, defanged: Extract.defang(value, type),
          private: type === "ip" && Extract.isPrivate(value), matches: matches(type, value) });
      }
      items.get(key).count++;
    };
    for (const m of Extract.find(text)) {
      add(m.type, m.value);
      if (m.type === "url") {
        const host = Extract.urlHost(m.value);
        add(Extract.normalizeIp(host) ? "ip" : "domain", host);
      }
      if (m.end <= PREVIEW) {
        segments.push({ text: text.slice(cursor, m.start) },
          { text: text.slice(m.start, m.end), type: m.type, value: m.value });
        cursor = m.end;
      }
    }
    segments.push({ text: text.slice(cursor, Math.max(cursor, PREVIEW)) });
    return { items: [...items.values()], segments, shortened: text.length > PREVIEW };
  }

  const hex = (buffer) => [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, "0")).join("");

  // Browsers have no built-in MD5, but feeds and reports still use it.
  function md5(bytes) {
    const shifts = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
    const K = Int32Array.from({ length: 64 }, (_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 2 ** 32));
    const whole = bytes.length - (bytes.length % 64);
    const tail = new Uint8Array(bytes.length % 64 < 56 ? 64 : 128);
    tail.set(bytes.subarray(whole));
    tail[bytes.length % 64] = 0x80;
    const size = new DataView(tail.buffer);
    size.setUint32(tail.length - 8, (bytes.length * 8) >>> 0, true);
    size.setUint32(tail.length - 4, Math.floor(bytes.length / 2 ** 29), true);
    const h = new Int32Array([0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476]);
    const M = new Int32Array(16);
    const block = (data, at) => {
      for (let i = 0; i < 16; i++, at += 4) {
        M[i] = data[at] | (data[at + 1] << 8) | (data[at + 2] << 16) | (data[at + 3] << 24);
      }
      let [a, b, c, d] = h;
      for (let i = 0; i < 64; i++) {
        let f, g;
        if (i < 16) { f = (b & c) | (~b & d); g = i; }
        else if (i < 32) { f = (d & b) | (~d & c); g = (5 * i + 1) % 16; }
        else if (i < 48) { f = b ^ c ^ d; g = (3 * i + 5) % 16; }
        else { f = c ^ (b | ~d); g = (7 * i) % 16; }
        const sum = (a + f + K[i] + M[g]) | 0;
        const s = shifts[(i >> 4) * 4 + (i % 4)];
        a = d; d = c; c = b;
        b = (b + ((sum << s) | (sum >>> (32 - s)))) | 0;
      }
      h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    };
    for (let i = 0; i < whole; i += 64) block(bytes, i);
    for (let i = 0; i < tail.length; i += 64) block(tail, i);
    return hex(h.buffer);
  }

  function decode(bytes) {
    if (bytes[0] === 0xff && bytes[1] === 0xfe) return new TextDecoder("utf-16le").decode(bytes);
    if (bytes[0] === 0xfe && bytes[1] === 0xff) return new TextDecoder("utf-16be").decode(bytes);
    return bytes.subarray(0, 8192).includes(0) ? null : new TextDecoder().decode(bytes);
  }

  async function scan(file) {
    const bytes = new Uint8Array(await file.arrayBuffer());
    const hashes = { md5: md5(bytes) };
    for (const [name, id] of [["sha1", "SHA-1"], ["sha256", "SHA-256"]]) {
      hashes[name] = hex(await crypto.subtle.digest(id, bytes));
    }
    const hits = new Map();
    for (const [type, value] of Object.entries(hashes)) {
      if (index.has(value)) {
        hits.set(type + value, { type, value, whole_file: true, count: 1, lines: [], matches: index.get(value) });
      }
    }
    const text = decode(bytes);
    let lines = 0;
    let pause = performance.now() + 50;
    for (let at = 0; text && at < text.length;) {
      const next = text.indexOf("\n", at);
      const end = Math.min(next < 0 ? text.length : next + 1, at + MAX_LINE);
      const line = text.slice(at, end);
      at = end;
      lines++;
      for (const m of Extract.find(line, false)) {
        const key = m.type + m.value;
        let hit = hits.get(key);
        if (!hit || hit.whole_file) {
          const known = matches(m.type, m.value);
          if (!known.length) continue;
          hit = { type: m.type, value: m.value, whole_file: false, count: 0, lines: [], matches: known };
          hits.set(key, hit);
        }
        hit.count++;
        if (hit.lines.length < MAX_LINES) {
          hit.lines.push({ number: lines, text: line.slice(Math.max(0, m.start - 80), m.end + 120).trim() });
        }
      }
      if (performance.now() > pause) { // let the page stay responsive
        await new Promise((done) => setTimeout(done));
        pause = performance.now() + 50;
      }
    }
    const ordered = [...hits.values()].sort((a, b) => b.whole_file - a.whole_file || b.count - a.count);
    return { size: bytes.length, lines, text: text !== null, hashes, hits: ordered };
  }

  async function lookup({ value: typed }) {
    const parsed = Extract.parseOne(typed);
    if (!parsed || parsed.type === "email" || parsed.type === "cve") {
      throw new Error("Enter one IP, domain, URL or file hash (MD5, SHA-1 or SHA-256).");
    }
    const { type, value } = parsed;
    const hidden = Extract.isPrivate(type === "url" ? Extract.urlHost(value) : value);
    const results = [];
    if (!hidden) {
      const page = { ip: "ip-address", domain: "domain", url: "url" }[type] || "file";
      const id = type === "url" ? hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value))) : value;
      results.push({ provider: "VirusTotal", summary: "Results from many antivirus engines",
        link: `https://www.virustotal.com/gui/${page}/${id}` });
      if (type === "ip") {
        results.push({ provider: "AbuseIPDB", summary: "Abuse reports for this IP",
          link: `https://www.abuseipdb.com/check/${value}` });
      }
      results.push({ provider: "ThreatFox", summary: "Malware linked to this indicator",
        link: `https://threatfox.abuse.ch/browse.php?search=${encodeURIComponent("ioc:" + value)}` });
    }
    return { type, value, defanged: Extract.defang(value, type), private: hidden, matches: matches(type, value), results };
  }

  async function updateFeed() {
    if (state.feed && now() - state.feed.updated < 300) {
      throw new Error("Updated less than 5 minutes ago. Try again shortly.");
    }
    let response;
    try {
      response = await fetch(OPENPHISH, { credentials: "omit", cache: "no-store" });
    } catch {
      throw new Error("Could not reach OpenPhish. Check your connection.");
    }
    if (!response.ok) throw new Error(`OpenPhish answered with status ${response.status}.`);
    const rows = (await response.text()).split("\n").map(Extract.parseOne).filter(Boolean);
    if (!rows.length) throw new Error("The feed was empty, so the earlier data was kept.");
    state.feed = { rows, updated: now() };
    save();
  }

  function addMine({ values, note }) {
    const rows = values.slice(0, 10_000).map(Extract.parseOne).filter((r) => r && r.type !== "cve");
    if (!rows.length) throw new Error("No IP, domain, URL, email or hash found.");
    const byValue = new Map(rows.map((r) => [r.value, { ...r, context: note }]));
    state.mine = [...byValue.values(), ...state.mine.filter((r) => !byValue.has(r.value))];
    save();
    return { added: rows.length, skipped: values.length - rows.length };
  }

  const ready = typeof document === "undefined" ? null : (async () => {
    const response = await fetch("tlds.txt");
    if (!response.ok) throw new Error("Part of the page did not load. Reload to try again.");
    Extract.setTlds(await response.text());
    load();
  })();

  async function api(method, path, body) {
    await ready;
    switch (`${method} ${path}`) {
      case "GET status": return status();
      case "POST extract": return extract(body);
      case "POST scan": return scan(body);
      case "POST lookup": return lookup(body);
      case "POST feeds/openphish/update": return updateFeed();
      case "GET my-list": return { items: state.mine.slice(0, 1000) };
      case "POST my-list": return addMine(body);
      case "DELETE my-list":
        state.mine = state.mine.filter((r) => r.value !== body.value);
        return save();
    }
    throw new Error("Something went wrong.");
  }
  return { api, md5 };
})();

if (typeof module !== "undefined") module.exports = Browser;
