"use strict";

/* The same rules as iochunter/extract.py, for the browser version.
   tests/test_site.py checks that both give the same results. */
const Extract = (() => {
  const FILE_LIKE_TLDS = new Set(["zip", "py", "sh", "md", "rs", "so", "ps", "mov"]);
  const HASH_TYPES = { 32: "md5", 40: "sha1", 64: "sha256" };
  let tlds = new Set();

  const W = "\\p{L}\\p{N}_"; // Python's \w; the one in JavaScript is ASCII only
  const DOT = "(?:\\[\\.\\]|\\(\\.\\)|\\{\\.\\}|\\[dot\\]|\\(dot\\)|\\[\\.|\\.\\]|\\\\\\.|\\.)";
  const AT = "(?:@|\\[@\\]|\\(@\\)|\\[at\\]|\\(at\\))";
  const LABEL = `[${W}](?:[${W}\\-]{0,61}[${W}])?`;
  const DOMAIN = `${LABEL}(?:${DOT}${LABEL})+`;
  const PATTERN = new RegExp([
    `(?<url>(?<![${W}])(?:h(?:tt|xx)ps?|f[tx]p)(?:://|\\[:\\]//|:\\[//\\]|\\[://\\])[^\\s<>"'\`|]+)`,
    `(?<email>(?<![${W}.+\\-])[${W}.+\\-]{1,64}${AT}${DOMAIN})`,
    `(?<hash>(?<![${W}])(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![${W}]))`,
    `(?<cve>(?<![${W}])CVE-\\d{4}-\\d{4,7}(?![${W}]))`,
    `(?<ipv6>(?<![${W}:.])[23f][0-9a-f]{2,3}:(?:[0-9a-f]{0,4}:){1,6}[0-9a-f]{0,4}(?![${W}:]))`,
    `(?<ipv4>(?<![${W}.])\\d{1,3}(?:${DOT}\\d{1,3}){3}(?![${W}]|\\.\\d|/\\d{1,2}(?![${W}])))`,
    `(?<domain>(?<![${W}@.%\\-])${DOMAIN}(?![${W}(@]))`,
  ].join("|").replaceAll("//", "\\/\\/"), "giu");
  const DOT_RE = new RegExp(DOT, "giu");
  const AT_RE = new RegExp(AT, "iu");

  function refang(text) {
    return text.replace(/\[:\]|\[:\/\/\]|\[\/\/\]/g, (m) => m.slice(1, -1))
      .replace(/^hxxp/i, "http").replace(/^fxp/i, "ftp").replace(DOT_RE, ".");
  }

  function defang(value, kind) {
    const dots = (s) => s.replaceAll(".", "[.]");
    if (kind === "url") {
      const [, scheme, host, path] = value.match(/^(\w+):\/\/([^/]*)(.*)$/s);
      return `${scheme.replace("http", "hxxp").replace("ftp", "fxp")}://${dots(host)}${path}`;
    }
    if (kind === "email") return dots(value.replaceAll("@", "[@]"));
    return kind === "ip" || kind === "domain" ? dots(value) : value;
  }

  function normalizeIp(value) {
    if (value.includes(":")) {
      if (!/^[0-9a-f:.]+$/i.test(value)) return null;
      try {
        return new URL(`http://[${value}]/`).hostname.slice(1, -1);
      } catch {
        return null;
      }
    }
    const parts = value.split(".");
    return parts.length === 4 && parts.every((p) => /^(0|[1-9][0-9]{0,2})$/.test(p) && p <= 255) ? value : null;
  }

  function isPrivate(value) {
    const ip = normalizeIp(value);
    if (!ip) return false;
    if (ip.includes(":")) {
      const [first, second] = ip.split(":").map((p) => parseInt(p || "0", 16));
      return first < 0x2000 || first >= 0xfc00 || first === 0x2002
        || (first === 0x2001 && (second < 0x200 || second === 0xdb8))
        || (first === 0x3fff && second < 0x1000);
    }
    const [a, b, c] = ip.split(".").map(Number);
    return a === 0 || a === 10 || a === 127 || a >= 240 || (a === 100 && b >= 64 && b < 128)
      || (a === 169 && b === 254) || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168)
      || (a === 192 && b === 0 && (c === 0 || c === 2)) || (a === 198 && (b === 18 || b === 19))
      || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113);
  }

  function normalizeDomain(value) {
    value = value.replace(/^\.+|\.+$/g, "").toLowerCase();
    if (/[^\x00-\x7f]/.test(value)) {
      try {
        value = new URL(`http://${value}/`).hostname;
      } catch {
        return null;
      }
    }
    if (value.length > 253 || !value.includes(".")) return null;
    return tlds.has(value.slice(value.lastIndexOf(".") + 1)) ? value : null;
  }

  function normalizeUrl(value) {
    const m = value.match(/^(\w+):\/\/([^/?#]*)([^?#]*)(?:\?([^#]*))?/s);
    const address = m && m[2].slice(m[2].lastIndexOf("@") + 1)
      .match(/^(?:\[([^\]]*)\]|([^:[\]]*))(?::([0-9]*))?$/);
    if (!address) return null;
    const host = address[1] || address[2] || "";
    const port = Number(address[3] || 0);
    const clean = normalizeIp(host) || normalizeDomain(host);
    if (!clean || port > 65535) return null;
    return `${m[1].toLowerCase()}://${clean.includes(":") ? `[${clean}]` : clean}`
      + `${port ? ":" + port : ""}${m[3] || "/"}${m[4] ? "?" + m[4] : ""}`;
  }

  const urlHost = (url) => url.match(/^\w+:\/\/(?:\[([^\]]*)\]|([^/:?]*))/).slice(1).find(Boolean);

  function trim(raw) {
    const pairs = { ")": "(", "]": "[", "}": "{" };
    const count = (c) => raw.split(c).length;
    while (raw) {
      const last = raw.at(-1);
      if (!".,;:!?*".includes(last) && !(pairs[last] && count(last) > count(pairs[last]))) break;
      raw = raw.slice(0, -1);
    }
    return raw;
  }

  function* find(text, strict = true) {
    for (const m of text.matchAll(PATTERN)) {
      let kind = Object.keys(m.groups).find((g) => m.groups[g] !== undefined);
      let raw = m[0];
      let value = null;
      if (kind === "url") {
        raw = trim(raw);
        value = normalizeUrl(refang(raw));
      } else if (kind === "email") {
        const at = raw.match(AT_RE);
        const domain = normalizeDomain(refang(raw.slice(at.index + at[0].length)));
        value = domain && `${raw.slice(0, at.index).toLowerCase()}@${domain}`;
      } else if (kind === "hash") {
        kind = HASH_TYPES[raw.length];
        value = new Set(raw.toLowerCase()).size > 1 ? raw.toLowerCase() : null;
      } else if (kind === "cve") {
        value = raw.toUpperCase();
      } else if (kind === "domain") {
        const clean = refang(raw);
        value = normalizeDomain(clean);
        if (value && strict && raw === clean) {
          const labels = value.split(".");
          if (labels.length === 2 && FILE_LIKE_TLDS.has(labels[1])) value = null;
        }
      } else {
        kind = "ip";
        value = normalizeIp(refang(raw));
      }
      if (value) yield { start: m.index, end: m.index + raw.length, type: kind, value };
    }
  }

  function parseOne(text) {
    text = text.trim();
    for (const m of find(text, false)) {
      return m.start === 0 && m.end === text.length ? { type: m.type, value: m.value } : null;
    }
    return null;
  }

  function candidates(kind, value) {
    const found = [value];
    let host = null;
    if (kind === "url") found.push((host = urlHost(value)));
    else if (kind === "email") found.push((host = value.slice(value.lastIndexOf("@") + 1)));
    else if (kind === "domain") host = value;
    if (host && !normalizeIp(host)) {
      const labels = host.split(".");
      for (let i = 1; i < labels.length - 1; i++) found.push(labels.slice(i).join("."));
    }
    return found;
  }

  const setTlds = (text) => { tlds = new Set(text.split(/\s+/).filter(Boolean)); };
  return { setTlds, find, parseOne, candidates, defang, isPrivate, normalizeIp, urlHost };
})();

if (typeof module !== "undefined") module.exports = Extract;
