"use strict";

const $ = (id) => document.getElementById(id);
const TYPES = { url: "URLs", domain: "Domains", ip: "IP addresses", sha256: "SHA-256 hashes",
  sha1: "SHA-1 hashes", md5: "MD5 hashes", email: "Email addresses", cve: "CVEs" };
const VERDICTS = { malicious: "Malicious", suspicious: "Suspicious", clean: "Nothing found", unknown: "Not known" };

// Everything shown comes from untrusted text, so nodes are built without HTML.
function el(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children.filter((c) => c !== null && c !== undefined && c !== ""));
  return node;
}

async function api(method, path, body) {
  // On GitHub Pages there is no server, and site/browser.js answers instead.
  if (typeof Browser !== "undefined") return Browser.api(method, path, body);
  const options = { method, headers: { "X-IOCHunter": "1" } };
  if (body instanceof Blob) options.body = body;
  else if (body) {
    options.body = JSON.stringify(body);
    options.headers["Content-Type"] = "application/json";
  }
  let response;
  try {
    response = await fetch("/api/" + path, options);
  } catch {
    throw new Error("iochunter is not answering. Check that it is still running.");
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || "Something went wrong.");
  return data;
}

let toastTimer;
function toast(text) {
  $("toast").textContent = text;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => ($("toast").textContent = ""), 4000);
}

async function busy(button, work) {
  button.disabled = true;
  try {
    await work();
  } catch (e) {
    toast(e.message);
  } finally {
    button.disabled = false;
  }
}

const number = (n) => n.toLocaleString("en");
const plural = (n, one, many = one + "s") => `${number(n)} ${n === 1 ? one : many}`;

function matchLines(matches, value) {
  return matches.map((m) => el("div", { className: "match" },
    (m.value === value ? "In " : `${m.value} is in `) + m.source_name + (m.context ? `: ${m.context}` : "")));
}

function lookupButton(value) {
  const b = el("button", { type: "button", className: "small" }, "Look up");
  b.setAttribute("aria-label", `Look up ${value}`);
  b.onclick = () => {
    location.hash = "lookup";
    $("value").value = value;
    $("lookup-form").requestSubmit();
  };
  return b;
}

/* Navigation */
function show() {
  const wanted = location.hash.slice(1);
  const id = ["extract", "scan", "lookup", "feeds"].includes(wanted) ? wanted : "extract";
  for (const s of document.querySelectorAll("main > section")) s.hidden = s.id !== id;
  for (const a of document.querySelectorAll("nav a")) {
    if (a.hash === "#" + id) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  scrollTo(0, 0);
  refresh();
  if (id === "feeds") refreshList();
}
addEventListener("hashchange", show);

/* Extract */
let items = [];
let defanged = true;

$("extract-form").onsubmit = (event) => {
  event.preventDefault();
  busy(event.submitter || event.target.querySelector("button"), async () => {
    const result = await api("POST", "extract", { text: $("text").value });
    items = result.items;
    $("doc").replaceChildren(...result.segments.map((s) => s.type
      ? Object.assign(el("mark", { className: "t-" + s.type }, s.text), { value: s.value })
      : document.createTextNode(s.text)));
    $("shortened").hidden = !result.shortened;
    $("extract-form").hidden = true;
    $("marked").hidden = false;
    drawFound();
  });
};

$("edit").onclick = () => {
  $("marked").hidden = true;
  $("extract-form").hidden = false;
  $("found").replaceChildren();
  $("text").focus();
};

function pick(value) {
  const marks = [...$("doc").querySelectorAll("mark")];
  for (const m of marks) m.classList.toggle("picked", m.value === value);
  const first = marks.find((m) => m.value === value) || marks.find((m) => m.value.includes(value));
  if (first) {
    first.classList.add("picked");
    first.scrollIntoView({ block: "center" });
  }
}
$("doc").onclick = (event) => {
  if (event.target.tagName !== "MARK") return;
  pick(event.target.value);
  const row = [...document.querySelectorAll("#found button.value")].find((b) => b.raw === event.target.value);
  if (row) row.focus();
};

const shown = (item) => (defanged ? item.defanged : item.value);

function drawFound() {
  if (!items.length) {
    $("found").replaceChildren(el("h3", {}, "No indicators found"),
      el("p", { className: "quiet" }, "Looked for IPs, domains, URLs, emails, file hashes and CVEs."));
    return;
  }
  const known = items.filter((i) => i.matches.length).length;
  const check = el("input", { type: "checkbox", checked: defanged });
  check.onchange = () => { defanged = check.checked; drawFound(); };

  const copy = el("button", { type: "button" }, "Copy all");
  copy.onclick = () => busy(copy, async () => {
    await navigator.clipboard.writeText(items.map(shown).join("\n"));
    toast("Copied " + plural(items.length, "indicator"));
  });
  const csv = el("button", { type: "button" }, "Save as CSV");
  csv.onclick = saveCsv;

  const groups = Object.entries(TYPES).map(([type, title]) => {
    const members = items.filter((i) => i.type === type).sort((a, b) => b.matches.length - a.matches.length);
    if (!members.length) return null;
    return el("div", { className: "group" },
      el("h3", {}, el("span", { className: `swatch t-${type}` }), `${title} (${number(members.length)})`),
      el("ul", { className: "list" }, ...members.map(foundRow)));
  });
  $("found").replaceChildren(
    known ? el("p", { className: "verdict" }, `${number(known)} of ${plural(items.length, "indicator")} match your feeds or list`)
      : el("p", { className: "quiet" }, `${plural(items.length, "indicator")} found. None are in your feeds or list.`),
    el("div", { className: "bar" }, copy, csv, el("label", {}, check, " Defang")),
    ...groups.filter(Boolean));
}

function foundRow(item) {
  const value = Object.assign(el("button", { type: "button", className: "value" }, shown(item)), { raw: item.value });
  value.onclick = () => pick(item.value);
  const notes = [item.count > 1 && `${number(item.count)} times`, item.private && "not a public address"].filter(Boolean);
  return el("li", {}, value,
    item.private || ["email", "cve"].includes(item.type) ? null : lookupButton(item.value),
    ...matchLines(item.matches, item.value),
    notes.length ? el("div", { className: "note" }, notes.join(", ")) : null);
}

function saveCsv() {
  const cell = (v) => {
    const s = String(v);
    return '"' + (/^[=+\-@\t\r]/.test(s) ? "'" + s : s).replaceAll('"', '""') + '"';
  };
  const rows = [["type", "value", "count", "known in"],
    ...items.map((i) => [i.type, shown(i), i.count, i.matches.map((m) => m.source_name).join("; ")])];
  const url = URL.createObjectURL(new Blob([rows.map((r) => r.map(cell).join(",")).join("\r\n")], { type: "text/csv" }));
  el("a", { href: url, download: "indicators.csv" }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/* Scan */
async function scanFiles(files) {
  const jobs = [...files].map((file) => {
    const status = el("p", { className: "quiet" }, "Waiting");
    const box = el("div", { className: "file" }, el("h3", {}, file.name), status);
    return { file, status, box };
  });
  $("scans").prepend(...jobs.map((j) => j.box));
  for (const { file, status, box } of jobs) {
    status.textContent = "Scanning";
    try {
      if (file.size > 100 * 1024 * 1024) throw new Error("The file is larger than 100 MB.");
      const r = await api("POST", "scan", file);
      status.textContent = r.text
        ? `Checked ${plural(r.lines, "line")}.`
        : "Binary file, so only its hash was checked.";
      if (r.hits.length) {
        box.append(el("p", { className: "verdict" }, plural(r.hits.length, "known indicator") + " found"),
          el("ul", { className: "list" }, ...r.hits.map(hitRow)));
      } else status.append(" Nothing matched your feeds or list.");
      box.append(el("p", { className: "note value" }, `SHA-256 ${r.hashes.sha256}`));
    } catch (e) {
      status.textContent = e.message;
      status.className = "bad";
    }
  }
}

function hitRow(hit) {
  const lines = hit.lines.flatMap((l, i) => [i ? "\n" : "", el("b", {}, `${l.number}  `), l.text]);
  const more = hit.count - hit.lines.length;
  return el("li", {}, el("span", { className: "value" }, hit.value),
    hit.type === "email" ? null : lookupButton(hit.value),
    ...matchLines(hit.matches, hit.value),
    hit.whole_file ? el("div", { className: "note" }, "This is the hash of the file itself.")
      : el("div", { className: "lines" }, ...lines),
    !hit.whole_file && more > 0 ? el("div", { className: "note" }, `and ${plural(more, "more time")}`) : null);
}

$("files").onchange = (event) => {
  scanFiles(event.target.files);
  event.target.value = "";
};
for (const type of ["dragover", "drop"]) addEventListener(type, (e) => e.preventDefault());
$("drop").ondragover = () => $("drop").classList.add("over");
$("drop").ondragleave = () => $("drop").classList.remove("over");
$("drop").ondrop = (event) => {
  $("drop").classList.remove("over");
  scanFiles(event.dataTransfer.files);
};

/* Look up */
$("lookup-form").onsubmit = (event) => {
  event.preventDefault();
  busy(event.target.querySelector("button"), async () => {
    $("lookup-result").replaceChildren(el("p", { className: "quiet" }, "Checking"));
    try {
      const r = await api("POST", "lookup", { value: $("value").value });
      const rows = r.results.map((p) => el("li", {},
        el("h3", {}, p.provider, p.verdict ? el("span", { className: "v-" + p.verdict }, VERDICTS[p.verdict]) : null),
        el("div", { className: p.error ? "bad" : "" }, p.error || p.summary),
        p.details && p.details.length ? el("div", { className: "note" }, p.details.join(", ")) : null,
        p.link ? el("div", {}, el("a", { href: p.link, target: "_blank", rel: "noreferrer" }, `Open in ${p.provider}`)) : null));
      const nobody = r.private ? "This is not a public address, so no outside service was asked."
        : "No outside service was asked. Add a key to use one.";
      $("lookup-result").replaceChildren(
        el("h2", { className: "value" }, r.defanged),
        r.matches.length ? el("div", { className: "verdict" }, ...matchLines(r.matches, r.value))
          : el("p", { className: "quiet" }, "Not in your feeds or list."),
        rows.length ? el("ul", { className: "rows" }, ...rows) : el("p", { className: "quiet" }, nobody));
    } catch (e) {
      $("lookup-result").replaceChildren(el("p", { className: "bad" }, e.message));
    }
  });
};

/* Feeds */
function ago(seconds) {
  const minutes = Math.round((Date.now() / 1000 - seconds) / 60);
  if (minutes < 1) return "just now";
  if (minutes < 60) return plural(minutes, "minute") + " ago";
  if (minutes < 48 * 60) return plural(Math.round(minutes / 60), "hour") + " ago";
  return plural(Math.round(minutes / 1440), "day") + " ago";
}

async function refresh() {
  let status;
  try {
    status = await api("GET", "status");
  } catch (e) {
    return toast(e.message);
  }
  $("known").textContent = status.total ? plural(status.total, "known indicator") : "No feed data yet";
  $("providers").replaceChildren(...status.providers.map((p) => el("li", {},
    el("h3", {}, p.name),
    el("div", { className: "note" }, p.ready ? "Key added" : `No key. Put ${p.env} in the .env file and restart iochunter.`))));
  $("feed-list").replaceChildren(...status.feeds.map((f) => {
    const button = el("button", { type: "button", className: "small" }, "Update");
    button.setAttribute("aria-label", `Update ${f.name}`);
    button.onclick = () => busy(button, async () => {
      try { await api("POST", `feeds/${f.id}/update`); toast(`Updated ${f.name}`); } finally { await refresh(); }
    });
    let state = f.updated ? `${plural(f.count, "indicator")}, updated ${ago(f.updated)}` : "Not downloaded yet";
    if (f.updated && !f.count && f.may_be_empty) state += ". The publisher's list is empty right now.";
    if (f.locked) state = "Needs a free key from auth.abuse.ch. Put ABUSECH_AUTH_KEY in the .env file and restart iochunter.";
    return el("li", {}, el("h3", {}, f.name), el("div", {}, f.about), el("div", { className: "note" }, state),
      f.error && !f.locked ? el("div", { className: "bad" }, f.error) : null, f.locked ? null : button);
  }));
  return status;
}

$("update-all").onclick = (event) => busy(event.target, async () => {
  const status = await refresh();
  if (!status) return;
  const open = status.feeds.filter((f) => !f.locked);
  const results = await Promise.allSettled(open.map((f) => api("POST", `feeds/${f.id}/update`)));
  await refresh();
  const done = results.filter((r) => r.status === "fulfilled").length;
  const failed = results.find((r) => r.status === "rejected");
  toast(`Updated ${done} of ${plural(open.length, "feed")}.` + (failed ? ` ${failed.reason.message}` : ""));
});

async function refreshList() {
  const { items: mine } = await api("GET", "my-list");
  $("my-list").replaceChildren(...mine.map((i) => {
    const button = el("button", { type: "button", className: "small" }, "Remove");
    button.setAttribute("aria-label", `Remove ${i.value}`);
    button.onclick = () => busy(button, async () => {
      await api("DELETE", "my-list", { value: i.value });
      await Promise.all([refreshList(), refresh()]);
    });
    return el("li", {}, el("span", { className: "value" }, i.value),
      i.context ? el("div", { className: "note" }, i.context) : null, button);
  }));
}

$("list-form").onsubmit = (event) => {
  event.preventDefault();
  busy(event.target.querySelector("button"), async () => {
    const values = $("list-values").value.split("\n").map((v) => v.trim()).filter(Boolean);
    const r = await api("POST", "my-list", { values, note: $("list-note").value });
    toast(`Added ${number(r.added)}` + (r.skipped ? `. Skipped ${number(r.skipped)} that were not indicators.` : " to my list"));
    event.target.reset();
    await Promise.all([refreshList(), refresh()]);
  });
};

show();
