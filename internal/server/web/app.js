// The inventory page. Everything it shows came from the devices or the
// snapshot, so it only ever becomes text (el), never markup.
"use strict";

const $ = (id) => document.getElementById(id);
const LATE_DAYS = 7;
let token = sessionStorage.getItem("read-token") || "";
// Answers to an older question (another fleet, a token since forgotten) are dropped.
let turn = 0;

function el(tag, props, ...children) {
  const n = Object.assign(document.createElement(tag), props);
  n.append(...children.filter((c) => c !== null && c !== undefined));
  return n;
}

class HTTPError extends Error {
  constructor(status, text) {
    super(text || "the server answered " + status);
    this.status = status;
  }
}

async function get(path, params) {
  const q = new URLSearchParams(Object.entries(params || {}).filter(([, v]) => v));
  const res = await fetch(path + (q.size ? "?" + q : ""), { headers: { Authorization: "Bearer " + token }, cache: "no-store" });
  if (!res.ok) throw new HTTPError(res.status, (await res.text()).trim());
  return res.json();
}

function say(text, isError) {
  $("status").textContent = text;
  $("status").className = isError ? "error" : "";
}

const plural = (n, word, words) => n.toLocaleString() + " " + (n === 1 ? word : words || word + "s");

function age(unix) {
  const s = Date.now() / 1000 - unix;
  if (s < 90) return "just now";
  for (const [size, word] of [[86400, "day"], [3600, "hour"], [60, "minute"]]) {
    if (s >= size) return plural(Math.floor(s / size), word) + " ago";
  }
  return "1 minute ago";
}

const isLate = (d) => Date.now() / 1000 - d.received_at > LATE_DAYS * 86400;

function severity(s) {
  return el("span", { className: "sev " + (s || "") }, s || "not rated");
}

function advisory(a) {
  const url = a.references.find((r) => /^https?:\/\//i.test(r));
  const id = url ? el("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, a.id) : a.id;
  return el("li", {}, id, " ", severity(a.severity), " ", a.summary,
    el("span", { className: "sub" }, a.fixed_in ? " Fixed in " + a.fixed_in + "." : " No known fix."));
}

function showFindings(data) {
  const note = $("findings-note");
  const body = $("findings").tBodies[0];
  body.replaceChildren();
  $("uncovered").hidden = true;
  $("findings").hidden = !(data.findings && data.findings.length);
  if (data.error) {
    note.textContent = "Not checked: " + data.error;
    return;
  }
  note.textContent = (data.findings.length ? "" : "None in the products the snapshot covers. ") +
    "Snapshot from " + age(data.snapshot_generated_at) + ", covering " + data.products.join(", ") + "." +
    (data.omitted ? " The lists below are cut: " + plural(data.omitted, "more runtime version") + " not shown." : "");
  for (const f of data.findings) {
    const unlisted = f.app_name_count - f.app_names.length;
    const more = unlisted > 0 ? ["and " + unlisted + " more"] : [];
    const advisories = data.advisories[f.product].filter((a) => f.advisories.includes(a.id));
    advisories.sort((a, b) => f.advisories.indexOf(a.id) - f.advisories.indexOf(b.id));
    const devices = el("button", { type: "button", className: "link" }, plural(f.devices, "device"));
    devices.addEventListener("click", () => showRuntime(f.runtime, f.version));
    body.append(el("tr", {},
      el("td", {}, severity(f.severity)),
      el("td", {}, f.runtime + " " + f.version),
      el("td", {}, f.app_names.concat(more).join(", ") || "unnamed"),
      el("td", {}, el("details", {}, el("summary", {}, plural(advisories.length, "advisory", "advisories")),
        el("ul", {}, ...advisories.map(advisory)))),
      el("td", { className: "n" }, devices)));
  }
  if (data.not_covered.length) {
    const box = $("uncovered");
    box.hidden = false;
    box.querySelector("summary").textContent = "Not checked: " + plural(data.not_covered.length, "runtime version") + " the snapshot does not cover";
    box.querySelector("ul").replaceChildren(...data.not_covered.map((r) => el("li", {}, r.runtime + " " + r.version + " on " + plural(r.devices, "device"))));
  }
}

function appItem(a) {
  const runtimes = Object.entries(a.runtimes || {}).map(([k, v]) => k + " " + v).join(", ");
  return el("li", {}, (a.name || a.bundle_id || "unnamed") + (a.bundle_version ? " " + a.bundle_version : ""),
    el("span", { className: "sub" }, " " + a.framework + (runtimes ? ": " + runtimes : "")));
}

// apps is a list when the devices come with them, else the count; the list is
// then fetched when the row is opened.
function deviceRow(d) {
  const row = el("tr", {});
  const list = el("ul", {});
  const open = el("details", {}, el("summary", {}, d.hostname || d.id), el("div", { className: "sub" }, d.id), list);
  if (d.apps) {
    list.append(...d.apps.map(appItem));
    open.open = true;
  } else {
    open.addEventListener("toggle", async () => {
      if (!open.open || list.childElementCount) return;
      list.replaceChildren(el("li", {}, "Loading…"));
      try {
        const got = await get("/v1/devices", { device_id: d.id });
        const apps = got.devices.length ? got.devices[0].apps : [];
        list.replaceChildren(...(apps.length ? apps.map(appItem) : [el("li", {}, "No apps reported.")]));
      } catch (e) {
        list.replaceChildren();
        open.open = false;
        say("Could not load the apps of " + (d.hostname || d.id) + ": " + e.message, true);
      }
    });
  }
  row.append(el("td", {}, open), el("td", {}, d.fleet_id), el("td", {}, d.os + " " + d.arch), el("td", {}, d.app_version),
    el("td", { className: isLate(d) ? "late" : "", title: new Date(d.received_at * 1000).toLocaleString() }, age(d.received_at)),
    el("td", { className: "n" }, String(d.apps ? d.apps.length : d.app_count)));
  return row;
}

let all = [];

function showDevices(devices, filter) {
  $("devices").tBodies[0].replaceChildren(...devices.map(deviceRow));
  $("filter").hidden = !filter;
  $("filter").querySelector("span").textContent = filter || "";
}

async function showRuntime(runtime, version) {
  const mine = ++turn;
  try {
    const got = await get("/v1/devices", { runtime, version, fleet_id: $("fleet").value });
    if (mine !== turn) return;
    showDevices(got.devices, "Only devices with " + runtime + " " + version + ", and the apps that embed it.");
    $("devices-title").scrollIntoView();
    say(""); // a refresh this one overtook left "Loading…"
  } catch (e) {
    if (mine === turn) say("Could not list the devices: " + e.message, true);
  }
}

// An empty fleet id is a real one (agents may leave it unset), but the API
// reads it as "every fleet", so those devices are only in the full list.
function showFleets(devices) {
  const chosen = $("fleet").value;
  const names = [...new Set(devices.map((d) => d.fleet_id))].filter(Boolean).sort();
  $("fleet").replaceChildren(el("option", { value: "" }, "All fleets"), ...names.map((n) => el("option", { value: n }, n)));
  if (names.includes(chosen)) $("fleet").value = chosen;
}

async function load() {
  const mine = ++turn;
  say("Loading…");
  try {
    const { devices } = await get("/v1/devices/summary");
    if (mine !== turn) return;
    showFleets(devices);
    const fleet = $("fleet").value;
    // No snapshot (404) or a stale one (503) leaves the inventory readable.
    const findings = await get("/v1/findings", { fleet_id: fleet }).catch((e) => {
      if (e.status === 404 || e.status === 503) return { error: e.message };
      throw e;
    });
    if (mine !== turn) return;
    all = devices.filter((d) => !fleet || d.fleet_id === fleet);
    const late = all.filter(isLate).length;
    $("totals").textContent = plural(all.length, "device") + (late ? ", " + late + " with no report for more than " + LATE_DAYS + " days" : "") + ".";
    showFindings(findings);
    showDevices(all);
    $("login").hidden = true;
    $("bar").hidden = $("main").hidden = false;
    sessionStorage.setItem("read-token", token);
    say("");
  } catch (e) {
    if (mine !== turn) return;
    if (e.status === 401 || e.status === 404) return logout(e.status === 401 ? "The server refused this token." : e.message);
    say("Could not load the inventory: " + e.message, true);
  }
}

function logout(reason) {
  turn++;
  token = "";
  all = [];
  sessionStorage.removeItem("read-token");
  $("main").hidden = $("bar").hidden = true;
  $("login").hidden = false;
  showDevices([]);
  $("findings").tBodies[0].replaceChildren();
  say(reason || "", Boolean(reason));
}

$("login").addEventListener("submit", (e) => {
  e.preventDefault();
  token = $("token").value.trim();
  $("token").value = "";
  load();
});
$("logout").addEventListener("click", () => logout());
$("refresh").addEventListener("click", load);
$("fleet").addEventListener("change", load);
$("filter").querySelector("button").addEventListener("click", () => {
  turn++;
  showDevices(all);
  say("");
});
if (token) load();
