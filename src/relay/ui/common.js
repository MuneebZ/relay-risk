"use strict";
// Shared by both pages. Report fields only ever become text nodes, never markup.
const $ = (id) => document.getElementById(id);
const data = JSON.parse($("data").textContent);

function h(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key.startsWith("on")) node[key] = value;
    else node.setAttribute(key, value === true ? "" : value);
  }
  return add(node, ...children);
}
// Optional parts arrive as null, undefined or false. The DOM would print them as words.
function add(node, ...children) {
  node.append(...children.flat(2).filter((c) => c !== null && c !== undefined && c !== false));
  return node;
}
function fill(node, ...children) {
  node.replaceChildren();
  return add(node, ...children);
}
function draw(tag, props, ...children) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(props)) node.setAttribute(key, value);
  node.append(...children.filter(Boolean));
  return node;
}
// The same open head as the path figure. The shaft meets the tip and the caps are round.
const arrow = (way) =>
  draw(
    "svg",
    { class: "arrow", viewBox: "0 0 24 24", width: 20, height: 20, "aria-hidden": "true" },
    draw("path", { d: way === "back" ? "M21 12H3m7-7-7 7 7 7" : "M3 12h18m-7-7 7 7-7 7" }),
  );
// The arrow stays with the last word when a link wraps.
function go(text, to) {
  const words = text.split(" ");
  const word = words.pop();
  const last = h("span", { class: word.length < 24 && "keep" }, word, arrow());
  return h("a", { class: "go", href: to }, words.length > 0 && words.join(" ") + " ", last);
}
const pressed = (node, state) => node.setAttribute("aria-pressed", String(state));

const MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(" ");
// Read the calendar date as written. A viewer's time zone must not move it.
function day(value) {
  const [, y, m, d] = /^(\d{4})-(\d{2})-(\d{2})/.exec(value || "") || [];
  return y ? [Number(d), MONTHS[m - 1], y].join("\u00a0") : "undated";
}
const dated = (text) => text.replace(/(?<![\w-])\d{4}-\d{2}-\d{2}(?![\w-])/g, day);
const count = (n, one, many = one + "s") => n.toLocaleString("en-GB") + " " + (n === 1 ? one : many);
const listed = (items) =>
  items.length < 2 ? items.join("") : items.slice(0, -1).join(", ") + " and " + items.at(-1);
function probability(value) {
  if (value > 0 && value < 0.0001) return "<0.01%";
  if (value > 0.9999 && value < 1) return ">99.99%";
  return (value * 100).toFixed(2) + "%";
}

// Only the publishers' own hosts become links, and never from synthetic data.
// A custom feed can have any name, so these maps have no inherited keys.
const HOSTS = {
  __proto__: null,
  kev: ["www.cisa.gov"],
  ics: ["www.cisa.gov"],
  alerts: ["www.cisa.gov"],
  ghsa: ["github.com"],
  "ghsa-graphql": ["github.com"],
  nvd: ["nvd.nist.gov"],
  aws: ["aws.amazon.com"],
  fortinet: ["fortiguard.fortinet.com", "www.fortiguard.com"],
  msrc: ["msrc.microsoft.com"],
  cisco: ["sec.cloudapps.cisco.com", "www.cisco.com"],
  paloalto: ["security.paloaltonetworks.com"],
  ubuntu: ["ubuntu.com"],
};
function original(record) {
  if (!record.link) return null;
  try {
    const url = new URL(record.link);
    if (
      !data.synthetic &&
      url.protocol === "https:" &&
      !url.username &&
      !url.password &&
      HOSTS[record.source]?.includes(url.host)
    )
      return h("a", { href: url.href, rel: "noopener noreferrer", target: "_blank" }, "Read the original");
  } catch {
    /* An invalid link stays as text. */
  }
  return h("code", null, record.link);
}

const ISSUERS = { __proto__: null, kev: "CISA KEV", cisco: "Cisco Systems, Inc.", ics: "CISA ICS", alerts: "CISA alerts" };
const issuer = (source) =>
  ISSUERS[source] || (HOSTS[source] ? source.toUpperCase() : source);
const identity = (record) =>
  record.source === "kev" ? record.identifier : record.source + "/" + record.identifier;
function status(record) {
  const when = record.modified || record.published;
  return [
    record.status === "active" ? "Active" : record.status === "withdrawn" ? "Withdrawn" : "Rejected",
    record.relation === "mention" && "mentions this CVE",
    when ? (record.source === "kev" ? "added " : record.modified ? "updated " : "published ") + day(when) : "undated",
    record.partial && "partial detail",
  ]
    .filter(Boolean)
    .join(", ");
}
const pairs = (...rows) =>
  h(
    "dl",
    { class: "pairs" },
    rows.filter((r) => r && r[1]).map(([k, ...v]) => h("div", null, h("dt", null, k), h("dd", null, ...v))),
  );
function claim(record) {
  return h(
    "div",
    { class: "claim" + (record.status === "active" ? "" : " void") },
    h("p", { class: "eyebrow" }, issuer(record.source) + " / " + record.identifier),
    h("p", { class: "strong" }, record.title),
    pairs(
      ["Status", status(record)],
      ["Scope", record.products.join(", ") || record.cpes.join(", ") || "No product given"],
      [
        "Issuer rating",
        record.cvss.length > 0 &&
          h("span", null, record.cvss.flatMap((c) => [c.score.toFixed(1) + " by " + issuer(c.issuer), h("code", null, c.vector)])),
      ],
      [
        "Also covers",
        (record.cve_count || record.cves?.length || 0) > 1 &&
          count((record.cve_count || record.cves.length) - 1, "more CVE") + ". Affected versions may differ.",
      ],
      ["Reference", original(record)],
    ),
  );
}

function openDialog(title, ...content) {
  const dialog = $("dialog");
  fill(dialog, h("h2", { id: "dialog-title", tabindex: "-1", autofocus: true }, title), ...content);
  dialog.showModal();
  dialog.scrollTop = 0;
  return dialog;
}
function confirmExport({ rows, name, payload }) {
  const save = () => {
    const link = h("a", {
      href: URL.createObjectURL(
        new Blob([JSON.stringify(payload(), null, 2)], { type: "application/json" }),
      ),
      download: name,
    });
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    $("dialog").close();
  };
  openDialog(
    "Export JSON",
    pairs(...rows),
    h("p", { class: "muted" }, "The file holds everything in this page, including evidence. Treat it as sensitive."),
    h(
      "p",
      { class: "actions" },
      h("button", { class: "quiet", id: "download", onclick: save }, "Download"),
      h("button", { onclick: () => $("dialog").close() }, "Cancel"),
    ),
  );
}
// The public examples sit side by side. Say so when a reader moves between them.
function companion(label) {
  const page = document.body.dataset.companion;
  return /^[a-z]+\.html$/.test(page) ? go(label, page + "#switched") : null;
}
function announceSwitch(text) {
  if (location.hash !== "#switched" || !document.body.dataset.companion) return;
  $("switched").textContent = text;
  $("switched").hidden = false;
  history.replaceState(null, "", location.pathname + location.search);
}
document.querySelector(".skip").onclick = (event) => {
  event.preventDefault();
  $("main").focus();
};
