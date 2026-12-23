"use strict";
const $ = (id) => document.getElementById(id);
const data = JSON.parse($("data").textContent);
const rows = data.advisories;
const el = (tag, value, style) => {
  const node = document.createElement(tag);
  node.textContent = value;
  if (style) node.className = style;
  return node;
};
const allowed = {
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
function detail(parent, r) {
  const div = el("div", "", "fix");
  div.append(el("strong", r.source.toUpperCase() + " · " + r.title));
  div.append(
    el(
      "p",
      [
        r.status,
        r.relation,
        r.published ? "Published " + r.published : "",
        r.modified ? "Modified " + r.modified : "",
      ]
        .filter(Boolean)
        .join(" · "),
    ),
  );
  for (const cv of r.cvss)
    div.append(
      el("code", cv.issuer + " · " + cv.score.toFixed(1) + " · " + cv.vector),
    );
  if (r.cve_count > 1)
    div.append(
      el(
        "p",
        "This bulletin references " +
          r.cve_count +
          " CVEs. Affected versions may differ.",
      ),
    );
  if (r.products.length) div.append(el("p", r.products.join(" · ")));
  if (r.cpes.length) div.append(el("code", r.cpes.join("\n")));
  if (r.partial)
    div.append(
      el("p", "Partial upstream detail. Check original notice.", "notice"),
    );
  try {
    const u = new URL(r.link);
    if (
      !data.synthetic &&
      u.protocol === "https:" &&
      !u.username &&
      !u.password &&
      allowed[r.source]?.includes(u.host)
    ) {
      const link = el("a", "Read original ↗");
      link.href = u.href;
      link.rel = "noopener noreferrer";
      link.target = "_blank";
      div.append(link);
    }
  } catch {
    /* An invalid upstream link remains inert. */
  }
  parent.append(div);
}
for (const [name, info] of Object.entries(data.sources)) {
  if (name !== "epss") $("source").add(new Option(name.toUpperCase(), name));
  $("sources").append(
    el("h3", name.toUpperCase() + " · " + info.status, "sub"),
    el(
      "p",
      "Through " +
        (info.through || "unknown") +
        " · " +
        (info.received ?? 0) +
        " records in last response",
    ),
    el("p", info.error || info.metadata?.date || ""),
  );
}
$("health").onclick = () => $("about").showModal();
data.warnings.forEach((n) => $("warnings").append(el("p", n, "notice")));
if (rows.length < data.total)
  $("warnings").append(
    el(
      "p",
      "Export limited to " + rows.length + " of " + data.total + " groups.",
      "notice",
    ),
  );
const index = rows.map((g) =>
  [
    g.id,
    ...g.records.flatMap((r) => [
      r.title,
      r.identifier,
      ...r.products,
      ...r.cpes,
    ]),
  ]
    .join(" ")
    .toLowerCase(),
);
const pageSize = 25;
let offset = 0,
  filtered = rows;
function display() {
  const shown = filtered.slice(offset, offset + pageSize);
  $("range").textContent =
    (shown.length ? offset + 1 + "–" + (offset + shown.length) : "0") +
    " of " +
    filtered.length +
    " groups";
  $("prev").disabled = offset === 0;
  $("next").disabled = offset + pageSize >= filtered.length;
  $("records").replaceChildren();
  if (!shown.length)
    $("records").append(el("p", "No matching advisories.", "empty"));
  for (const g of shown) {
    const box = el("details", ""),
      head = el("summary", "");
    const meta = el("span", "", "meta");
    meta.append(
      el("b", g.id, "number"),
      el("span", (g.updated || "").slice(0, 10)),
      el("span", g.sources.join(" · ")),
    );
    if (g.kev) meta.append(el("span", "KEV · " + g.kev_added, "pill P0"));
    if (g.epss !== null)
      meta.append(
        el("span", "EPSS " + (g.epss * 100).toFixed(2) + "%", "chip"),
      );
    if (g.records.some((r) => r.status !== "active"))
      meta.append(el("span", "Check status", "pill P1"));
    const selected = $("source").value;
    const notices = selected
      ? [...g.records].sort(
          (a, b) =>
            Number(b.source === selected) - Number(a.source === selected),
        )
      : g.records;
    head.append(meta, el("strong", notices[0].title));
    box.append(head);
    box.ontoggle = () => {
      if (box.open && box.children.length === 1)
        notices.forEach((r) => detail(box, r));
    };
    $("records").append(box);
  }
}
function filter() {
  const query = $("search").value.trim().toLowerCase(),
    source = $("source").value;
  filtered = rows.filter((g, i) => {
    if (source && !g.sources.includes(source)) return false;
    if (query && !index[i].includes(query)) return false;
    return [
      true,
      g.kev,
      g.sources.length > 1,
      !g.cve,
      g.records.some((r) => r.status !== "active"),
    ][$("intel").selectedIndex];
  });
  offset = 0;
  display();
}
$("source").onchange = $("intel").onchange = $("search").oninput = filter;
$("reset").onclick = () => {
  $("search").value = $("source").value = $("intel").value = "";
  filter();
};
$("prev").onclick = () => {
  offset -= pageSize;
  display();
};
$("next").onclick = () => {
  offset += pageSize;
  display();
};
display();
