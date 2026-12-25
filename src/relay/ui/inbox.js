const groups = data.advisories;
const snapshot = data.snapshot;
const PAGE = 25;
const [noun, nouns] = snapshot ? ["entry", "entries"] : ["group", "groups"];
const index = groups.map((g) =>
  [g.id, ...g.records.flatMap((r) => [r.title, r.identifier, ...r.products, ...r.cpes])]
    .join(" ")
    .toLowerCase(),
);
let offset = 0;
let filtered = groups;

function describe() {
  const kev = data.sources.kev?.metadata;
  $("dataset").append(
    h(
      "span",
      null,
      snapshot
        ? "Real records / CISA KEV / released " +
            day(snapshot.release) +
            " / captured " +
            day(snapshot.captured)
        : "Advisory collection / offline copy",
    ),
  );
  const other = companion("Open the fictional assessment, a separate dataset");
  if (other) $("dataset").append(other);
  $("title").textContent = snapshot
    ? groups.length + " known exploited vulnerabilities. No deployment assessed."
    : count(data.total, "advisory group", "advisory groups") + ". No deployment assessed.";
  $("lede").textContent = snapshot
    ? "The newest " +
      groups.length +
      " of " +
      kev.count.toLocaleString("en-GB") +
      " entries in one CISA release. Relay does not know whether you run any of these products."
    : "Records are grouped by exact identifier. A record or mention does not show that a deployment is affected.";
  data.warnings.forEach((w) => $("warnings").append(h("p", { class: "note" }, w)));
  if (!snapshot && groups.length < data.total)
    $("warnings").append(
      h(
        "p",
        { class: "note" },
        "This export holds " +
          groups.length +
          " of " +
          count(data.total, "group") +
          ". A missing record says nothing about exposure.",
      ),
    );
  $("filter-scope").textContent =
    (snapshot ? "Searching changes" : "Filters change") +
    " this list only. The export keeps all " +
    groups.length +
    ".";
  for (const node of document.querySelectorAll(".sources")) node.hidden = Boolean(snapshot);
  for (const name of Object.keys(data.sources))
    if (name !== "epss") $("source").append(h("option", { value: name }, issuer(name)));
  const sources = new Set(Object.keys(data.sources));
  const credit = [
    snapshot && "CISA KEV data is CC0. CISA does not endorse Relay.",
    sources.has("nvd") &&
      "This product uses data from the NVD API but is not endorsed or certified by the NVD.",
    sources.has("epss") && "EPSS by FIRST and Empirical Security.",
    (sources.has("ghsa") || sources.has("ghsa-graphql")) &&
      "GitHub Advisory Database content is provided under CC BY 4.0.",
    sources.has("cisco") && "Cisco notices are from Cisco Systems, Inc.",
  ];
  $("credit").textContent = credit.filter(Boolean).join(" ") || "Check dates and scope with each publisher.";
}
function health() {
  openDialog(
    snapshot ? "Where these records come from" : "Source health",
    ...Object.entries(data.sources).flatMap(([name, info]) => [
      h("h3", null, issuer(name)),
      snapshot
        ? pairs(
            ["Released", day(snapshot.release)],
            ["Captured", day(snapshot.captured)],
            ["Scope", groups.length + " of " + info.metadata.count + " entries, newest listing first"],
            ["Licence", "CC0"],
            ["Full catalogue SHA-256", info.metadata.sha256],
            ["Origin", snapshot.origin],
          )
        : pairs(
            ["Status", info.status + (info.error ? ". " + info.error : "")],
            [
              "Through",
              info.through ? day(info.through) + ", " + info.through.slice(11, 16) + " UTC" : "Unknown",
            ],
            ["Last response", count(info.received ?? 0, "record")],
            ["Snapshot", info.metadata?.date && day(info.metadata.date)],
          ),
    ]),
    h("p", null, h("button", { onclick: () => $("dialog").close() }, "Close")),
  );
}
function question(g) {
  const products = [...new Set(g.records.flatMap((r) => r.products))];
  return products.length
    ? "Is " + (products.length === 1 ? products[0] : "any listed product") + " installed, and which version?"
    : "Which product and version does this concern?";
}
function group(g) {
  const chosen = $("source").value;
  const records = [...g.records].sort((a, b) => Number(b.source === chosen) - Number(a.source === chosen));
  const first = records[0];
  const flags = [
    g.kev && first.source !== "kev" && "KEV listed " + day(g.kev_added),
    g.epss !== null && "EPSS " + probability(g.epss),
    records.length > 1 && count(records.length, "record"),
    records.some((r) => r.status !== "active") && "Withdrawn or rejected",
    records.some((r) => r.partial) && "Partial detail",
  ].filter(Boolean);
  const box = h(
    "details",
    { class: "entry" },
    h(
      "summary",
      null,
      h("span", { class: "mono" }, g.id),
      h(
        "span",
        { class: "name" },
        h("b", null, first.title),
        h("small", null, [g.sources.map(issuer).join(", "), status(first), ...flags].join(" · ")),
      ),
      h("span", { class: "unknown" }, "Deployment unknown"),
    ),
  );
  box.ontoggle = () => {
    if (!box.open || box.children.length > 1) return;
    box.append(
      h(
        "div",
        { class: "twin" },
        h(
          "section",
          null,
          h("h2", null, records.length > 1 ? "What each issuer says" : "What the issuer says"),
          ...records.map(claim),
        ),
        h(
          "section",
          null,
          h("h2", null, "What is known locally"),
          h(
            "p",
            null,
            "Deployment unknown. No inventory or assessment came with this record, so it has no score and no path.",
          ),
          h("p", { class: "eyebrow" }, "Next question"),
          h("p", { class: "strong" }, question(g)),
          h("p", { class: "muted" }, "Check the installed product and version before you open a finding."),
        ),
      ),
    );
  };
  return box;
}
function show() {
  const page = filtered.slice(offset, offset + PAGE);
  $("range").textContent =
    (page.length
      ? "Showing " + (offset + 1) + " to " + (offset + page.length) + " of "
      : "Showing none of ") +
    count(filtered.length || groups.length, noun, nouns) +
    (filtered.length && filtered.length < groups.length ? " that match" : "") +
    ".";
  $("prev").disabled = offset === 0;
  $("next").disabled = offset + PAGE >= filtered.length;
  $("prev").parentNode.hidden = filtered.length <= PAGE;
  $("records").replaceChildren(
    ...(page.length
      ? page.map(group)
      : [
          h(
            "div",
            { class: "empty" },
            h(
              "p",
              { class: "strong" },
              groups.length ? "Nothing in this file matches." : "This file holds no records.",
            ),
            h(
              "p",
              null,
              groups.length < data.total
                ? "It has " +
                    groups.length +
                    " of " +
                    data.total.toLocaleString("en-GB") +
                    " entries. A missing record says nothing about exposure. Check the current catalogue."
                : "A missing record says nothing about exposure. Check that the source was collected.",
            ),
          ),
        ]),
  );
}
function filter() {
  const query = $("search").value.trim().toLowerCase();
  const source = $("source").value;
  const issuers = (g) => new Set(g.sources.map((s) => (s === "ghsa-graphql" ? "ghsa" : s))).size;
  const tests = [
    () => true,
    (g) => g.kev,
    (g) => issuers(g) > 1,
    (g) => !g.cve,
    (g) => g.records.some((r) => r.status !== "active"),
    (g) => g.records.some((r) => r.partial),
  ];
  const test = tests[$("intel").selectedIndex];
  filtered = groups.filter(
    (g, i) => (!source || g.sources.includes(source)) && index[i].includes(query) && test(g),
  );
  offset = 0;
  show();
}
function turn(step) {
  offset += step;
  show();
  // The button that was pressed may now be disabled. Keep focus on the pair.
  const pressed = $(step > 0 ? "next" : "prev");
  (pressed.disabled ? $(step > 0 ? "prev" : "next") : pressed).focus({ preventScroll: true });
  $("range").scrollIntoView({ block: "center" });
}
$("search").oninput = $("source").onchange = $("intel").onchange = filter;
$("reset").onclick = () => {
  $("search").value = $("source").value = $("intel").value = "";
  filter();
  $("search").focus();
};
$("prev").onclick = () => turn(-PAGE);
$("next").onclick = () => turn(PAGE);
$("health").onclick = health;
$("export").onclick = () =>
  confirmExport({
    name: "relay-inbox.json",
    rows: [
      [
        "Records",
        groups.length +
          " of " +
          data.total.toLocaleString("en-GB") +
          (groups.length === data.total ? "" : ". The file is a limited export"),
      ],
      [
        "Filter",
        filtered.length < groups.length &&
          "Your filter shows " + filtered.length + ", but the file holds all " + groups.length,
      ],
      ["Deployments", "None. This page has no local evidence"],
    ],
    payload: () => data,
  });
announceSwitch(
  "You changed datasets. These are real CISA records. The fictional deployments are not linked to them.",
);
describe();
show();
