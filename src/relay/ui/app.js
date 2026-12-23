"use strict";
function probability(value) {
  if (value > 0 && value < 0.0001) return "<0.01%";
  if (value > 0.9999 && value < 1) return ">99.99%";
  return (value * 100).toFixed(2) + "%";
}

// All inventory fields stay in text nodes, never in markup or selectors.
const byId = (id) => document.getElementById(id);
const data = JSON.parse(byId("data").textContent);
const rows = data.findings;
const fixes = new Map(data.mitigations.map((m) => [m.id, m]));
const el = (name, text, cls) => {
  const node = document.createElement(name);
  if (text !== undefined) node.textContent = text;
  if (cls) node.className = cls;
  return node;
};
const block = (cls) => el("div", undefined, cls);
const span = (text, cls) => el("span", text, cls);
const para = (text) => el("p", text);
const pressed = (node, state) =>
  node.setAttribute("aria-pressed", String(state));
const label = (value) =>
  ({
    "internet-facing": "Internet-facing",
    "internal-only": "Internal only",
    isolated: "Isolated",
    none: "No auth",
    authenticated: "Authenticated",
    privileged: "Privileged",
    physical: "Physical access",
  })[value] || value;
const fix1 = (n) => n.toFixed(1);
const interval = (low, high, fmt = fix1) =>
  low === high ? fmt(low) : fmt(low) + "–" + fmt(high);
const aiScore = (ai) => (ai ? interval(ai.aivss_min, ai.aivss_max) : "—");
const pill = (band) => span(band, "pill " + band);
const number = (n, cls = "") => span(n, "number " + cls);
const notice = (text) => el("div", text, "notice");
const heading = (text) => el("h3", text, "sub");
const kv = (parent, title, value) => {
  const p = para("");
  p.append(el("b", title + " · "), String(value));
  parent.append(p);
};
const section = (parent, name, open = false) => {
  const details = el("details");
  details.open = open;
  details.append(el("summary", name));
  parent.append(details);
  return details;
};
const options = (select, values, first) => {
  if (first) select.add(new Option(first, ""));
  values.forEach((v) => select.add(new Option(label(v), v)));
};
const reaches = Object.keys(data.policy.reach);
const accesses = Object.keys(data.policy.access);
const filters = ["reach", "access", "band", "signal", "search"];
let domain = "All",
  selected = rows[0],
  budget = data.budget;
byId("scope").textContent = data.name + "  /  " + data.assessed_at.slice(0, 10);
byId("demo").hidden = !data.synthetic;
byId("demo").textContent = "Synthetic data";
if (
  data.synthetic &&
  location.protocol === "https:" &&
  location.hostname === "muneebz.github.io"
) {
  const dest = el("a", "Advisory inbox →");
  dest.href = "inbox.html";
  byId("demo").after(dest);
}
byId("version").textContent =
  "Relay " + data.version + " · " + data.policy.version;
data.warnings.forEach((w) => byId("warnings").append(notice(w)));
if (data.total !== rows.length)
  byId("warnings").append(
    notice(
      "This file includes " +
        rows.length +
        " of " +
        data.total +
        " findings. Its planner uses only the exported scope.",
    ),
  );
options(byId("reach"), reaches, "All reach");
options(byId("access"), accesses, "All access");
options(byId("band"), ["P0", "P1", "P2", "P3"], "All priorities");
for (const d of ["All", "IT", "OT", "IoT"]) {
  const b = el("button", d);
  b.onclick = () => {
    domain = d;
    refresh();
  };
  byId("domains").append(b);
}
function stats(list) {
  const stats = byId("stats");
  stats.replaceChildren();
  function metric(name, n, description, ticks = false) {
    const card = block("stat"),
      row = block("mini");
    card.append(el("small", name), row);
    row.append(el("strong", n), span(description));
    if (ticks && list.length) {
      const seg = block("seg"),
        total = Math.min(16, list.length);
      seg.setAttribute("aria-hidden", "true");
      for (let i = 0; i < total; i++)
        seg.append(
          el("i", "", i < Math.round((total * n) / list.length) ? "hot" : ""),
        );
      row.append(seg);
    }
    stats.append(card);
  }
  const count = (fn) => list.filter(fn).length;
  metric(
    "Act first",
    count((r) => r.priority.band === "P0"),
    "P0 findings",
    true,
  );
  metric(
    "Agentic",
    count((r) => r.paths[0].aivss),
    "AI findings",
  );
  metric(
    "Known exploited",
    count((r) => r.known_exploited),
    "KEV matches",
  );
  metric(
    "Evidence gaps",
    count((r) => r.review.length),
    "need review",
  );
}
function renderRow(r) {
  const p = r.priority,
    a = r.asset,
    path = r.paths[0],
    ai = path.aivss;
  const row = el("button", undefined, "line");
  const summary = block(),
    sub = el("small", r.id + " · " + a.name);
  if (r.known_exploited) sub.append(span("KEV", "tag"));
  if (r.review.length) sub.append(span("Review", "tag"));
  summary.append(el("b", r.title), sub);
  const left = block(),
    kind = block();
  left.append(pill(p.band));
  kind.append(span(a.domain, "domain"));
  row.append(
    left,
    summary,
    kind,
    number(fix1(path.cvss.score)),
    number(
      aiScore(ai),
      ai ? (ai.aivss_min === ai.aivss_max ? "ai" : "ai range") : "",
    ),
    number(fix1(p.points), "points"),
  );
  pressed(row, r === selected);
  row.onclick = () => {
    selected = r;
    for (const b of byId("rows").children) pressed(b, b === row);
    inspect();
    if (matchMedia("(max-width:985px)").matches) {
      byId("detail").focus({ preventScroll: true });
      byId("detail").scrollIntoView({ block: "start" });
    }
  };
  return row;
}
function refresh() {
  for (const b of byId("domains").children)
    pressed(b, b.textContent === domain);
  const [reach, access, band, signal, query] = filters.map(
    (k) => byId(k).value,
  );
  const list = rows.filter((r) => {
    const a = r.asset;
    const flags = {
      Agentic: r.paths[0].aivss,
      KEV: r.known_exploited,
      Review: r.review.length,
      Safety: a.impact === "safety",
    };
    return (
      (domain === "All" || domain === a.domain) &&
      (!reach || reach === a.reach) &&
      (!access || access === a.access) &&
      (!band || band === r.priority.band) &&
      (!signal || flags[signal]) &&
      [r.id, r.title, r.cve, a.name, a.owner, a.id, r.category, r.system.name]
        .join(" ")
        .toLowerCase()
        .includes(query.trim().toLowerCase())
    );
  });
  if (!list.includes(selected)) selected = list[0];
  stats(list);
  byId("count").textContent = list.length + " of " + rows.length + " findings";
  byId("rows").replaceChildren(...list.map(renderRow));
  if (!list.length)
    byId("rows").append(
      el(
        "p",
        rows.length
          ? "No matches. Reset filters to see the full queue."
          : "No findings in this report.",
        "empty",
      ),
    );
  inspect();
}
function scenario(parent, r) {
  const box = section(parent, "What if access changes?");
  box.append(
    para(
      "Preview the policy weights with technical severity held fixed. Reassess the vector after a real deployment change.",
    ),
  );
  const switches = block("switches"),
    reach = el("select"),
    access = el("select");
  reach.setAttribute("aria-label", "Scenario reach");
  access.setAttribute("aria-label", "Scenario access");
  options(reach, reaches);
  options(access, accesses);
  reach.value = r.asset.reach;
  access.value = r.asset.access;
  switches.append(reach, access);
  const output = block("math");
  output.setAttribute("role", "status");
  function recalc() {
    const item = r.scenarios.find(
      (s) => s.reach === reach.value && s.access === access.value,
    );
    output.textContent =
      item.band +
      " · " +
      fix1(item.points) +
      " pts · Δ " +
      fix1(item.points - r.priority.points) +
      (item.kev_override ? " · KEV floor" : "");
  }
  reach.onchange = access.onchange = recalc;
  recalc();
  box.append(switches, output);
}
function inspect() {
  const parent = byId("detail"),
    r = selected;
  parent.replaceChildren();
  parent.hidden = !r;
  if (!r) return;
  const a = r.asset,
    p = r.priority,
    top = r.paths[0],
    ai = top.aivss,
    cv = top.cvss;
  const header = block("between"),
    back = el("button", "↑ List");
  back.id = "back";
  back.onclick = () =>
    byId("rows").querySelector("[aria-pressed=true]").focus();
  const left = block("meta");
  left.append(pill(p.band), span(r.id + "  /  " + r.category, "eyebrow"));
  header.append(left, back, span(a.domain, "domain"));
  const tags = block("tags");
  [label(a.reach), label(a.access), a.impact + " impact"].forEach((t) =>
    tags.append(span(t, "chip")),
  );
  parent.append(
    header,
    el("h2", r.title),
    el("div", a.name + " · " + a.owner, "meta"),
    tags,
    para(r.consequence),
  );
  const scores = block("scores");
  for (const [name, n] of [
    [cv.nomenclature, fix1(cv.score)],
    ["AIVSS 1.0", aiScore(ai)],
    ["PRIORITY", fix1(p.points)],
  ]) {
    const card = block("score");
    card.append(
      el("small", name),
      el("strong", n, n.length > 6 ? "tight" : ""),
    );
    scores.append(card);
  }
  parent.append(scores);
  if (r.cve)
    kv(
      parent,
      r.cve,
      (r.known_exploited
        ? "KEV · " + r.kev_date
        : r.intel.kev === false
          ? "Absent from KEV snapshot"
          : "KEV unknown") +
        (r.intel.epss === null ? "" : " · EPSS " + probability(r.intel.epss)),
    );
  for (const note of r.review) parent.append(notice(note));
  const why = section(parent, "Why this priority?", true);
  if (ai) {
    kv(
      why,
      ai.effect_class + " · U " + interval(ai.u_min, ai.u_max, String),
      ai.rationale,
    );
    why.append(el("code", ai.vector));
  }
  const f = p.factors;
  why.append(
    el(
      "div",
      fix1(r.severity) +
        " × 10 × " +
        [f.reach, f.access, f.impact]
          .map((n) => (n / 100).toFixed(2))
          .join(" × ") +
        " = " +
        fix1(p.points) +
        " pts",
      "math",
    ),
  );
  why.append(
    para(
      "Severity × 10, then reach, access and impact." +
        (p.kev_override ? " KEV policy sets P0 regardless of points." : ""),
    ),
  );
  scenario(parent, r);
  const actions = section(parent, "Remediation options", true);
  for (const id of r.mitigations) {
    const m = fixes.get(id),
      fix = block("fix");
    fix.append(el("b", m.name + " · " + m.effort + "u"), para(m.action));
    kv(fix, "Verify", m.verify);
    actions.append(fix);
  }
  for (const path of r.paths) {
    const v = path.cvss,
      ai = path.aivss,
      src = path.agentic;
    const detail = section(
      parent,
      "Evidence · " + path.id + (path === top ? " · leading path" : ""),
    );
    detail.append(
      para(path.description),
      para(path.evidence),
      el("code", v.vector),
    );
    kv(detail, "CVSS-B " + fix1(v.base), v.nomenclature + " " + fix1(v.score));
    if (ai) {
      kv(
        detail,
        "AIVSS " + aiScore(ai),
        ai.effect_class +
          " · possible " +
          interval(ai.class_min, ai.class_max, String) +
          " · U " +
          interval(ai.u_min, ai.u_max, String),
      );
      detail.append(el("code", ai.vector), para(src.rationale));
      kv(detail, "Reference", src.reference);
      for (const [key, value] of Object.entries(ai.metrics))
        kv(detail, key + " " + value, src.evidence[key]);
      const e = src.exploitation;
      kv(detail, e.basis + " · " + e.checked_on, e.source);
      if (src.rh_evidence)
        kv(
          detail,
          "Reward evidence",
          Object.values(src.rh_evidence).join(" · "),
        );
      if (ai.boundary_adjacent_aivss !== null)
        kv(detail, "Adjacent band", fix1(ai.boundary_adjacent_aivss));
    }
  }
  if (r.advisories?.length) {
    const evidence = section(
      parent,
      "Collected advisories · " + r.advisories.length,
    );
    evidence.append(
      para(
        "Exact CVE references only. Review the issuer and product scope before acting.",
      ),
    );
    for (const item of r.advisories)
      kv(
        evidence,
        item.source + " · " + item.status + " · " + item.relation,
        item.title,
      );
  }
  const sys = section(parent, "Deployment · " + r.system.name);
  sys.append(para(r.system.purpose));
  kv(sys, a.id, a.kind + " · " + a.version);
  if (a.runtime)
    for (const [k, v] of Object.entries(a.runtime))
      kv(sys, k.replaceAll("_", " "), v);
}
function planner() {
  const plans = data.plans,
    best = plans[budget],
    out = byId("plan");
  const max = Math.max(1, ...plans.map((p) => p.points));
  byId("planScope").textContent =
    "All " +
    rows.length +
    " findings in this file · Queue filters only affect the Findings view. Each option prioritizes P0 coverage, then total points.";
  const curve = byId("curve");
  curve.replaceChildren(
    heading("Available effort · " + budget + " units"),
    para(
      "Select a budget below. Bar height shows the priority points covered by the recommended controls.",
    ),
  );
  const bars = block();
  bars.id = "bars";
  for (const p of plans) {
    const b = el("button"),
      svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    const rect = document.createElementNS(svg.namespaceURI, "rect");
    const h = (100 * p.points) / max;
    svg.setAttribute("viewBox", "0 0 20 100");
    svg.setAttribute("preserveAspectRatio", "none");
    rect.setAttribute("y", 100 - h);
    rect.setAttribute("width", 20);
    rect.setAttribute("height", h);
    svg.append(rect);
    b.title =
      p.budget +
      " units · " +
      fix1(p.points) +
      " pts · " +
      p.covered.length +
      " findings";
    b.setAttribute("aria-label", b.title);
    pressed(b, p === best);
    b.onclick = () => {
      budget = p.budget;
      planner();
      byId("bars").children[budget].focus({ preventScroll: true });
    };
    b.append(svg, span(p.budget));
    bars.append(b);
  }
  curve.append(bars);
  const info = block("card panel wide");
  info.append(
    el(
      "div",
      "Proposed window · " + best.spent + " of " + budget + " units used",
      "eyebrow",
    ),
    el(
      "h2",
      best.covered.length +
        " findings covered · " +
        best.p0_covered +
        " of " +
        rows.filter((r) => r.priority.band === "P0").length +
        " P0 · " +
        fix1(best.points) +
        " pts",
    ),
    para(
      "Coverage assumes each listed control works as specified. Overlapping findings count once. Confirm the change and rollback plan with site owners.",
    ),
  );
  out.replaceChildren(info);
  for (const mid of best.mitigations) {
    const m = fixes.get(mid),
      card = block("card panel");
    card.append(
      el("div", m.id + " / " + m.effort + " effort units", "eyebrow"),
      el("h2", m.name),
      para(m.action),
    );
    kv(card, "Verify", m.verify);
    for (const r of rows.filter((r) => r.mitigations.includes(mid)))
      kv(card, r.id, r.asset.name + " · " + r.asset.owner);
    out.append(card);
  }
  const rest = block("card panel wide");
  rest.append(
    el("h3", "Outside this window · " + (rows.length - best.covered.length)),
  );
  for (const r of rows.filter((r) => !best.covered.includes(r.id)))
    kv(rest, r.priority.band + " · " + r.id, r.title + " · " + r.asset.owner);
  out.append(rest);
}
function view(plan, map = false) {
  byId("map").hidden = !map;
  pressed(byId("mapTab"), map);
  if (map) handoff();
  byId("queue").hidden = plan || map;
  byId("planner").hidden = !plan;
  pressed(byId("planTab"), plan);
  pressed(byId("queueTab"), !plan && !map);
  if (plan) planner();
}
byId("mapTab").onclick = () => view(false, true);
byId("planTab").onclick = () => view(true);
byId("queueTab").onclick = () => view(false);
filters.forEach((k) => {
  byId(k).oninput = refresh;
});
byId("reset").onclick = () => {
  domain = "All";
  filters.forEach((k) => (byId(k).value = ""));
  selected = rows[0];
  refresh();
};
const notes = byId("notes");
notes.append(
  heading("Severity"),
  para(
    "The leading path has the highest assessed severity. Agentic paths use OWASP AIVSS 1.0 Table 12 and a separate CVSS v4.0 vector. U is an ordinal. For incomplete evidence, triage uses the high end of the displayed range. Conventional paths show CVSS alone.",
  ),
  heading("Priority"),
  para(
    "Local points can exceed 100. P0 starts at 90, P1 at 70, P2 at 40 and P3 covers the rest. " +
      (data.policy.expedite_kev ? "A KEV listing forces P0. " : "") +
      "EPSS is context only. A missing match provides no assurance of safety.",
  ),
  heading("Window planner"),
  para(
    "A unit is a relative estimate supplied by the analyst. Each control covers every finding linked to it. The planner maximizes P0 count, then points, then total count. It prefers lower cost and then lexical IDs. Only the CLI filters change its scope.",
  ),
  heading("Provenance"),
);
kv(notes, "Assessor", data.assessor + " · " + data.assessed_at);
for (const [k, v] of Object.entries(data.feeds))
  kv(notes, k.toUpperCase(), v ? v.version + " · " + v.date : "No snapshot");
notes.append(
  el(
    "code",
    "Inventory SHA-256\n" +
      data.inventory_sha256 +
      "\nPolicy SHA-256\n" +
      data.policy_sha256,
  ),
  para(
    "Export JSON includes the entire report, including evidence and all plans. Treat it as sensitive.",
  ),
);
byId("method").onclick = () => byId("about").showModal();
byId("export").onclick = () => {
  const link = el("a");
  link.href = URL.createObjectURL(
    new Blob([JSON.stringify({ ...data, budget }, null, 2)], {
      type: "application/json",
    }),
  );
  link.download = "relay-report.json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
};
refresh();
// These are fictional teaching patterns, independent of any assessed environment.
const patterns = [
  [
    "Maintenance",
    "A closed job influences tomorrow’s work",
    "A note can outlive the shift that created it. Check who can turn that note into an operational decision.",
    [
      "Input",
      "Work order",
      "An earlier note enters a new job.",
      "Confirm origin and expiry.",
    ],
    [
      "Agent",
      "Planner memory",
      "The assistant treats the note as current guidance.",
      "Separate memory by job and shift.",
    ],
    [
      "Authority",
      "Scheduling API",
      "A service identity can submit a change.",
      "Bind writes to an approved work order.",
    ],
    [
      "Impact",
      "Delayed check",
      "An operator could miss a time-sensitive inspection.",
      "Reconcile the schedule against the safety register.",
    ],
    "Keep the operator in charge of schedule changes. The agent has no direct controller access in this example.",
  ],
  [
    "Cloud support",
    "A support request crosses a tenant boundary",
    "The assistant can reach data that the person asking the question cannot normally read.",
    [
      "Input",
      "API gateway",
      "A customer request enters the support queue.",
      "Record the original tenant and requester.",
    ],
    [
      "Agent",
      "Support assistant",
      "The agent asks a connector for context.",
      "Treat customer text as data.",
    ],
    [
      "Authority",
      "Identity broker",
      "The tool runs with delegated permissions.",
      "Enforce the user’s access at every read.",
    ],
    [
      "Impact",
      "Data store",
      "A reply could disclose another tenant’s records.",
      "Audit returned tenant IDs and stop mismatched responses.",
    ],
    "Check the authorization decision at the data service. Filtering the model response alone cannot establish isolation.",
  ],
  [
    "Software delivery",
    "A suggested change reaches production",
    "A coding assistant can influence a release even when it has no direct access to production.",
    [
      "Input",
      "Issue tracker",
      "A proposed change includes untrusted text.",
      "Verify the request and owner.",
    ],
    [
      "Agent",
      "Coding workspace",
      "A suggestion changes a build definition.",
      "Review changes to release permissions.",
    ],
    [
      "Authority",
      "CI/CD identity",
      "An automated job can publish a release.",
      "Require independent approval and verify provenance.",
    ],
    [
      "Impact",
      "Cloud control plane",
      "A bad release could change service availability.",
      "Check deployment health and the rollback record.",
    ],
    "Separate the right to suggest changes from permission to deploy them.",
  ],
  [
    "Edge fleet",
    "A stale reading shapes a fleet decision",
    "One data-quality error can affect many endpoints when actions are automated.",
    [
      "Input",
      "Endpoint telemetry",
      "An old measurement enters the device stream.",
      "Verify device identity and freshness.",
    ],
    [
      "Agent",
      "Fleet assistant",
      "The model interprets stale data as a current fault.",
      "Check independent sensor agreement.",
    ],
    [
      "Authority",
      "Device service",
      "A proposed action reaches a fleet manager.",
      "Limit scope and require operator confirmation.",
    ],
    [
      "Impact",
      "Field endpoints",
      "Unnecessary maintenance could interrupt service.",
      "Validate a staged change and recovery plan.",
    ],
    "Check the age of the observation and the size of the affected group before authorizing a change.",
  ],
];
function pattern(i) {
  const [name, title, desc, ...steps] = patterns[i];
  const route = byId("route"),
    grid = block("route-grid");
  const takeaway = steps.pop();
  route.replaceChildren(
    span("Illustration · " + name, "eyebrow"),
    el("h2", title),
    para(desc),
    grid,
  );
  steps.forEach(([type, caption, outcome, verify], idx) => {
    const card = block("stage"),
      check = block("verify");
    check.append(el("b", "Check"), para(verify));
    card.append(
      span("0" + (idx + 1) + " / " + type, "eyebrow"),
      el("h3", caption),
      para(outcome),
      check,
    );
    grid.append(card);
  });
  route.append(el("div", takeaway, "math"));
  [...byId("patterns").children].forEach((b, j) => pressed(b, i === j));
}
patterns.forEach(([name], i) => {
  const b = el("button", name);
  b.onclick = () => pattern(i);
  byId("patterns").append(b);
});
pattern(0);
function handoff() {
  const out = byId("handoff");
  out.replaceChildren(
    span("Evidence from this report", "eyebrow"),
    el("h2", "Trace a finding"),
  );
  if (!rows.length) return out.append(para("No findings in scope."));
  const pick = el("select");
  pick.setAttribute("aria-label", "Finding to trace");
  rows.forEach((row, i) =>
    pick.add(new Option(row.id + " · " + row.title, String(i))),
  );
  pick.value = String(Math.max(0, rows.indexOf(selected)));
  const evidence = block("");
  function trace() {
    const r = rows[Number(pick.value)];
    evidence.replaceChildren();
    kv(
      evidence,
      "Deployment",
      [
        r.system.name,
        r.asset.name,
        r.asset.domain,
        label(r.asset.reach),
        label(r.asset.access),
      ].join(" · "),
    );
    kv(evidence, "Leading path", r.paths[0].description);
    kv(evidence, "Consequence", r.consequence);
    kv(evidence, "Owner", r.asset.owner);
    for (const note of r.review) evidence.append(notice(note));
    r.mitigations.forEach((id) =>
      kv(evidence, fixes.get(id).name, fixes.get(id).verify),
    );
  }
  pick.onchange = trace;
  out.append(pick, evidence);
  trace();
}
