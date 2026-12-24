const rows = data.findings;
const plans = data.plans;
const controls = new Map(data.mitigations.map((m) => [m.id, m]));
const byId = new Map(rows.map((r) => [r.id, r]));
const example = data.synthetic ? "Synthetic example" : null;
// A filter on the command line leaves findings out of this file altogether.
const missing = data.total - rows.length;
const LABELS = {
  "internet-facing": "Internet-facing",
  "internal-only": "Internal only",
  isolated: "Isolated",
  none: "No sign-in",
  authenticated: "Authenticated",
  privileged: "Privileged",
  physical: "Physical access",
};
const label = (value) => LABELS[value] || value;
const IMPACTS = { standard: "Standard", essential: "Essential", safety: "Safety" };
const fix1 = (n) => n.toFixed(1);
const span = (low, high) => (low === high ? fix1(low) : fix1(low) + "–" + fix1(high));
const weight = (n) => "×" + (n / 100).toFixed(2);
const WORDS = "No One Two Three Four Five Six Seven Eight Nine Ten".split(" ");
const word = (n) => WORDS[n] || String(n);
const low = (text) => text.toLowerCase();
const units = (n) => count(n, "unit");
const at = (n) => (n ? low(word(n)) : "zero");
const effort = (n) => word(n) + (n === 1 ? " unit" : " units");
// Keep identifiers such as R-02 on one line.
const ids = (text) =>
  text.split(/([A-Z]+-\d+)/).map((part, i) => (i % 2 ? h("span", { class: "id" }, part) : part));
const title = (...lines) =>
  h(
    "h1",
    { tabindex: "-1" },
    lines.map((t) => h("span", null, t + " ")),
  );
const say = (text) => ($("live").textContent = text);
const href = (r, path) => "#findings/" + r.id + (path ? "/" + path : "");
const state = { budget: data.budget, other: null, picks: new Map(), previews: new Map() };

// Some browsers drop table semantics when a phone lays rows out as a grid. State the roles.
function table(props, ...parts) {
  const node = h("table", { role: "table", ...props }, ...parts);
  for (const [query, role] of [
    ["thead,tbody", "rowgroup"],
    ["tr", "row"],
    ["td", "cell"],
    ["th[scope=col]", "columnheader"],
    ["th[scope=row]", "rowheader"],
  ])
    node.querySelectorAll(query).forEach((n) => n.setAttribute("role", role));
  return node;
}
const some = (items, limit = 8) =>
  items.length > limit
    ? items.slice(0, limit).join(", ") + " and " + (items.length - limit) + " more"
    : listed(items);

/* ---- The decision, in words ---- */

function openLinks(path) {
  return (path.chain || []).flatMap((s) => (s.link && s.link.state !== "supported" ? [s.link] : []));
}
// The first unanswered question, in the order a reviewer should settle them.
function nextQuestion(r, path = r.paths[0]) {
  const withdrawn = (r.advisories || []).find((a) => a.status !== "active");
  const unknown = openLinks(path)[0];
  if (r.review.length)
    return unknown?.state === "unknown"
      ? { text: unknown.question, note: dated(r.review.join("; ")) }
      : { text: dated(r.review.join("; ")) };
  if (withdrawn)
    return {
      text:
        "The issuer marks " +
        identity(withdrawn) +
        " as " +
        withdrawn.status +
        ". Does this finding still stand?",
    };
  if (unknown) return { text: unknown.question };
  if (r.known_exploited && r.intel.kev === false)
    return {
      text:
        "The assessor records a KEV listing for " +
        r.cve +
        ", but the supplied snapshot has none. Which is right?",
    };
  if (r.known_exploited)
    return {
      text:
        "This CVE is " +
        (r.intel.kev ? "listed" : "recorded by the assessor") +
        " as exploited. Is there any sign of it on this deployment?",
    };
  if (r.cve && r.intel.kev === null)
    return { text: "No KEV snapshot was supplied. Is " + r.cve + " listed as exploited?" };
  return null;
}
const planned = (r, budget = state.budget) =>
  r.mitigations.filter((id) => plans[budget].mitigations.includes(id));

const FACTORS = [
  ["Severity", (r) => r.severity, (r) => fix1(r.severity)],
  [
    "Reach",
    (r) => r.priority.factors.reach,
    (r) => label(r.asset.reach) + " " + weight(r.priority.factors.reach),
  ],
  [
    "Access",
    (r) => r.priority.factors.access,
    (r) => label(r.asset.access) + " " + weight(r.priority.factors.access),
  ],
  [
    "Impact",
    (r) => r.priority.factors.impact,
    (r) => IMPACTS[r.asset.impact] + " " + weight(r.priority.factors.impact),
  ],
];
// Compare neighbours factor by factor, so the reason for the order is a fact and not a feeling.
function versus(r) {
  const i = rows.indexOf(r);
  const other = rows[i ? i - 1 : 1];
  if (!other) return null;
  const [upper, lower] = i ? [other, r] : [r, other];
  const ahead = FACTORS.filter(([, n]) => n(upper) > n(lower)).sort(
    ([, a], [, b]) => b(upper) / b(lower) - a(upper) / a(lower),
  );
  const behind = FACTORS.filter(([, n]) => n(upper) < n(lower));
  const names = (list) => listed(list.map(([name]) => low(name)));
  const factors =
    upper.priority.band === lower.priority.band && upper.priority.points !== lower.priority.points;
  let why;
  if (upper.priority.band !== lower.priority.band)
    why = upper.priority.band + " comes before " + lower.priority.band + ".";
  else if (upper.priority.points === lower.priority.points)
    why = "The points match. Severity and then the ID settle the order.";
  else
    why =
      upper.id +
      " is ahead on " +
      names(ahead) +
      ". " +
      (behind.length ? lower.id + " is ahead on " + names(behind) + ", which is not enough." : "");
  if (upper.priority.kev_override && !lower.priority.kev_override)
    why += " The KEV listing sets its band whatever the points.";
  return {
    upper,
    lower,
    other,
    why,
    decisive: factors && ahead[0][0],
    ahead: factors && names(ahead),
    behind: names(behind),
  };
}

/* ---- The path figure. An ordered list first, a drawing second ---- */

const FIELDS = {
  description: "Path description",
  evidence: "Path evidence",
  consequence: "Stated consequence",
  reach: "Deployment reach",
  access: "Deployment access",
  rationale: "Agentic rationale",
  exploitation: "Exploit evidence",
};
function support(r, path, field) {
  const agent = path.agentic;
  const metric = agent?.evidence[field];
  if (metric)
    return {
      field: "Assessor evidence for " + field + ", rated " + agent.metrics[field],
      text: metric,
      source: agent.reference,
      unknown: agent.metrics[field] === "X" ? "Reassess by " + day(agent.reassess_by) + "." : null,
    };
  const text = {
    description: path.description,
    evidence: path.evidence,
    consequence: r.consequence,
    reach: label(r.asset.reach),
    access: label(r.asset.access),
    rationale: agent?.rationale,
    exploitation: agent && agent.exploitation.source,
  }[field];
  return { field: FIELDS[field], text, source: agent?.reference || "Path " + path.id };
}
const isLead = (r, path) => path.id === r.leading_path;
// Without declared steps, show only the relationships every assessment already states.
function steps(r, path) {
  if (path.chain) return path.chain;
  const list = [
    { id: "path", label: "Assessed path", detail: path.description },
    {
      id: "asset",
      label: r.asset.name,
      detail: label(r.asset.reach) + ", " + low(label(r.asset.access)),
      asset: r.asset.id,
      link: { verb: "affects", state: "supported", evidence: "evidence", controls: r.mitigations },
    },
  ];
  if (isLead(r, path))
    list.push({
      id: "outcome",
      label: "Stated consequence",
      detail: r.consequence,
      link: { verb: "could lead to", state: "stated", evidence: "consequence" },
    });
  return list;
}
const STATES = {
  supported: "Supported by the assessment",
  possible: "Marked possible",
  stated: "Stated, not tied to evidence",
  unknown: "Not known",
  illustration: "Illustration",
};
const HEIGHTS = [50, 24, 58, 32, 52];
function thread(list, { pick, choose, preview }) {
  const y = (i) => HEIGHTS[i] + (list.length === 2 && i ? 18 : 0);
  const items = list.map((step, i) => {
    const link = step.link;
    // Only a supported link is solid. Only an unknown one leaves a gap.
    const line = (l) => l && ({ supported: "solid", unknown: "none" }[l.state] || "dashed");
    const item = h("li", {
      class: "step",
      "data-in": line(link),
      "data-out": line(list[i + 1]?.link) || "none",
    });
    const into = h("div", { class: "into" });
    if (link) {
      const mid = (y(i - 1) + y(i)) / 2;
      item.style.setProperty("--mid", mid + "%");
      item.dataset.slope = y(i) > y(i - 1) ? "down" : "up";
      if (link.state !== "unknown")
        item.append(
          draw(
            "svg",
            { class: "strand", viewBox: "0 0 100 100", preserveAspectRatio: "none", "aria-hidden": "true" },
            draw("path", { d: `M0 ${y(i - 1)}C58 ${y(i - 1)} 42 ${y(i)} 100 ${y(i)}` }),
          ),
          h("i", { class: "tip", "aria-hidden": "true" }),
        );
      else item.append(h("i", { class: "gap", "aria-hidden": "true" }, "?"));
      item.append(into);
      const edge = h(
        choose ? "button" : "span",
        { class: "edge", onclick: choose && (() => choose({ edge: i })) },
        h("span", null, link.verb),
        link.state === "supported"
          ? h("span", { class: "sr" }, ", supported,")
          : link.state === "illustration"
            ? null
            : h(
                "small",
                null,
                { possible: "possible", stated: "as stated", unknown: "not known" }[link.state],
              ),
      );
      if (choose) pressed(edge, pick?.edge === i);
      into.append(edge);
      if (preview && link.controls?.includes(preview.id))
        into.append(
          h("i", { class: "cut", "aria-hidden": "true" }),
          h(
            "p",
            { class: "callout" + (i === list.length - 1 ? " last" : "") },
            h("small", null, preview.id + " · Proposed" + (preview.placed ? "" : ", place not recorded")),
            preview.name,
          ),
        );
    }
    const node = h(
      choose ? "button" : "div",
      { class: "knot" + (step.asset ? " assessed" : ""), onclick: choose && (() => choose({ node: i })) },
      h("i", { "aria-hidden": "true" }, String(i + 1)),
      h(
        "span",
        { class: "words" },
        h("b", null, step.label),
        step.asset && h("span", { class: "sr" }, ", assessed deployment, "),
        step.detail && h("small", null, step.detail),
      ),
    );
    if (choose) pressed(node, pick?.node === i);
    item.style.setProperty("--y", y(i) + "%");
    item.append(node);
    return item;
  });
  const figure = h("ol", { class: "thread" }, items);
  figure.style.setProperty("--n", list.length);
  return figure;
}
// The drawing needs every label clear of the others. Try it with each control that could be
// previewed, so that a preview never changes the layout. Otherwise keep the list.
function fits(drawing, list, previews) {
  if (list.length > HEIGHTS.length || !drawing.clientWidth) return false;
  const lines = (node) => {
    const range = document.createRange();
    range.selectNodeContents(node);
    return range.getBoundingClientRect();
  };
  return [null, ...previews].every((preview) => {
    const trial = thread(list, { preview });
    trial.classList.add("wide");
    drawing.replaceChildren(trial);
    if (getComputedStyle(trial).display !== "grid") return false;
    const edge = drawing.getBoundingClientRect();
    const boxes = [...trial.querySelectorAll(".words > :not(.sr), .edge > :not(.sr), .callout")].map(
      (node) => [node.parentNode, lines(node)],
    );
    return boxes.every(
      ([owner, a], i) =>
        a.bottom <= edge.bottom + 1 &&
        a.left >= edge.left - 12 &&
        a.right <= edge.right + 12 &&
        boxes
          .slice(i + 1)
          .every(
            ([other, b]) =>
              other === owner ||
              Math.min(a.right, b.right) - Math.max(a.left, b.left) < 2 ||
              Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) < 2,
          ),
    );
  });
}

/* ---- Findings ---- */

const filters = {};
function buildFindings() {
  const choose = (name, all, values, text = (v) => v) => {
    filters[name] = h("select", { "aria-label": name, onchange: refresh }, h("option", { value: "" }, all));
    filters[name].append(...values.map((v) => h("option", { value: v }, text(v))));
    return filters[name];
  };
  filters.Search = h("input", {
    type: "search",
    id: "search",
    "aria-label": "Search findings",
    placeholder: "Asset, CVE or owner",
    oninput: refresh,
  });
  // One row where there is space for it. A phone gets a disclosure instead.
  const roomy = matchMedia("(min-width:48rem)");
  roomy.onchange = () => (box.open = roomy.matches);
  const box = h(
    "details",
    { class: "filterbox", open: roomy.matches },
    h("summary", null, "Filter this list"),
    h(
      "div",
      { class: "filters" },
      filters.Search,
      choose("Domain", "All domains", ["IT", "OT", "IoT"]),
      choose("Reach", "All reach", Object.keys(data.policy.reach), label),
      choose("Access", "All access", Object.keys(data.policy.access), label),
      choose("Priority", "All bands", ["P0", "P1", "P2", "P3"]),
      choose("Evidence", "All evidence", [
        "Agentic",
        "KEV",
        "Open question",
        "Linked advisory",
        "Safety impact",
      ]),
      h("button", { id: "reset", onclick: reset }, "Reset"),
    ),
  );
  $("view-findings").append(
    h("div", { id: "headline" }),
    h(
      "div",
      { id: "warnings" },
      data.warnings.map((w) => h("p", { class: "note" }, w)),
    ),
    box,
    h(
      "p",
      { class: "scope" },
      h("span", { id: "count", role: "status" }),
      " ",
      h("span", { id: "filter-scope" }),
    ),
    h(
      "table",
      { class: "queue", role: "table" },
      h(
        "thead",
        { role: "rowgroup" },
        h(
          "tr",
          { role: "row" },
          ["Band", "Finding", "Next question", "CVSS", "AIVSS", "Points", ""].map((t, i) =>
            h("th", { scope: "col", role: "columnheader", id: i === 6 ? "plan-column" : null }, t),
          ),
        ),
      ),
      h("tbody", { id: "rows", role: "rowgroup" }),
    ),
    h("p", { id: "empty", class: "empty", hidden: true }),
  );
}
// Both lines follow the window chosen on the Plan view.
function headline() {
  const p0 = rows.filter((r) => r.priority.band === "P0");
  const covered = plans[state.budget].p0_covered;
  const lead = rows.length && versus(rows[0]);
  const lines = !rows.length
    ? ["No findings in this file."]
    : !p0.length
      ? [missing ? "No P0 findings in this scope." : "No P0 findings in this assessment."]
      : [
          word(p0.length) +
            " P0 " +
            (p0.length === 1 ? "finding" : "findings") +
            (missing ? " in this scope." : "."),
          !state.budget
            ? "With no effort, none is covered."
            : effort(state.budget) +
              " would cover " +
              (!covered
                ? "none"
                : covered < p0.length
                  ? low(word(covered))
                  : p0.length === 1
                    ? "it"
                    : p0.length === 2
                      ? "both"
                      : "them all") +
              ".",
        ];
  const summary = !rows.length
    ? missing
      ? "The filter left out all " + data.total + ". That says nothing about them."
      : "That says nothing about systems nobody assessed."
    : rows[0].id +
      (lead ? " leads at " : " is the only finding in scope, at ") +
      fix1(rows[0].priority.points) +
      " local points. " +
      (!lead
        ? ""
        : lead.ahead
          ? "It is ahead of " +
            lead.lower.id +
            " on " +
            lead.ahead +
            (lead.behind ? " and behind on " + lead.behind : "") +
            "."
          : lead.why);
  fill($("headline"), title(...lines), h("p", { class: "lede" }, ids(summary)));
  $("plan-column").textContent = "In " + state.budget + "-unit plan";
}
function queueRow(r) {
  const top = r.paths[0];
  const ai = top.aivss;
  const ask = nextQuestion(r);
  const tags = [
    r.known_exploited && (r.intel.kev ? "KEV" : "KEV, attested"),
    r.review.length && "Evidence gap",
    r.advisories?.length && count(r.advisories.length, "advisory", "advisories"),
  ].filter(Boolean);
  const cell = (name, ...content) => h("td", { role: "cell", class: name }, ...content);
  return h(
    "tr",
    { role: "row", class: r.priority.band === "P0" ? "urgent" : null },
    cell("band", h("span", null, r.priority.band)),
    h(
      "th",
      { scope: "row", role: "rowheader" },
      h("a", { href: href(r) }, r.title),
      h("small", null, [r.id, r.asset.name, r.asset.owner, r.asset.domain].join(" · ")),
      tags.length ? h("small", { class: "tags" }, tags.join(" · ")) : null,
    ),
    cell("ask", ask ? ask.text : h("span", { class: "none" }, "None recorded")),
    cell("num cvss", fix1(top.cvss.score)),
    cell("num ai", ai ? span(ai.aivss_min, ai.aivss_max) : "–"),
    cell("num points", fix1(r.priority.points)),
    cell(
      "in",
      h("span", { class: "label" }, state.budget + "-unit plan: "),
      planned(r).join(", ") || h("span", { class: "none" }, "Outside"),
    ),
  );
}
function shown() {
  const value = (name) => filters[name].value;
  const query = low(value("Search").trim());
  return rows.filter((r) => {
    const a = r.asset;
    const evidence = {
      Agentic: r.paths[0].aivss,
      KEV: r.known_exploited,
      "Open question": nextQuestion(r),
      "Linked advisory": r.advisories?.length,
      "Safety impact": a.impact === "safety",
    };
    return (
      (!value("Domain") || value("Domain") === a.domain) &&
      (!value("Reach") || value("Reach") === a.reach) &&
      (!value("Access") || value("Access") === a.access) &&
      (!value("Priority") || value("Priority") === r.priority.band) &&
      (!value("Evidence") || evidence[value("Evidence")]) &&
      low([r.id, r.title, r.cve, a.name, a.owner, a.id, r.category, r.system.name].join(" ")).includes(query)
    );
  });
}
function refresh() {
  const list = shown();
  fill($("rows"), ...list.map(queueRow));
  $("count").textContent = "Showing " + list.length + " of " + count(rows.length, "finding") + ".";
  $("filter-scope").textContent =
    list.length === rows.length
      ? "Filters change this list only, never the plan or the export."
      : "The plan and the export still use all " + rows.length + ".";
  $("empty").hidden = Boolean(list.length);
  $("empty").textContent = rows.length
    ? "No finding matches these filters. Reset them to see all " + rows.length + "."
    : "No findings in this report.";
}
function reset() {
  for (const input of Object.values(filters)) input.value = "";
  refresh();
  filters.Search.focus();
}

/* ---- One finding ---- */

let watcher;
function buildFinding(r, path) {
  const lead = isLead(r, path);
  const list = steps(r, path);
  const key = r.id + "/" + path.id;
  if (!state.previews.has(r.id)) state.previews.set(r.id, planned(r)[0] || null);
  const cutAt = () => list.findIndex((s) => s.link?.controls?.includes(state.previews.get(r.id)));
  if (!state.picks.has(key)) {
    const at = cutAt();
    const last = list.findLastIndex((s) => s.link?.state === "supported");
    state.picks.set(key, { edge: at > 0 ? at : last > 0 ? last : 1 });
  }
  const drawing = h("div", { class: "drawing" });
  const reading = h("div", { class: "reading", "aria-live": "polite" });
  const caption = h("p", { class: "caption" });
  const proposals = h("div", { class: "proposals" });

  const placed = (id) => controls.has(id) && { ...controls.get(id), placed: Boolean(path.chain) };
  let wide = false;
  let width = 0;
  let spoken = null;
  function paint(first) {
    const preview = placed(state.previews.get(r.id));
    const pick = state.picks.get(key);
    const figure = thread(list, {
      pick,
      preview,
      choose(choice) {
        state.picks.set(key, choice);
        paint();
        const at = choice.edge ?? choice.node;
        drawing
          .querySelectorAll("li")
          [at].querySelector(choice.edge ? ".edge" : ".knot")
          .focus();
      },
    });
    figure.classList.toggle("wide", wide);
    if (first) {
      figure.classList.add("fresh");
      setTimeout(() => figure.classList.remove("fresh"), 600);
    }
    fill(drawing, figure);
    // It is a live region. Speak only when the selection changes, not on every preview.
    if (spoken !== pick) fill(reading, read(r, path, list, pick));
    spoken = pick;
    const at = cutAt();
    caption.textContent =
      (path.chain ? "Steps declared by the assessor." : "Drawn from the fields every assessment has.") +
      " This is not a network map." +
      (preview
        ? at > 0
          ? path.chain
            ? ""
            : " " + preview.id + " is listed against the whole finding, so its mark is not a location."
          : " " + preview.id + " is listed against this finding, but not against a step on this path."
        : "");
    fill(proposals, propose(r, paint));
  }
  const measure = (first) => {
    width = drawing.clientWidth;
    wide = fits(drawing, list, r.mitigations.map(placed));
    paint(first);
  };
  paint(true);
  // Runs before the first paint, then whenever the column changes width.
  watcher?.disconnect();
  watcher = new ResizeObserver(() => drawing.clientWidth !== width && measure(!width));
  watcher.observe(drawing);
  document.fonts.ready.then(
    () => width && drawing.isConnected && !drawing.contains(document.activeElement) && measure(),
  );

  const compare = versus(r);
  const ai = path.aivss;
  const next = rows[rows.indexOf(r) + 1];
  const ask = nextQuestion(r, path);
  const chooser =
    r.paths.length > 1 &&
    h(
      "select",
      {
        id: "path",
        "aria-label": "Assessed path",
        onchange: (e) => {
          state.keep = "path";
          location.hash = href(r, e.target.value);
        },
      },
      r.paths.map((p) =>
        h("option", { value: p.id, selected: p === path }, p.id + (isLead(r, p) ? " (leading)" : "")),
      ),
    );
  fill(
    $("view-finding"),
    h(
      "p",
      { class: "crumbs" },
      h("a", { href: "#findings", class: "back" }, arrow(true), "Findings"),
      h("i", { "aria-hidden": "true" }),
      h("span", null, r.id + " / " + r.asset.domain),
      example && h("b", null, example),
    ),
    h(
      "div",
      { class: "decision" },
      h(
        "div",
        null,
        h(
          "h1",
          { tabindex: "-1", class: r.title.length > 48 ? "long" : null },
          r.title,
          h("span", { class: "stop", "aria-hidden": "true" }, "."),
        ),
        h(
          "p",
          { class: "facts" },
          [r.asset.name, r.asset.owner, label(r.asset.reach) + ", " + low(label(r.asset.access))].join(" · "),
        ),
      ),
      h(
        "p",
        { class: "score" },
        h("span", null, r.priority.band),
        h("strong", null, fix1(r.priority.points)),
        h("small", null, "Local priority points"),
      ),
    ),
    h(
      "div",
      { class: "split finding" },
      h(
        "section",
        { class: "major" },
        h("div", { class: "between" }, h("h2", null, "Exposure path"), chooser),
        h("p", { class: "outcome" }, lead ? r.consequence : path.description),
        drawing,
        h(
          "ul",
          { class: "legend" },
          h("li", { class: "supported" }, "Supported" + (data.synthetic ? " (synthetic)" : "")),
          list.some((s) => ["possible", "stated"].includes(s.link?.state)) &&
            h("li", { class: "possible" }, path.chain ? "Possible" : "Stated only"),
          list.some((s) => s.link?.state === "unknown") && h("li", { class: "unknown" }, "Not known"),
          h("li", { class: "assessed" }, "Assessed deployment"),
          h("li", { class: "proposed" }, "Proposed control"),
        ),
        caption,
        reading,
        ask &&
          h(
            "div",
            { class: "question" },
            h("p", { class: "eyebrow" }, "Next question"),
            h("p", { class: "strong" }, ask.text),
            ask.note && h("p", { class: "muted" }, "Open since the assessment: " + ask.note + "."),
          ),
      ),
      h(
        "section",
        { class: "minor" },
        h("h2", null, "Why " + r.priority.band + "?"),
        h("p", null, reason(r, path)),
        !lead &&
          h(
            "p",
            { class: "aside" },
            "The " +
              r.leading_path +
              " path sets this finding’s priority. This path alone would give " +
              fix1(points(r, path.severity)) +
              " points.",
          ),
        h(
          "dl",
          { class: "values" },
          h("div", null, h("dt", null, path.cvss.nomenclature), h("dd", null, fix1(path.cvss.score))),
          ai &&
            h(
              "div",
              null,
              h(
                "dt",
                null,
                "OWASP AIVSS",
                ai.evidence_incomplete && h("small", null, "Upper bound used for triage"),
              ),
              h("dd", null, span(ai.aivss_min, ai.aivss_max)),
            ),
          h(
            "div",
            null,
            h("dt", null, "Local priority" + (lead ? "" : " of the finding")),
            h("dd", null, fix1(r.priority.points)),
          ),
        ),
        r.priority.kev_override &&
          h(
            "p",
            { class: "aside" },
            "A KEV listing sets P0 whatever the points." +
              (r.priority.points >= 90 ? " This finding also passes the 90-point line." : ""),
          ),
        calculation(r),
        compare && comparison(r, compare),
        proposals,
      ),
      evidence(r, path),
    ),
    records(r, path),
    next &&
      h(
        "p",
        { class: "onward" },
        h("span", null, "Next finding"),
        h("a", { href: href(next), class: "go" }, next.id + " " + next.title, arrow()),
      ),
  );
}
// The same integer arithmetic as the engine.
function points(r, severity) {
  const f = r.priority.factors;
  return Math.floor((Math.round(severity * 10) * 10 * f.reach * f.access * f.impact + 500000) / 1000000) / 10;
}
function reason(r, path) {
  if (!path.agentic) return path.description + " Relay scores this path with CVSS alone.";
  const { CP, LC } = path.agentic.evidence;
  const known = path.agentic.metrics;
  return (
    [known.LC !== "X" && known.LC !== "N" && LC, known.CP !== "X" && known.CP !== "N" && CP]
      .filter(Boolean)
      .join(" ") || path.aivss.rationale
  );
}
// What one node or link rests on.
function read(r, path, list, pick) {
  if (pick.edge) {
    const from = list[pick.edge - 1];
    const step = list[pick.edge];
    const link = step.link;
    const basis = support(r, path, link.evidence);
    return [
      h("p", { class: "eyebrow" }, STATES[link.state]),
      h(
        "h3",
        null,
        link.state === "unknown"
          ? "Is there a link from " + low(from.label) + " to " + low(step.label) + "?"
          : from.label +
              " " +
              link.verb +
              " " +
              low(step.label) +
              (["possible", "stated"].includes(link.state) ? "?" : "."),
      ),
      h("p", null, basis.text),
      pairs(
        ["Field", basis.field],
        ["Source", basis.source],
        [
          "Uncertainty",
          link.state === "supported"
            ? "Recorded by the assessor. Relay has not verified it." +
              (data.synthetic ? " The example is synthetic." : "")
            : link.state === "possible"
              ? "The assessor marked this as possible. It is not recorded as happening."
              : link.state === "stated"
                ? "The assessor states this outcome without tying it to evidence. The path evidence says what was shown."
                : "The evidence is missing, so no link is drawn. " + (basis.unknown || ""),
        ],
        ["Tested in", link.state === "supported" && r.asset.runtime?.deployment_config],
        ["Settle it", link.question],
      ),
    ];
  }
  const step = list[pick.node];
  const asset = step.asset && rows.map((x) => x.asset).find((a) => a.id === step.asset);
  return [
    h("p", { class: "eyebrow" }, "Step " + (pick.node + 1) + " of " + list.length),
    h("h3", null, step.label),
    step.detail && h("p", null, step.detail),
    step.asset
      ? pairs(
          ["Deployment", asset ? asset.name + ", version " + asset.version : step.asset],
          ["Owner", asset?.owner],
          ["Exposure", asset && label(asset.reach) + ", " + low(label(asset.access))],
        )
      : h("p", { class: "muted" }, "Named by the assessor. It is not an assessed deployment in this file."),
  ].filter(Boolean);
}
function calculation(r) {
  const f = r.priority.factors;
  const reach = h(
    "select",
    { "aria-label": "Reach to try" },
    Object.keys(data.policy.reach).map((v) => h("option", { value: v }, label(v))),
  );
  const access = h(
    "select",
    { "aria-label": "Access to try" },
    Object.keys(data.policy.access).map((v) => h("option", { value: v }, label(v))),
  );
  const result = h("output", { class: "formula" });
  reach.value = r.asset.reach;
  access.value = r.asset.access;
  const work = () => {
    const s = r.scenarios.find((x) => x.reach === reach.value && x.access === access.value);
    const change = s.points - r.priority.points;
    result.textContent =
      s.band +
      " at " +
      fix1(s.points) +
      " points" +
      (Math.abs(change) < 0.05
        ? ", as assessed"
        : ", " + (change > 0 ? "up " : "down ") + fix1(Math.abs(change)));
  };
  reach.onchange = access.onchange = work;
  work();
  return h(
    "details",
    { class: "more" },
    h("summary", null, "Inspect the calculation"),
    h(
      "p",
      { class: "formula" },
      `${fix1(r.severity)} × 10 × ${[f.reach, f.access, f.impact].map((n) => (n / 100).toFixed(2)).join(" × ")} = ${fix1(r.priority.points)}`,
    ),
    h(
      "p",
      { class: "muted" },
      "Severity × 10, then the policy weights for reach, access and impact. P0 starts at 90, P1 at 70 and P2 at 40." +
        (r.priority.kev_override ? " A KEV listing sets P0 whatever the points." : ""),
    ),
    h("h3", null, "What if access changes?"),
    h("div", { class: "try" }, reach, access),
    result,
    h(
      "p",
      { class: "muted" },
      "This changes policy weights only. Reassess the severity after a real change.",
    ),
  );
}
function comparison(r, { upper, lower, other, why, decisive }) {
  return h(
    "div",
    { class: "against" },
    h("h3", null, r === upper ? "Why above " + other.id + "?" : "Why below " + other.id + "?"),
    h("p", null, ids(why)),
    table(
      null,
      h(
        "thead",
        null,
        h(
          "tr",
          null,
          h("th", { scope: "col" }, h("span", { class: "sr" }, "Factor")),
          [upper, lower].map((x) =>
            h("th", { scope: "col" }, x === r ? x.id : h("a", { href: href(x) }, x.id)),
          ),
        ),
      ),
      h(
        "tbody",
        null,
        FACTORS.map(([name, , text]) =>
          h(
            "tr",
            { class: name === decisive ? "decisive" : null },
            h("th", { scope: "row" }, name),
            h("td", null, text(upper)),
            h("td", null, text(lower)),
          ),
        ),
        h(
          "tr",
          null,
          h("th", { scope: "row" }, "Points"),
          h("td", null, fix1(upper.priority.points)),
          h("td", null, fix1(lower.priority.points)),
        ),
      ),
    ),
  );
}
function propose(r, paint) {
  const active = state.previews.get(r.id);
  const inPlan = planned(r);
  const toggle = (id) => {
    const adding = state.previews.get(r.id) !== id;
    state.previews.set(r.id, adding ? id : null);
    paint();
    $("control-" + id)?.focus();
    say(
      adding
        ? id + " previewed on the path. Evidence, scores and plan are unchanged."
        : "Preview removed. This is the original assessment.",
    );
  };
  return [
    h(
      "p",
      { class: "eyebrow" },
      r.mitigations.length > 1 ? "Proposed controls, alternatives" : "Proposed control",
    ),
    ...[...inPlan, ...r.mitigations.filter((id) => !inPlan.includes(id))].map((id) => {
      const m = controls.get(id);
      const on = id === active;
      const button = h(
        "button",
        { id: "control-" + id, onclick: () => toggle(id) },
        on ? "Remove preview" : "Preview on the path",
      );
      return h(
        "div",
        { class: "control" + (on ? " on" : "") },
        h(
          "div",
          { class: "between" },
          h("h3", null, m.name),
          h("span", { class: "mono" }, id + " · " + units(m.effort)),
        ),
        h("p", null, m.action),
        pairs(
          ["Verify", m.verify],
          [
            "Plan",
            inPlan.includes(id)
              ? "In the " + state.budget + "-unit plan"
              : "Not in the " + state.budget + "-unit plan",
          ],
        ),
        button,
      );
    }),
    h(
      "p",
      { class: "muted" },
      "The assessor lists each one against the whole finding. That holds only if its check passes. " +
        r.asset.owner +
        " owns the deployment.",
    ),
    h("p", null, h("a", { class: "go", href: "#plan" }, "See the " + state.budget + "-unit plan", arrow())),
  ];
}
const differ = (notices) => new Set(notices.flatMap((n) => n.cvss.map((c) => c.score))).size > 1;
function evidence(r, path) {
  const { kev, epss } = data.feeds;
  const agent = path.agentic;
  const notices = r.advisories || [];
  const shownNotices = notices.slice(0, 25);
  const assessed = day(data.assessed_at) + " by " + data.assessor;
  const exploits =
    r.known_exploited && r.intel.kev !== true
      ? "KEV listing attested by the assessor, " + day(r.kev_date) + "."
      : agent
        ? agent.exploitation.source + " Checked " + day(agent.exploitation.checked_on) + "."
        : "No local evidence of exploitation recorded.";
  const gaps = Object.entries(agent?.metrics || {})
    .filter(([, v]) => v === "X")
    .map(([k]) => [k + " unknown", agent.evidence[k] + " Reassess by " + day(agent.reassess_by) + "."]);
  const per = (text) =>
    shownNotices.length
      ? shownNotices.map((n) =>
          h("span", { class: n.status === "active" ? null : "none" }, identity(n) + ": " + text(n)),
        )
      : "No record supplied.";
  const known = [
    r.intel.kev === null
      ? "KEV unknown, no snapshot supplied."
      : r.intel.kev
        ? "KEV listed " + day(r.intel.kev_added) + ", snapshot of " + day(kev.date) + "."
        : "Not in the KEV snapshot of " + day(kev.date) + ". That does not show it is safe.",
    r.intel.epss === null
      ? "EPSS unknown, " + (epss ? "no forecast in the snapshot." : "no snapshot supplied.")
      : "EPSS " + probability(r.intel.epss) + " on " + day(epss.date) + ". Context only.",
  ].map((t) => h("span", null, t));
  const row = (name, theirs, ours) =>
    h("tr", null, h("th", { scope: "row" }, name), h("td", null, theirs), h("td", null, ours));
  return h(
    "section",
    { class: "sides" },
    h("h2", null, "Publisher claims and local evidence"),
    r.cve
      ? table(
          { class: "claims" },
          h(
            "thead",
            null,
            h(
              "tr",
              null,
              h("td", null),
              h("th", { scope: "col" }, "Publishers"),
              h("th", { scope: "col" }, "This assessment"),
            ),
          ),
          h(
            "tbody",
            null,
            row(
              "Summary",
              per((n) => n.title),
              path.evidence,
            ),
            row("Exploitation", known, exploits),
            row(
              "Product",
              per((n) => n.products.join(", ") || "none given"),
              r.asset.name + ", version " + r.asset.version,
            ),
            row(
              "Severity",
              per((n) => n.cvss.map((c) => fix1(c.score)).join(", ") || "not rated"),
              fix1(r.severity),
            ),
            row("Status", per(status), "Assessed " + assessed),
          ),
        )
      : [
          h(
            "p",
            null,
            "No CVE is recorded, so no publisher record can link to this finding. It rests on local evidence.",
          ),
          pairs(
            ["Deployment", r.asset.name + ", version " + r.asset.version],
            ["Assessed", assessed],
            ["Exploitation", exploits],
          ),
        ],
    gaps.length > 0 && pairs(...gaps),
    notices.length > 0 && [
      h(
        "p",
        { class: "muted" },
        "Linked by " +
          r.cve +
          " alone. " +
          (differ(notices) ? "Their ratings differ. " : "") +
          "Issuer ratings never replace the assessed score. Check each product scope against your version.",
      ),
      h(
        "details",
        { class: "more" },
        h("summary", null, count(notices.length, "linked record") + " in full"),
        shownNotices.map(claim),
        notices.length > 25 && h("p", { class: "muted" }, notices.length - 25 + " more in the JSON export."),
      ),
    ],
  );
}
function records(r, selected) {
  return h(
    "div",
    { class: "records" },
    r.paths.map((path) => {
      const ai = path.aivss;
      const agent = path.agentic;
      return h(
        "details",
        { class: "more" },
        h(
          "summary",
          null,
          "Vectors and ratings, " +
            path.id +
            (isLead(r, path) ? " (leading path)" : "") +
            (path === selected ? "" : ", not shown above"),
        ),
        h("code", null, path.cvss.vector),
        pairs(
          ["CVSS-B", fix1(path.cvss.base)],
          [
            path.cvss.nomenclature === "CVSS-B" ? null : path.cvss.nomenclature,
            path.cvss.nomenclature !== "CVSS-B" && fix1(path.cvss.score),
          ],
        ),
        ai && [
          h("code", null, ai.vector),
          pairs(
            [
              "AIVSS",
              span(ai.aivss_min, ai.aivss_max) +
                ", class " +
                ai.effect_class +
                (ai.class_min === ai.class_max
                  ? ""
                  : " (possible " + ai.class_min + " to " + ai.class_max + ")") +
                ", U " +
                (ai.u_min === ai.u_max ? ai.u_min : ai.u_min + "–" + ai.u_max),
            ],
            ["Class", ai.rationale],
            [
              "Next band",
              ai.boundary_adjacent_aivss !== null &&
                "A CVSS score up to 0.2 away would give " + fix1(ai.boundary_adjacent_aivss) + ".",
            ],
            ...Object.entries(ai.metrics).map(([k, v]) => [k + " " + v, agent.evidence[k]]),
            ["Agentic scope", agent.rationale],
            ["Reward tests", agent.rh_evidence && Object.values(agent.rh_evidence).join(", ")],
          ),
        ],
      );
    }),
    h(
      "details",
      { class: "more" },
      h("summary", null, "Deployment, " + r.asset.name),
      h("p", null, r.system.name + ". " + r.system.purpose),
      pairs(
        ["Asset", r.asset.id + ", " + r.asset.kind + ", version " + r.asset.version],
        ["Impact", r.asset.impact],
        ...Object.entries(r.asset.runtime || {}).map(([k, v]) => [k.replaceAll("_", " "), v]),
      ),
    ),
  );
}

/* ---- Plan ---- */

const covers = (budget, r) => plans[budget].covered.includes(r.id);
function defaultOther() {
  // The largest smaller window in which the first finding drops out.
  for (let b = state.budget - 1; rows.length && b >= 0; b--)
    if (!covers(b, rows[0]) && covers(state.budget, rows[0])) return b;
  return Math.max(0, state.budget - 1);
}
function buildPlan() {
  const slider = (name, key, text) => {
    const output = h("output", null);
    const input = h("input", { type: "range", min: 0, max: plans.length - 1, step: 1, id: key });
    input.value = state[key];
    input.oninput = () => {
      state[key] = Number(input.value);
      history.replaceState(null, "", "#plan/" + state.budget + "/" + state.other);
      showPlan();
    };
    return h("div", { class: "dial " + key }, h("span", null, h("label", { for: key }, text), output), input);
  };
  fill(
    $("view-plan"),
    h("h1", { tabindex: "-1" }, h("span", { id: "plan-title" }), h("span", { id: "plan-change" })),
    h(
      "div",
      { class: "split" },
      h("section", { class: "major" }, h("h2", null, "Coverage by window size"), h("div", { id: "weave" })),
      h(
        "section",
        { class: "minor" },
        h("h2", null, "Compare two windows"),
        slider("Plan", "budget", "Planned effort"),
        slider("Compare", "other", "Compared with"),
        h(
          "p",
          { class: "muted" },
          "Relay covers as many P0 findings as it can, then the most points, then the most findings, for the least effort. It always uses all " +
            count(rows.length, "finding") +
            " in this file.",
        ),
        h(
          "p",
          { class: "aside" },
          "Coverage is a planning assumption. It holds only if a control works as described and its check passes. Site owners approve every change.",
        ),
      ),
    ),
    h("div", { id: "changes" }),
    h("div", { id: "work", "aria-live": "off" }),
  );
  showPlan();
}
function weave() {
  const top = rows.slice(0, 12);
  const last = plans.length;
  const place = (b) => ((b + 0.5) / last) * 100 + "%";
  const longest = Math.max(0, ...top.map((r) => r.id.length));
  const spans = (r) => {
    const list = [];
    for (let b = 0; b < last; b++) {
      if (!covers(b, r)) continue;
      const start = b;
      while (b + 1 < last && covers(b + 1, r)) b++;
      list.push([start, b]);
    }
    return list;
  };
  const lines = top.map((r) =>
    h(
      "div",
      { class: "weft" + (covers(state.budget, r) !== covers(state.other, r) ? " changed" : "") },
      h("span", { class: "key" }, h("span", { class: "mono" }, r.id), h("span", { class: "name" }, r.title)),
      h(
        "span",
        { class: "run" },
        draw(
          "svg",
          { viewBox: `0 0 ${last} 1`, preserveAspectRatio: "none" },
          draw("path", { class: "rest", d: `M0 .5H${last}` }),
          draw("path", {
            d:
              spans(r)
                .map(([from, to]) => `M${from + 0.08} .5H${to + 0.92}`)
                .join("") || "M0 0",
          }),
        ),
      ),
    ),
  );
  const rule = (b, name) => {
    const line = h("i", { class: "rule " + name });
    line.style.left = place(b);
    return line;
  };
  const figure = h(
    "div",
    { class: "weave" + (longest > 6 ? " long" : ""), "aria-hidden": "true" },
    lines,
    h("div", { class: "rules" }, rule(state.other, "other"), rule(state.budget, "budget")),
    h(
      "div",
      { class: "axis" },
      plans
        .filter((p) => p.budget % 5 === 0 || p.budget === state.budget || p.budget === state.other)
        .map((p) => {
          const tick = h(
            "span",
            { class: p.budget === state.budget ? "budget" : p.budget === state.other ? "other" : null },
            String(p.budget),
          );
          tick.style.left = place(p.budget);
          return tick;
        }),
    ),
  );
  figure.style.setProperty("--id", Math.min(longest, 16) + 1 + "ch");
  const near = (a, b) => a !== b && Math.abs(a - b) < 2;
  for (const tick of figure.querySelectorAll(".axis span:not([class])"))
    if (near(Number(tick.textContent), state.budget) || near(Number(tick.textContent), state.other))
      tick.classList.add("tight");
  return h(
    "div",
    null,
    figure,
    h(
      "ul",
      { class: "sr", "aria-label": "Units of effort at which each finding would be covered" },
      top.map((r) =>
        h(
          "li",
          null,
          r.id +
            " " +
            r.title +
            ": " +
            (listed(spans(r).map(([from, to]) => (from === to ? String(from) : from + " to " + to))) ||
              "never"),
        ),
      ),
    ),
    h(
      "p",
      { class: "caption" },
      "Units of effort. A line is unbroken where that plan would cover the finding." +
        (rows.length > 12 ? " The first 12 of " + rows.length + " are drawn." : ""),
    ),
  );
}
// Why a finding falls out of the smaller window. Costs are facts. The choice follows the stated order.
function whyOut(r, budget) {
  const options = r.mitigations.map((id) => controls.get(id));
  const either = (list) => list.map((m) => m.id + " (" + units(m.effort) + ")").join(" or ");
  const fit = options.filter((m) => m.effort <= budget);
  return fit.length
    ? either(fit) + " would fit alone. This plan uses " + listed(plans[budget].mitigations) + " instead."
    : "Needs " + either(options) + ".";
}
function showPlan() {
  const a = state.budget;
  const b = state.other;
  const [mine, theirs] = [plans[a], plans[b]];
  for (const [key, value] of [
    ["budget", a],
    ["other", b],
  ]) {
    $(key).setAttribute("aria-valuetext", units(value));
    $(key).parentNode.querySelector("output").textContent = units(value);
  }
  const p0 = rows.filter((r) => r.priority.band === "P0");
  const changed = rows.filter((r) => covers(a, r) !== covers(b, r));
  const urgent = changed.filter((r) => r.priority.band === "P0");
  const named = (urgent.length ? urgent : changed).filter(
    (r) => covers(a, r) === covers(a, (urgent.length ? urgent : changed)[0]),
  );
  const verb = (covers(a, named[0] || rows[0] || {}) ? "lose" : "gain") + (named.length === 1 ? "s" : "");
  $("plan-title").textContent = !rows.length
    ? "There is nothing to plan. "
    : !a
      ? "Without effort, nothing is covered. "
      : effort(a) +
        " would cover " +
        (p0.length
          ? mine.p0_covered === p0.length
            ? p0.length === 1
              ? "the only P0 finding."
              : p0.length === 2
                ? "both P0 findings."
                : "all " + low(word(p0.length)) + " P0 findings."
            : (mine.p0_covered ? low(word(mine.p0_covered)) + " of " : "none of ") +
              low(word(p0.length)) +
              " P0 findings."
          : mine.covered.length + " of " + count(rows.length, "finding") + ".") +
        " ";
  $("plan-change").textContent = !rows.length
    ? ""
    : a === b
      ? "Move a slider to compare."
      : changed.length
        ? "At " +
          at(b) +
          ", " +
          listed(named.slice(0, 4).map((r) => r.id)) +
          (named.length > 4 ? " and others" : "") +
          " " +
          verb +
          " coverage."
        : "At " + at(b) + ", the same findings are covered.";
  fill($("weave"), weave());

  const relevant = rows.filter((r) => covers(a, r) || covers(b, r) || r.priority.band === "P0");
  const others = rows.filter((r) => !relevant.includes(r));
  const cell = (r, budget) => {
    const by = planned(r, budget);
    return by.length ? listed(by) : ["Not covered", h("small", null, whyOut(r, budget))];
  };
  const total = (p) =>
    h(
      "small",
      null,
      p.spent + " used, " + count(p.covered.length, "finding") + ", " + fix1(p.points) + " points",
    );
  fill(
    $("changes"),
    h(
      "section",
      { class: "major" },
      h("h2", null, "What changes"),
      table(
        { class: "changes" },
        h(
          "thead",
          null,
          h(
            "tr",
            null,
            ["Finding", "Owner", ["At " + units(a), total(mine)], ["At " + units(b), total(theirs)]].map(
              (t) => h("th", { scope: "col" }, t),
            ),
          ),
        ),
        h(
          "tbody",
          null,
          relevant.map((r) =>
            h(
              "tr",
              { class: changed.includes(r) ? "changed" : null },
              h(
                "th",
                { scope: "row" },
                h("a", { href: href(r) }, r.title),
                h(
                  "small",
                  null,
                  r.priority.band + " · " + r.id + " · " + fix1(r.priority.points) + " points",
                ),
              ),
              h("td", null, r.asset.owner),
              h("td", { "data-at": "At " + units(a) }, cell(r, a)),
              h("td", { "data-at": "At " + units(b) }, cell(r, b)),
            ),
          ),
          !relevant.length && h("tr", null, h("td", { colspan: 4 }, "Neither window covers a finding.")),
        ),
      ),
    ),
  );
  const why = (m, plan, hits) => {
    const total = fix1(hits.reduce((n, r) => n + r.priority.points, 0));
    const urgent = hits.filter((r) => r.priority.band === "P0").length;
    const worth =
      units(m.effort) +
      " for " +
      total +
      " local points" +
      (urgent ? ", with " + low(word(urgent)) + " P0" : "") +
      ".";
    const dropped = plan === mine && !theirs.mitigations.includes(m.id);
    return (
      worth +
      (!dropped
        ? ""
        : m.effort > b
          ? " The compared window has only " + units(b) + "."
          : " It would fit alone, but that window uses " + listed(theirs.mitigations) + " instead.")
    );
  };
  const only = (x, y) => x.mitigations.filter((id) => !y.mitigations.includes(id));
  const card = (id, plan, extra) => {
    const m = controls.get(id);
    const hits = rows.filter((r) => r.mitigations.includes(id) && plan.covered.includes(r.id));
    return h(
      "li",
      null,
      h(
        "div",
        { class: "between" },
        h("h3", null, m.name),
        h("span", { class: "mono" }, id + " · " + units(m.effort)),
      ),
      h("p", null, m.action),
      pairs(
        [extra || "Would cover", some(hits.map((r) => r.id + " " + r.title))],
        ["Rationale", why(m, plan, hits)],
        ["Owner", some([...new Set(hits.map((r) => r.asset.owner))])],
        ["Verify", m.verify],
      ),
    );
  };
  const group = (title, ids, plan, empty, extra) =>
    (ids.length || empty) &&
    h(
      "section",
      null,
      h("h2", null, title),
      ids.length
        ? h(
            "ul",
            { class: "cards" },
            ids.map((id) => card(id, plan, extra)),
          )
        : h("p", { class: "muted" }, empty),
    );
  const smaller = b < a;
  fill(
    $("work"),
    ...[
      a !== b &&
        group(
          (smaller ? "Dropped at " : "Replaced at ") + units(b),
          only(mine, theirs),
          mine,
          null,
          "Leaves uncovered",
        ),
      a !== b && group("Added at " + units(b), only(theirs, mine), theirs),
      group(
        a === b ? "Proposed at " + units(a) : "Proposed at both sizes",
        a === b ? mine.mitigations : mine.mitigations.filter((id) => theirs.mitigations.includes(id)),
        mine,
        a === b || !mine.mitigations.length ? "No control fits." : "No control is in both plans.",
      ),
    ].filter(Boolean),
    others.length
      ? h(
          "details",
          { class: "more" },
          h("summary", null, count(others.length, "finding") + " outside both windows"),
          h(
            "ul",
            { class: "plain" },
            others.map((r) =>
              h(
                "li",
                null,
                h("a", { href: href(r) }, r.title),
                h(
                  "small",
                  null,
                  [
                    r.priority.band,
                    r.id,
                    r.asset.owner,
                    r.mitigations.map((id) => id + " needs " + units(controls.get(id).effort)).join(" or "),
                  ].join(" · "),
                ),
              ),
            ),
          ),
        )
      : "",
  );
}

/* ---- Records that came with the assessment ---- */

function buildInbox() {
  const imports = data.imports || [];
  const linked = rows.filter((r) => r.advisories?.length);
  const unlinked = imports.flatMap((i) => i.unlinked);
  const unassessed = new Map(
    imports.flatMap((i) => i.unassessed_cves.map((u) => [i.source + "/" + u.identifier, u.cves])),
  );
  const total = imports.reduce((n, i) => n + i.records, 0);
  const view = $("view-inbox");
  const other = companion("Open 30 real CISA records, a separate dataset");
  if (!imports.length && !data.collection) {
    fill(
      view,
      h("h1", { tabindex: "-1" }, "No advisory file came with this assessment."),
      h(
        "p",
        { class: "lede" },
        "That says nothing about exposure. To see which findings an export relates to, map it once and add it to the command.",
      ),
      h(
        "code",
        { class: "block" },
        "relay assess site.json --feed-config feeds.toml --feed-file team export.json",
      ),
      other && h("p", null, other),
    );
    return;
  }
  const PAGE = 50;
  const open = h("ul", { class: "cards" });
  const more = h("button", { onclick: () => add().focus() }, "Show more");
  const add = () => {
    const at = open.children.length;
    open.append(
      ...unlinked
        .slice(at, at + PAGE)
        .map((n) =>
          h(
            "li",
            { tabindex: "-1" },
            claim(n),
            h(
              "p",
              null,
              n.reason === "no_cve"
                ? "It gives no CVE, so nothing links it to a deployment."
                : "No assessed finding has " +
                    (n.cves.length > 3 ? "any of its CVEs" : listed(n.cves)) +
                    ". A similar product name is not a match.",
            ),
            pairs(
              ["Deployment", "Unknown"],
              [
                "Next question",
                n.reason === "no_cve"
                  ? "Can the issuer give a CVE or an affected version?"
                  : n.products.length
                    ? "Is " + n.products[0] + " installed, and which version?"
                    : "Which product and version does this concern?",
              ],
            ),
          ),
        ),
    );
    more.hidden = open.children.length >= unlinked.length;
    return open.children[at];
  };
  add();
  fill(
    view,
    h(
      "h1",
      { tabindex: "-1" },
      linked.length
        ? word(linked.length) +
            (linked.length === 1 ? " finding has" : " findings have") +
            " a linked advisory."
        : missing
          ? "No advisory links to a finding in this file."
          : "No advisory links to an assessed finding.",
    ),
    h(
      "p",
      { class: "lede" },
      imports.length
        ? count(total, "record") +
            " from " +
            count(imports.length, "file") +
            ". " +
            count(unlinked.length, "record") +
            " could not be linked. A record missing here says nothing about exposure."
        : "Records from the local collector, linked by CVE.",
      missing > 0 &&
        " This file leaves out " + count(missing, "finding") + ", so a record may link to one of those.",
    ),
    h(
      "ul",
      { class: "plain sources-list" },
      imports.map((i) =>
        h(
          "li",
          null,
          h("b", null, i.source),
          " " +
            i.scope +
            (i.outside_filter.length
              ? " " +
                count(i.outside_filter.length, "record") +
                " linked to findings outside this report’s filter."
              : ""),
          h("small", null, "SHA-256 " + i.file_sha256),
        ),
      ),
      Object.entries(data.collection || {}).map(([name, info]) =>
        h(
          "li",
          null,
          h("b", null, name),
          " " +
            info.status +
            (info.through ? ", through " + day(info.through) : "") +
            (info.error ? ", " + info.error : ""),
        ),
      ),
    ),
    data.warnings.map((w) => h("p", { class: "note" }, w)),
    linked.length &&
      h(
        "section",
        { class: "major" },
        h("h2", null, "Linked by CVE"),
        linked.map((r) => {
          const ratings = r.advisories.flatMap((a) =>
            a.cvss.map((c) => fix1(c.score) + " by " + issuer(c.issuer)),
          );
          return h(
            "div",
            { class: "group" },
            h(
              "div",
              { class: "to" },
              h("p", { class: "mono" }, r.cve),
              h("h3", null, h("a", { href: href(r) }, r.id + " " + r.title)),
              h("p", null, r.asset.name + ", version " + r.asset.version + ". " + r.asset.owner + "."),
              h(
                "p",
                { class: "muted" },
                "Assessed at " +
                  fix1(r.severity) +
                  "." +
                  (differ(r.advisories)
                    ? " Ratings differ: " + listed(ratings) + ". Relay uses none of them."
                    : ""),
              ),
            ),
            h(
              "div",
              { class: "from" },
              r.advisories.slice(0, 25).map((a) => {
                const rest = unassessed.get(identity(a)) || [];
                return [
                  claim(a),
                  rest.length > 0 &&
                    h(
                      "p",
                      { class: "aside" },
                      "It also names " +
                        listed(rest.slice(0, 5)) +
                        (rest.length > 5 ? " and " + (rest.length - 5) + " more" : "") +
                        ". No assessed finding has " +
                        (rest.length === 1 ? "that CVE" : "those CVEs") +
                        ".",
                    ),
                ];
              }),
              r.advisories.length > 25 &&
                h("p", { class: "muted" }, r.advisories.length - 25 + " more in the JSON export."),
            ),
          );
        }),
      ),
    unlinked.length ? h("section", { class: "major" }, h("h2", null, "Not linked"), open, more) : null,
    other && h("p", null, other),
  );
}

/* ---- Fixed teaching patterns. No assessment data is used here ---- */

const PATTERNS = [
  [
    "Maintenance",
    "A closed job influences tomorrow’s work",
    "A note can outlive the shift that created it. Check who can turn that note into an operational decision.",
    [
      ["Work order", "An earlier note enters a new job.", "Confirm origin and expiry."],
      [
        "Planner memory",
        "The assistant treats the note as current guidance.",
        "Separate memory by job and shift.",
        "recalled by",
      ],
      [
        "Scheduling API",
        "A service identity can submit a change.",
        "Bind writes to an approved work order.",
        "proposes to",
      ],
      [
        "Delayed check",
        "An operator could miss a time-sensitive inspection.",
        "Reconcile the schedule against the safety register.",
        "could cause",
      ],
    ],
    "Keep the operator in charge of schedule changes. The agent has no direct controller access in this example.",
  ],
  [
    "Cloud support",
    "A support request crosses a tenant boundary",
    "The assistant can reach data that the person asking the question cannot normally read.",
    [
      [
        "API gateway",
        "A customer request enters the support queue.",
        "Record the original tenant and requester.",
      ],
      [
        "Support assistant",
        "The agent asks a connector for context.",
        "Treat customer text as data.",
        "passes to",
      ],
      [
        "Identity broker",
        "The tool runs with delegated permissions.",
        "Enforce the user’s access at every read.",
        "asks",
      ],
      [
        "Data store",
        "A reply could disclose another tenant’s records.",
        "Audit returned tenant IDs and stop mismatched responses.",
        "could open",
      ],
    ],
    "Check the authorization decision at the data service. Filtering the model response alone cannot establish isolation.",
  ],
  [
    "Software delivery",
    "A suggested change reaches production",
    "A coding assistant can influence a release even when it has no direct access to production.",
    [
      ["Issue tracker", "A proposed change includes untrusted text.", "Verify the request and owner."],
      [
        "Coding workspace",
        "A suggestion changes a build definition.",
        "Review changes to release permissions.",
        "suggests to",
      ],
      [
        "CI/CD identity",
        "An automated job can publish a release.",
        "Require independent approval and verify provenance.",
        "triggers",
      ],
      [
        "Cloud control plane",
        "A bad release could change service availability.",
        "Check deployment health and the rollback record.",
        "could change",
      ],
    ],
    "Separate the right to suggest changes from permission to deploy them.",
  ],
  [
    "Edge fleet",
    "A stale reading shapes a fleet decision",
    "One data-quality error can affect many endpoints when actions are automated.",
    [
      [
        "Endpoint telemetry",
        "An old measurement enters the device stream.",
        "Verify device identity and freshness.",
      ],
      [
        "Fleet assistant",
        "The model interprets stale data as a current fault.",
        "Check independent sensor agreement.",
        "feeds",
      ],
      [
        "Device service",
        "A proposed action reaches a fleet manager.",
        "Limit scope and require operator confirmation.",
        "requests",
      ],
      [
        "Field endpoints",
        "Unnecessary maintenance could interrupt service.",
        "Validate a staged change and recovery plan.",
        "could reach",
      ],
    ],
    "Check the age of the observation and the size of the affected group before authorizing a change.",
  ],
];
function buildExamples(at = 0) {
  const [, title, text, parts, takeaway] = PATTERNS[at];
  const list = parts.map(([name, detail, , verb], i) => ({
    id: String(i),
    label: name,
    detail,
    link: verb && { verb, state: "illustration" },
  }));
  fill(
    $("view-examples"),
    h("h1", { tabindex: "-1" }, "Four example patterns."),
    h(
      "p",
      { class: "lede" },
      "These are illustrations. They use no data from this assessment and show no real connection.",
    ),
    h(
      "p",
      { class: "switches", role: "group", "aria-label": "Pattern" },
      PATTERNS.map(([name], i) => {
        const button = h(
          "button",
          {
            onclick: () => {
              buildExamples(i);
              $("view-examples").querySelectorAll(".switches button")[i].focus();
            },
          },
          name,
        );
        pressed(button, i === at);
        return button;
      }),
    ),
    h(
      "section",
      { class: "major" },
      h("h2", null, title),
      h("p", null, text),
      h("div", { class: "drawing" }, thread(list, {})),
      h("h3", null, "Checks to make"),
      h(
        "ol",
        { class: "checks" },
        parts.map(([name, , check]) => h("li", null, h("b", null, name), " " + check)),
      ),
      h("p", { class: "aside" }, takeaway),
    ),
  );
}
function buildMethod() {
  const feeds = Object.entries(data.feeds).map(([k, v]) => [
    k.toUpperCase(),
    v ? v.version + ", " + day(v.date) + ", " + v.count + " rows, " + v.sha256 : "No snapshot supplied",
  ]);
  fill(
    $("view-method"),
    h("h1", { tabindex: "-1" }, "Method and sources."),
    h(
      "div",
      { class: "twin" },
      h(
        "section",
        null,
        h("h2", null, "How a finding is ranked"),
        h(
          "p",
          null,
          "The leading path has the highest assessed severity. Agentic paths use OWASP AIVSS 1.0 on top of a separate CVSS v4.0 vector. When evidence is missing, triage uses the high end of the range.",
        ),
        h(
          "p",
          null,
          "Local points multiply severity by policy weights for reach, access and impact. They can pass 100. P0 starts at 90, P1 at 70 and P2 at 40. " +
            (data.policy.expedite_kev ? "A KEV listing forces P0. " : "") +
            "EPSS is context only.",
        ),
        h("h2", null, "How a plan is chosen"),
        h(
          "p",
          null,
          "A unit is the assessor’s relative estimate of effort. Each control covers every finding linked to it, once. Relay picks the most P0 findings, then points, then findings, then the lowest effort.",
        ),
        h(
          "p",
          null,
          "The sliders choose which window you are looking at. Only filters on the command line change which findings a plan draws from.",
        ),
      ),
      h(
        "section",
        null,
        h("h2", null, "What this file was made from"),
        pairs(
          ["Assessor", data.assessor + ", " + day(data.assessed_at)],
          ["Scope", rows.length + " of " + count(data.total, "finding")],
          ["Relay", data.version + ", report format " + data.report_version],
          ["Policy", data.policy.version],
          ["Inventory SHA-256", data.inventory_sha256],
          ["Policy SHA-256", data.policy_sha256],
          ...feeds,
          ...(data.imports || []).map((i) => [i.source + " file SHA-256", i.file_sha256]),
        ),
        h(
          "p",
          { class: "muted" },
          "The same inputs and version give the same findings and plans. A digest identifies a file. It does not vouch for its publisher.",
        ),
      ),
    ),
  );
}

/* ---- Moving between views ---- */

const VIEWS = ["findings", "finding", "plan", "inbox", "examples", "method"];
const scroll = {};
let current = null;
let opened = null;
function route(event) {
  let parts;
  try {
    parts = location.hash.slice(1).split("/").map(decodeURIComponent);
  } catch {
    parts = [];
  }
  const [name, first, second] = parts;
  const r = name === "findings" && byId.get(first);
  const view = r ? "finding" : VIEWS.includes(name) && name !== "finding" ? name : "findings";
  if (current) scroll[current] = scrollY;
  const before = current;
  current = view;
  if (r) {
    opened = r.id;
    buildFinding(r, r.paths.find((p) => p.id === second) || r.paths[0]);
  }
  if (view === "plan") {
    const valid = (n) => /^\d+$/.test(n || "") && Number(n) < plans.length;
    if (valid(first)) state.budget = Number(first);
    if (valid(second)) state.other = Number(second);
    else state.other ??= defaultOther();
    buildPlan();
  }
  if (view === "inbox") buildInbox();
  if (view === "examples") buildExamples();
  if (view === "method") buildMethod();
  if (view === "findings") {
    headline();
    refresh();
  }
  for (const v of VIEWS) $("view-" + v).hidden = v !== view;
  $("dataset").hidden = view === "finding";
  const tab = r ? "findings" : view;
  for (const link of document.querySelectorAll(".header nav a"))
    if (link.hash === "#" + tab) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  document.title =
    (r
      ? r.id + " " + r.title
      : {
          findings: "Findings",
          plan: "Plan",
          inbox: "Inbox",
          examples: "Example patterns",
          method: "Method and sources",
        }[view]) + " · Relay";
  if (!event) return;
  $("switched").hidden = true;
  const keep = state.keep && $(state.keep);
  state.keep = null;
  if (keep) return keep.focus({ preventScroll: true });
  const back = view === "findings" && before === "finding";
  const target = back && [...$("rows").querySelectorAll("a")].find((a) => a.hash === "#findings/" + opened);
  (target || $("view-" + view).querySelector("h1")).focus({ preventScroll: true });
  scrollTo({ top: back ? scroll.findings : 0, behavior: "instant" });
}

fill(
  $("dataset"),
  h("span", null, data.name + " / assessed " + day(data.assessed_at)),
  example && h("b", null, example),
);
$("colophon").textContent = [
  data.name,
  day(data.assessed_at),
  "Offline report",
  "Relay " + data.version,
].join(" / ");
if (missing)
  $("dataset").after(
    h(
      "p",
      { class: "note" },
      "This file holds " +
        rows.length +
        " of " +
        data.total +
        " findings, because the command that made it used a filter. Its plan uses only these.",
    ),
  );
$("export").onclick = () => {
  const visible = shown().length;
  confirmExport({
    name: "relay-report.json",
    rows: [
      [
        "Findings",
        rows.length +
          " of " +
          data.total +
          " in the inventory" +
          (visible < rows.length
            ? ". Your filter shows " + visible + ", but the file holds all " + rows.length
            : ""),
      ],
      ["Plan", "The " + state.budget + "-unit plan, with every window from 0 to " + (plans.length - 1)],
      [
        "Advisories",
        data.imports
          ? count(
              data.imports.reduce((n, i) => n + i.records, 0),
              "imported record",
            )
          : data.collection
            ? count(
                rows.reduce((n, r) => n + r.advisories.length, 0),
                "link",
              ) + " to collected records"
            : "None supplied",
      ],
      ["Format", "Relay report " + data.report_version],
    ],
    payload: () => ({ ...data, budget: state.budget }),
  });
};
history.scrollRestoration = "manual";
buildFindings();
announceSwitch(
  "You changed datasets. This is a fictional cold store. None of the CISA records are linked to it.",
);
route();
addEventListener("hashchange", route);
