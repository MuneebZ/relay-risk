"""Exercise the published pages as an analyst would, with every network request refused.

Then build reports from awkward data and read what they say. Run it with
`uv run --with playwright python tools/check_browser.py`. Set CHROME to use an installed
browser. Set SHOTS to a directory to keep the screenshots.
"""

import json
import os
import random
from copy import deepcopy
from math import dist, hypot
from pathlib import Path
from tempfile import TemporaryDirectory

from playwright.sync_api import expect, sync_playwright

from relay.collect.custom import read_profile
from relay.collect.local import attach, read_exports
from relay.engine import Query, assess
from relay.feeds import load_feeds
from relay.report import html

ROOT = Path(__file__).resolve().parents[1]
EX = ROOT / "examples"
INDEX = (ROOT / "docs/index.html").as_uri()
INBOX = (ROOT / "docs/inbox.html").as_uri()
WIDTHS = [1440, 1024, 768, 390, 320]


def text(node):
    """Rendered text with ordinary spaces."""
    return " ".join(node.inner_text().split())


def fits(page, where):
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), where


def focused(page):
    return page.evaluate("document.activeElement.textContent.trim()")


def arrive(page, view, contains=""):
    """Wait for the router. It reveals a view, then sets focus and scroll in one task."""
    page.locator(f"#view-{view} h1", has_text=contains).wait_for()


# Reads the drawn figure back in pixels, relative to its own box.
MEASURE = """() => {
  const box = document.querySelector("main section:not([hidden]) .drawing").getBoundingClientRect();
  const drawing = document.querySelector("main section:not([hidden]) .drawing");
  const seen = (n) => getComputedStyle(n).visibility !== "hidden" && n.getClientRects().length > 0;
  const lines = (n) => {
    const words = document.createTreeWalker(n, NodeFilter.SHOW_TEXT);
    const all = [];
    while (words.nextNode()) {
      const range = document.createRange();
      range.selectNodeContents(words.currentNode);
      all.push(...range.getClientRects());
    }
    return all.filter((r) => r.width > 1).map((r) =>
      [r.left - box.left, r.top - box.top, r.right - box.left, r.bottom - box.top]);
  };
  const circles = [...drawing.querySelectorAll(".knot i")].map((n) => {
    const r = n.getBoundingClientRect();
    return { x: r.left + r.width / 2 - box.left, y: r.top + r.height / 2 - box.top, r: r.width / 2 };
  });
  const wires = [...drawing.querySelectorAll("g[data-link]")].map((g) => {
    const shaft = g.firstElementChild;
    const length = shaft.getTotalLength();
    const at = (n) => { const p = shaft.getPointAtLength(n); return [p.x, p.y]; };
    return {
      link: Number(g.dataset.link), length, from: at(0), to: at(length), d: shaft.getAttribute("d"),
      cap: shaft.getAttribute("stroke-linecap"),
      dash: (shaft.getAttribute("stroke-dasharray") || "").split(" ").map(Number),
      points: Array.from({ length: 80 }, (_, i) => at((length * i) / 79)),
    };
  });
  const texts = [...drawing.querySelectorAll(".words>:not(.sr),.edge>:not(.sr),.callout,.ask>*")]
    .filter(seen).map((n) => ({ text: n.textContent, lines: lines(n) }));
  const cuts = [...drawing.querySelectorAll(".cut g")].map((g) => {
    const m = g.transform.baseVal.getItem(0).matrix;
    return [m.e, m.f];
  });
  const shore = drawing.querySelector(".shore");
  const rule = shore ? [...shore.getAttribute("d").matchAll(/M([0-9.]+) ([0-9.]+)H([0-9.]+)/g)] : [];
  const spot = (n) => {
    const r = n.getBoundingClientRect();
    return [r.left - box.left, r.top - box.top, r.right - box.left, r.bottom - box.top];
  };
  return {
    across: drawing.querySelector(".thread").classList.contains("across"), width: box.width, circles, wires, texts, cuts,
    states: [...drawing.querySelectorAll(".step")].map((n) => n.dataset.link || null),
    open: [...drawing.querySelectorAll(".step")].map((n) => n.classList.contains("open")),
    gaps: [...drawing.querySelectorAll("text[data-link]")].map((n) => Number(n.dataset.link)),
    shore: shore && Number(rule[0][2]), rule: rule.map((m) => [Number(m[1]), Number(m[3])]),
    marks: [...drawing.querySelectorAll("text[data-link]")].map((n) => [Number(n.dataset.link), Number(n.getAttribute("x"))]),
    blades: [...drawing.querySelectorAll(".blade")].map(spot),
    status: [...drawing.querySelectorAll(".edge>small")].filter(seen).map((n) =>
      [lines(n.parentNode.firstElementChild).at(-1), lines(n)[0], lines(n).length]),
  };
}"""


def settle(page):
    """Bring the figure up the window, where its strands have been pulled in."""
    page.locator(".thread").evaluate("(n) => n.scrollIntoView({ block: 'center' })")
    page.evaluate("new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))")


def drawn(page, where):
    """Check the figure against its own claims. Every mark belongs to a line, and no line lies."""
    page.evaluate("new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))")
    figure = page.evaluate(MEASURE)
    circles, states = figure["circles"], figure["states"]
    away = lambda p, c: hypot(p[0] - c["x"], p[1] - c["y"]) - c["r"]  # noqa: E731
    lines = {w["link"]: w for w in figure["wires"]}
    # One line for each link that is not unknown, and nothing at all through a gap.
    known = [i for i, state in enumerate(states) if state and state != "unknown"]
    assert sorted(lines) == known, (where, "drawn links")
    assert figure["gaps"] == [i for i, s in enumerate(states) if s == "unknown"], where
    for i, wire in lines.items():
        assert wire["cap"] == "round", (where, i)
        one, two = wire["from"], wire["to"]
        flat = 1 if figure["across"] else 0
        if abs(one[flat] - two[flat]) < 1:
            # A settled strand hangs off the straight line by 4 * sag * t * (1 - t).
            off = [abs(p[flat] - one[flat]) for p in wire["points"]]
            assert 2.5 < max(off) < 18, (where, i, max(off), "slack")
            sag, along = max(off), 1 - flat
            for p, away_ in zip(wire["points"], off, strict=True):
                t = (p[along] - one[along]) / (two[along] - one[along])
                assert abs(away_ - 4 * sag * t * (1 - t)) < 0.4, (where, i, "not a hanging strand")
        for point, circle in ((wire["from"], circles[i - 1]), (wire["to"], circles[i])):
            assert abs(away(point, circle)) < 0.7, (where, i, "the strand leaves its circle")
        if states[i] == "supported":
            assert wire["dash"] == [0], (where, i, "a supported link is solid")
        else:
            dash, space = wire["dash"]
            count = (wire["length"] + space) / (dash + space)
            assert abs(count - round(count)) < 0.01, (where, i, "a dash is cut short")
        for block in figure["texts"]:
            for left, top, right, bottom in block["lines"]:
                for x, y in wire["points"]:
                    inside = left - 1 < x < right + 1 and top + 2 < y < bottom - 2
                    assert not inside, (where, i, "crosses", block["text"])
    # The strand that leaves the evidence only ever goes down. A peak would look like a step.
    drop = figure["open"].index(True) if True in figure["open"] else None
    if drop in lines:
        ys = [p[1] for p in lines[drop]["points"]]
        assert all(b > a - 0.05 for a, b in zip(ys, ys[1:], strict=False)), (where, "climbs")
    # The rule opens around an unknown, and the verb keeps its status on the same line.
    for link, x in figure["marks"]:
        if link == drop:
            gaps = [min(abs(x - left), abs(x - right)) for left, right in figure["rule"]]
            assert min(gaps) >= 19.9, (where, "the rule crowds the unknown")
            assert not any(left < x < right for left, right in figure["rule"]), where
    for verb, status, rows in figure["status"]:
        assert rows == 1 and abs(verb[3] - status[3]) < 3, (where, "a status leaves its verb")
    # Down the page a control mark keeps the left edge of the circles.
    if not figure["across"]:
        edge = min(c["x"] - c["r"] for c in circles)
        assert all(b[0] > edge - 0.75 for b in figure["blades"]), (where, "the mark sticks out")
    for cut in figure["cuts"]:
        near = min(dist(cut, p) for w in lines.values() for p in w["points"])
        assert near < 6, (where, "the control mark is off its line")
    # Labels never overlap one another.
    blocks = [(b["text"], line) for b in figure["texts"] for line in b["lines"]]
    for n, (one, a) in enumerate(blocks):
        for two, b in blocks[n + 1 :]:
            wide, tall = min(a[2], b[2]) - max(a[0], b[0]), min(a[3], b[3]) - max(a[1], b[1])
            assert one == two or wide < 2 or tall < 4, (where, one, "overlaps", two)
    # Height carries the evidence. Everything after the first unsupported link is below the rule.
    if any(figure["open"]):
        for circle, is_open in zip(circles, figure["open"], strict=True):
            assert (circle["y"] > figure["shore"]) == is_open, (where, "wrong side of the rule")
    return figure


def findings(page):
    """Triage. The queue leads with the decision and a filter never changes the plan."""
    page.goto(INDEX)
    view = page.locator("#view-findings")
    assert text(view.locator("h1")) == "Two P0 findings. Five units would cover both."
    assert "R-01 leads at 112.1 local points" in text(view)
    rows = page.locator("#rows tr")
    assert rows.count() == 9
    assert "Work orders inherit stale instructions" in text(rows.nth(0))
    assert "Did the changed schedule move any check" in text(rows.nth(0))
    page.get_by_label("Domain").select_option("OT")
    page.get_by_label("Access").select_option("authenticated")
    assert rows.count() == 1
    assert text(page.locator("#count")) == "Showing 1 of 9 findings."
    assert "still use all 9" in text(page.locator("#filter-scope"))
    page.get_by_label("Reach").select_option("isolated")
    assert rows.count() == 0 and page.locator("#empty").is_visible()

    page.locator("#export").click()
    dialog = page.locator("#dialog")
    assert "Your filter shows 0, but the file holds all 9" in text(dialog)
    with page.expect_download() as export:
        page.locator("#download").click()
    data = json.loads(export.value.path().read_bytes())
    assert len(data["findings"]) == 9 and data["budget"] == 5
    assert data["plans"][5]["covered"] == ["R-01", "R-02", "R-04"]

    # Selection, filter, focus and scroll survive a visit to a finding.
    page.locator("#reset").click()
    page.get_by_label("Search findings").fill("claims")
    assert rows.count() == 2
    page.locator("#rows a").nth(1).focus()
    page.keyboard.press("Enter")
    arrive(page, "finding")
    assert focused(page) == "Closed claims persist in new sessions."
    page.go_back()
    arrive(page, "findings")
    assert rows.count() == 2 and focused(page) == "Closed claims persist in new sessions"
    page.locator("#reset").click()
    page.set_viewport_size({"width": 1024, "height": 500})
    page.locator("#rows a").nth(7).scroll_into_view_if_needed()
    before = page.evaluate("scrollY")
    page.locator("#rows a").nth(7).click()
    arrive(page, "finding")
    assert page.evaluate("scrollY") == 0
    page.go_back()
    arrive(page, "findings")
    assert before > 0 and page.evaluate("scrollY") == before
    page.set_viewport_size({"width": 1440, "height": 1000})


def path(page):
    """Decide. The figure separates evidence, possibility and proposal."""
    page.goto(INDEX + "#findings/R-01")
    view = page.locator("#view-finding")
    steps = view.locator(".thread li")
    assert [text(s.locator("b")) for s in steps.all()] == [
        "Closed job note", "Dispatch agent", "Queued job", "Safety check",
    ]  # fmt: skip
    assert [s.get_attribute("data-link") for s in steps.all()] == [
        None, "supported", "supported", "possible",
    ]  # fmt: skip
    # Impact leads the reason, and the open question sits under the rule that ends the evidence.
    assert "Ahead of R-02 on impact and severity" in text(view.locator(".score"))
    assert text(view.locator(".ask")).endswith("any check in the independent safety register?")
    assert drawn(page, "R-01")["across"]
    assert "C06 · Proposed" in text(steps.nth(2)) and view.locator(".cut").count() == 1
    reading = view.locator(".reading")
    assert "No direct equipment write" in text(reading) and "Twin trace 17" in text(reading)
    assert "impact and severity" in text(view.locator(".against"))
    assert "canary write stays blocked" in text(view.locator(".proposals"))

    proposals = text(view.locator(".proposals"))
    assert (
        "Deployment owner Plant engineering" in proposals
        and "Nothing here has been applied" in proposals
    )
    assert "At 2 units, the plan doesn’t cover it. Budgets of 3 to 20 would." in proposals

    # Hiding the proposal removes its mark and leaves the original assessment.
    shafts = view.locator(".wire > :first-child")
    settle(page)
    before = [s.evaluate("(n) => Math.round(n.getTotalLength())") for s in shafts.all()]
    page.locator("#control-C06").click()
    assert page.locator("#control-C06").get_attribute("aria-pressed") == "false"
    assert view.locator(".cut").count() == 0 and "Proposed" not in text(view.locator(".thread"))
    assert "original assessment" in text(page.locator("#live"))
    settle(page)
    after = [s.evaluate("(n) => Math.round(n.getTotalLength())") for s in shafts.all()]
    assert after == before
    assert "112.1" in text(view.locator(".score"))
    page.locator("#control-C01").click()
    assert "C01 · Proposed" in text(steps.nth(2)) and "Hide" in focused(page)
    assert "which uses C06 here" in text(view.locator(".proposals"))
    drawn(page, "R-01 with C01")

    # Every step and link works from the keyboard.
    view.locator(".edge").nth(2).focus()
    page.keyboard.press("Enter")
    assert "marked possible" in text(reading).lower()
    assert "Stated consequence" in text(reading)
    # The bright stretch of the rule sits under the link that the evidence belongs to.
    measured = drawn(page, "R-01, possible link")
    page.wait_for_timeout(300)
    mark = reading.evaluate(
        "(n) => [n.style.getPropertyValue('--from'), n.style.getPropertyValue('--span')]"
        ".map(parseFloat)"
    )
    wire = next(w for w in measured["wires"] if w["link"] == 3)
    assert abs(mark[0] - wire["from"][0]) < 1.5 and abs(sum(mark) - wire["to"][0]) < 1.5
    view.locator(".knot").nth(1).focus()
    page.keyboard.press("Space")
    assert "Plant engineering" in text(reading)

    view.get_by_text("Inspect the calculation").click()
    assert "8.9 × 10 × 1.00 × 0.90 × 1.40 = 112.1" in text(view)
    page.get_by_label("Access to try").select_option("privileged")
    assert "P0 at 99.7 points, down 12.4" in text(view)

    # The draft path makes no claim about anything that outlives the session.
    page.locator("#path").select_option("draft")
    expect(steps).to_have_count(3)
    left = text(view.locator(".path"))
    for claim in ("shift", "survives", "outlives", "safety check", "new session", "retained note"):
        assert claim not in left.lower(), claim
    assert "This path alone would give 69.3 points" in text(view)

    # A supported last step has nothing left to settle.
    page.goto(INDEX + "#findings/R-02")
    page.locator("#view-finding .crumbs", has_text="R-02").wait_for()
    assert [text(s.locator("b")) for s in steps.all()][1] == "Supplier gateway"
    assert "returns" in text(view.locator(".reading")) and "Fixture G2" in text(view)
    claims = text(view.locator(".claims"))
    assert "team/TEAM-42: 8.7" in claims and "desk/DESK-310: 8.2" in claims
    assert (
        "KEV listed 28 Nov 2026" in claims
        and "No local evidence of exploitation recorded" in claims
    )

    page.goto(INDEX + "#findings/R-03")
    page.locator("#view-finding .crumbs", has_text="R-03").wait_for()
    page.locator("#control-C04").click()
    assert "its mark is not a location" in text(view)
    assert "C04 · Proposed, place not recorded" in text(view.locator(".thread"))
    assert "as stated" in text(view.locator(".thread"))

    page.goto(INDEX + "#findings/R-04")
    page.locator("#view-finding .crumbs", has_text="R-04").wait_for()
    figure = drawn(page, "R-04")
    assert figure["states"][3] == "unknown" and figure["gaps"] == [3]
    # Nothing is drawn between the last known step and the unknown one.
    assert max(p[0] for w in figure["wires"] for p in w["points"]) < figure["circles"][2]["x"]
    assert "Do the receiver’s logs show another agent" in text(view.locator(".ask"))
    assert "5.5–7.1" in text(view) and "Reassess by 15 Dec 2026" in text(view)


def plan(page):
    """Compare. A smaller window shows what drops out, who owns it and how to verify it."""
    page.goto(INDEX + "#plan")
    view = page.locator("#view-plan")
    title = view.locator("h1")
    title.wait_for()
    assert (
        text(title)
        == "Five units would cover both P0 findings. At two, R-01 and one other drop out."
    )
    changed = view.locator(".changes .changed")
    assert [text(r.locator("a")) for r in changed.all()] == [
        "Work orders inherit stale instructions",
        "Claims assistant can misroute a case",
    ]
    dropped = text(view.locator("#work > section").first)
    for part in ("Dropped at 2 units", "C06", "3 units", "Plant engineering", "canary write"):
        assert part in dropped, part
    assert "Coverage is a planning assumption" in text(view)
    # Each handle is the foot of the line that it moves.
    for key in ("budget", "other"):
        line = page.locator(f".rule.{key}").bounding_box()
        track = page.locator("#" + key).bounding_box()
        share = {"budget": 5, "other": 2}[key] / 20
        handle = track["x"] + 8.5 + share * (track["width"] - 17)
        assert abs(line["x"] + 1 - handle) < 1, (key, line["x"], handle)
    page.locator("#budget").focus()
    page.keyboard.press("ArrowLeft")
    assert "Four units would cover one of two P0 findings." in text(title)
    page.keyboard.press("Home")
    assert text(title) == "Without effort, nothing is covered. At two, R-02 comes in."
    page.locator("#export").click()
    with page.expect_download() as export:
        page.locator("#download").click()
    assert json.loads(export.value.path().read_bytes())["budget"] == 0


def records(page):
    """The imported files, the empty state and the four fixed patterns."""
    page.goto(INDEX + "#inbox")
    view = page.locator("#view-inbox")
    view.locator("h1").wait_for()
    assert "5 records from 2 files. 2 records could not be linked" in text(view)
    assert "Ratings differ: 8.7 by team and 8.2 by desk. Relay uses neither." in text(view)
    assert "A similar product name is not a match" in text(view)
    page.goto(INDEX + "#examples")
    page.locator("#view-examples h1").wait_for()
    for i in range(4):
        page.locator(".switches button").nth(i).click()
        assert page.locator("#view-examples .checks li").count() == 4
    assert "They use no data from this assessment" in text(page.locator("#view-examples"))


def inbox(page):
    """Real records. No deployment, score or path is offered."""
    page.goto(INBOX)
    assert "30 known exploited vulnerabilities. No deployment assessed." in text(
        page.locator("#title")
    )
    assert "released 23 Dec 2026 / captured 24 Dec 2026" in text(page.locator("#dataset"))
    entries = page.locator("#records .entry")
    assert entries.count() == 25
    page.locator("#next").click()
    assert entries.count() == 5
    page.locator("#search").fill("CatDV")
    assert entries.count() == 2
    entries.first.locator("summary").click()
    entries.first.locator(".twin").wait_for()
    opened = text(entries.first)
    assert "Deployment unknown" in opened and "Is Quantum CatDV installed" in opened
    link = page.locator("#records a").first
    assert link.get_attribute("href").startswith("https://www.cisa.gov/")
    assert link.get_attribute("rel") == "noopener noreferrer"
    page.locator("#search").fill("not in this file")
    assert "A missing record says nothing about exposure" in text(page.locator("#records"))
    page.locator("#reset").click()
    page.locator("#health").click()
    details = text(page.locator("#dialog"))
    assert "30 of 1867 entries" in details and "a3f9e35384b410faf0a31248ec92" in details
    page.keyboard.press("Escape")
    # Moving between the examples says that the dataset changed, in both directions.
    page.locator("#dataset .go").click()
    page.locator("#view-findings h1").wait_for()
    assert "None of the CISA records are linked" in text(page.locator("#switched"))
    page.goto(INDEX + "#inbox")
    page.locator("#view-inbox .go").last.click()
    page.locator("#records .entry").first.wait_for()
    assert "These are real CISA records" in text(page.locator("#switched"))
    assert page.evaluate(
        "[probability(0),probability(0.00001),probability(0.99999),probability(1)]"
    ) == ["0.00%", "<0.01%", ">99.99%", "100.00%"]


VIEWS = ["#findings", "#plan", "#inbox", "#examples", "#method"]


class Reports:
    """Pages for data the example does not cover, built by the same renderer."""

    def __init__(self, page, folder):
        self.page, self.folder, self.count = page, Path(folder), 0
        self.site = json.loads((EX / "site.json").read_bytes())

    def settle(self, address):
        view, _, name = address.strip("#").partition("/")
        if view == "findings" and name:
            arrive(self.page, "finding")
            self.page.locator("#view-finding .crumbs", has_text=name).wait_for()
        else:
            arrive(self.page, view)

    def open(self, data=None, *, team=False, kev=None, view="", **options):
        source = self.folder / "site.json"
        source.write_text(json.dumps(data or self.site), encoding="utf-8")
        assessed = set()

        def snapshots(cves):
            assessed.update(cves)
            return load_feeds(kev)

        report = assess(source, catalog_feeds=snapshots, **options)
        if team:
            profile = read_profile(EX / "feeds.toml")
            report = attach(report, read_exports(profile, [("team", EX / "team.json")]), assessed)
        self.count += 1
        target = self.folder / f"report-{self.count}.html"
        target.write_text(html(report), encoding="utf-8")
        address = target.as_uri()
        findings = ["#findings/" + row["id"] for row in report["findings"]]
        for name in [*VIEWS, *findings]:
            self.page.goto(address + name)
            self.settle(name)
            shown = text(self.page.locator("main"))
            for leak in ("undefined", "null", "NaN", "[object", "function "):
                assert leak not in shown, (leak, name)
        assert self.page.evaluate("rows.every((r) => points(r, r.severity) === r.priority.points)")
        self.page.goto(address + (view or "#findings"))
        self.settle(view or "#findings")
        return text(self.page.locator("main"))

    def finding(self, data, name):
        return next(f for f in data["findings"] if f["id"] == name)


def variants(page, folder):
    """Wording that only goes wrong on someone else's data."""
    make = Reports(page, folder)

    shown = make.open(view="#findings/R-02")
    assert "KEV unknown, no snapshot supplied" in shown
    assert "No KEV snapshot was supplied. Is CVE-2099-1001 listed as exploited?" in shown
    assert "No advisory file came with this assessment." in make.open(view="#inbox")

    shown = make.open(query=Query(band=("P2",)))
    assert "No P0 findings in this scope." in shown and "used a filter" in shown
    shown = make.open(query=Query(domain=("OT",)), team=True, view="#inbox")
    assert "No advisory links to a finding in this file." in shown
    assert "1 record linked to findings outside this report’s filter" in shown
    assert not shown.endswith("0"), "an empty section prints nothing"
    page.goto(page.url.partition("#")[0] + "#findings/R-02")
    arrive(page, "findings")
    shown = text(page.locator("#view-findings"))
    assert "The finding in that link is not in this file. A filter may have left it out." in shown
    shown = make.open(query=Query(kev=True))
    assert "The filter left out all 9" in shown
    assert "With no effort, none is covered." in make.open(budget=0)

    empty = {**make.site, "findings": []}
    assert "nobody assessed" in make.open(empty)
    alone = {**make.site, "findings": make.site["findings"][:1]}
    assert "R-01 is the only finding in scope" in make.open(alone)
    shown = make.open(alone, budget=1, view="#plan")
    assert "One unit would cover no P0 finding." in shown
    assert "It always uses the one finding in this file." in shown

    # People leave out full stops, and names keep their capitals.
    data = deepcopy(make.site)
    plain = make.finding(data, "R-03")
    plain["paths"][0]["description"] = "A device can send an old reading"
    asset = next(a for a in data["assets"] if a["id"] == plain["asset"])
    asset["name"] = "Alarm Controller PLC"
    shown = make.open(data, view="#findings/R-03")
    assert "A device can send an old reading. Relay scores this path with CVSS alone." in shown
    assert "Assessed path affects Alarm Controller PLC." in shown

    # KEV can put a low score first. Say so instead of crediting a factor.
    data = deepcopy(make.site)
    make.finding(data, "R-06")["cve"], make.finding(data, "R-02")["cve"] = (
        "CVE-2099-1001",
        "CVE-2099-1004",
    )
    data["findings"] = [f for f in data["findings"] if f["id"] in ("R-03", "R-06")]
    shown = make.open(data, kev=EX / "kev.json")
    assert "R-06 leads at 47.2 local points. P0 comes before P1." in shown
    assert "A KEV listing puts R-06 in P0 whatever its points." in shown
    page.goto(page.url.partition("#")[0] + "#findings/R-06")
    page.locator(".against").wait_for()
    assert page.locator(".decisive").count() == 0

    # An assessor attests a listing that the snapshot does not have.
    data = deepcopy(make.site)
    agent = make.finding(data, "R-09")
    agent["cve"] = make.finding(data, "R-03")["cve"] = "CVE-2099-1002"
    agent["paths"][0]["agentic"]["exploitation"].update(basis="kev", kev_added="2026-11-28")
    shown = make.open(data, kev=EX / "kev.json", view="#findings/R-03")
    assert "but the supplied snapshot has none. Which is right?" in shown
    assert "is listed as exploited" not in shown and "Not in the KEV snapshot" in shown

    # Equal findings. Neither is ahead and the plan does not call one more urgent.
    data = deepcopy(make.site)
    first = make.finding(data, "R-08")
    second = {**deepcopy(first), "id": "R-18", "mitigations": ["C04"]}
    first["mitigations"] = ["C07"]
    data["findings"] = [first, second]
    assert "The points match. Severity and then the ID settle the order." in make.open(data)
    for control in data["mitigations"]:
        control["effort"] = 2
    shown = make.open(data, budget=4, view="#plan/4/2")
    assert "C07 (2 units) would fit alone. This plan uses C04 instead." in shown
    assert "It would fit alone, but the compared plan uses C04 instead." in shown
    assert "priority work" not in shown

    # Only factors that differ are named, and each points the right way.
    page.goto(INDEX + "#findings/R-04")
    page.locator("#view-finding .crumbs", has_text="R-04").wait_for()
    against = text(page.locator(".against"))
    assert "R-08 is ahead on access. That outweighs R-04’s lead on severity." in against
    page.goto(INDEX + "#plan/3/2")
    page.locator("#plan-title", has_text="Three units").wait_for()
    table = text(page.locator("#changes"))
    assert "Needs C01 (3 units) or C06 (3 units)." in table
    assert "C03 (2 units) would fit alone. This plan uses C06 instead." in table
    page.goto(INDEX + "#findings")
    arrive(page, "findings")
    shown = text(page.locator("#view-findings"))
    assert "Three units would cover one." in shown and "3-unit plan" in shown


def resilience(page, folder):
    """Legal data with long words, long identifiers and crowded paths."""
    make = Reports(page, folder)
    data = deepcopy(make.site)
    word_ = "Instandhaltungsplanungsabteilungsleiterin"
    link = {"verb": "reads and overwrites", "state": "supported", "evidence": "evidence"}
    crowded = make.finding(data, "R-02")
    crowded["title"] = "Ledger " + word_ * 2
    crowded["paths"][0]["chain"] = [
        {"id": "s0", "label": word_, "detail": "Shared account, still enabled after a year"},
        *(
            {
                "id": f"s{i}",
                "label": f"Regional controller profile archive {i}",
                "detail": "Accepts the shared account without checking who asked for it or when",
                "link": {**link, "controls": ["C03"] if i == 2 else []},
            }
            for i in range(1, 5)
        ),
    ]
    # Every link is only possible and the planned control is not placed on any of them.
    loose = make.finding(data, "R-03")
    unsure = {"state": "possible", "evidence": "description", "question": "Is this so?"}
    loose["paths"][0]["chain"] = [
        {"id": "a", "label": "Device"},
        {"id": "b", "label": "Bridge", "link": {**unsure, "verb": "may reach"}},
        {"id": "c", "label": "Display", "link": {**unsure, "verb": "may mislead"}},
    ]
    # The longest legal path runs down the page.
    make.finding(data, "R-08")["paths"][0]["chain"] = [
        {"id": f"s{i}", "label": f"Hop {i}", **({"link": link} if i else {})} for i in range(8)
    ]
    for number, finding in enumerate(data["findings"], 1):
        finding["id"] = f"FIND-2026-{number:04d}"
    data["assets"][1]["name"] = data["assets"][1]["owner"] = word_ * 2
    for control in data["mitigations"]:
        if control["id"] == "C03":
            control["name"] = word_ * 2
    page.set_viewport_size({"width": 1440, "height": 1000})
    assert "may reach" in make.open(data, budget=20, view="#findings/FIND-2026-0003")
    base = page.url.partition("#")[0]
    for width in (1440, 1024, 768, 390, 320):
        page.set_viewport_size({"width": width, "height": 900})
        for view in ("#findings", "#plan", "#findings/FIND-2026-0002", "#findings/FIND-2026-0003"):
            page.goto(base + view)
            make.settle(view)
            fits(page, (width, view))
            if view.startswith("#findings/"):
                drawn(page, (width, view))
        across = page.locator("#view-finding .across").count()
        # The question sits beside the drop, so an early drop needs a wider page.
        assert across == int(width > 768), (width, "three short steps go across")
        for number in (2, 8):
            page.goto(base + f"#findings/FIND-2026-{number:04d}")
            make.settle(f"#findings/FIND-2026-{number:04d}")
            assert not drawn(page, (width, number))["across"] or width > 768, (width, number)

    # The graph is there at every width that has room for it, without a gap in the middle.
    for name in ("R-01", "R-02", "R-03", "R-04"):
        for width in (1440, 1280, 1200, 1152, 1024, 992, 991, 980, 900, 768, 700, 560, 390, 320):
            page.set_viewport_size({"width": width, "height": 1000})
            page.goto(INDEX + "#findings/" + name)
            page.locator("#view-finding .crumbs", has_text=name).wait_for()
            assert drawn(page, (name, width))["across"] or width < 768, (name, width)

    # Seeded random paths, with every control shown in turn. The lines follow wherever labels land.
    draw_lots = random.Random(7)
    words = "reads writes to passes instructions into could change overwrites the stored copy of".split()
    data = deepcopy(make.site)
    for finding in data["findings"]:
        steps, open_question = [{"id": "s0", "label": "Shared note"}], "Do the receiver’s logs " * 4
        for i in range(1, draw_lots.randint(2, 7)):
            state = draw_lots.choice(["supported", "supported", "possible", "unknown"])
            hop = {
                "verb": " ".join(draw_lots.sample(words, draw_lots.randint(1, 3))),
                "state": state,
            }
            hop["evidence"] = "evidence" if state == "supported" else "description"
            if state != "supported":
                hop["question"] = open_question.strip() + "?"
            if state != "unknown" and draw_lots.random() < 0.7:
                hop["controls"] = finding["mitigations"][:1]
            label = " ".join(draw_lots.sample(words, draw_lots.randint(1, 4)))
            steps.append({"id": f"s{i}", "label": label, "detail": label * 2, "link": hop})
        finding["paths"][0]["chain"] = steps
    data["findings"][1]["title"] = "Ledger " + word_ * 2
    page.set_viewport_size({"width": 1440, "height": 1000})
    make.open(data, budget=20)
    base = page.url.partition("#")[0]
    for width in (1440, 1200, 1024, 900, 768, 390):
        page.set_viewport_size({"width": width, "height": 1000})
        for row in data["findings"]:
            page.goto(base + "#findings/" + row["id"])
            page.locator("#view-finding .crumbs", has_text=row["id"]).wait_for()
            drawn(page, (width, row["id"], "first"))
            page.locator(".control button").first.click()
            drawn(page, (width, row["id"], "toggled"))
            fits(page, (width, row["id"]))

    # Quick choices settle at once. Nothing is left moving and one link is marked.
    page.set_viewport_size({"width": 1440, "height": 1000})
    page.goto(INDEX + "#findings/R-01")
    view = page.locator("#view-finding")
    view.locator(".across").wait_for()
    for i in (0, 2, 1, 0, 2, 1, 2):
        view.locator(".edge").nth(i).click()
    assert view.locator(".wire.on").count() == 1 and view.locator("#sweep").count() <= 1
    page.wait_for_timeout(500)
    assert view.locator("#sweep").count() == 0
    # A finished motion must not replay when the layout changes, or a capture loses the mark.
    page.set_viewport_size({"width": 1440, "height": 1900})
    assert page.evaluate("document.getAnimations().length") == 0
    page.set_viewport_size({"width": 1440, "height": 1000})
    # The line itself takes a click as well as its verb.
    wire = next(w for w in drawn(page, "click")["wires"] if w["link"] == 1)
    box = view.locator(".drawing").bounding_box()
    page.mouse.click(box["x"] + wire["points"][60][0], box["y"] + wire["points"][60][1])
    assert view.locator(".edge").nth(0).get_attribute("aria-pressed") == "true"

    # An unplaced control says so, wherever it is drawn.
    page.goto(INDEX + "#findings/R-03")
    page.locator("#view-finding .crumbs", has_text="R-03").wait_for()
    view.locator("#control-C04").click()
    assert "C04 · Proposed, place not recorded" in text(view.locator(".callout.on"))
    drawn(page, "R-03 with C04")

    # Zooming or turning a tablet redraws the figure. Keyboard focus stays where it was.
    page.goto(INDEX + "#findings/R-01")
    arrive(page, "finding", "Work orders")
    for target in ("#control-C01", ".thread li:nth-child(3) .edge"):
        view.locator(target).focus()
        for width, across in ((390, 0), (1440, 1)):
            page.set_viewport_size({"width": width, "height": 1000})
            expect(view.locator(".across")).to_have_count(across)
            expect(view.locator(target)).to_be_focused()

    # On a phone the whole path comes first. A press opens the evidence at that link and the
    # link stays under the finger. A second press closes it.
    page.set_viewport_size({"width": 390, "height": 844})
    page.goto(INDEX + "#findings/R-02")
    page.locator("#view-finding .crumbs", has_text="R-02").wait_for()
    reading = view.locator(".reading")
    expect(reading).to_be_hidden()
    first, second = view.locator(".edge").nth(0), view.locator(".edge").nth(1)
    first.click()
    assert "reaches" in text(reading) and view.locator("li:nth-child(2) .reading").count() == 1
    second.scroll_into_view_if_needed()
    before = second.bounding_box()["y"]
    second.click()
    assert view.locator("li:nth-child(3) .reading").count() == 1
    assert abs(second.bounding_box()["y"] - before) < 1.5, "the link moved under the finger"
    drawn(page, "phone, open")
    second.click()
    expect(reading).to_be_hidden()
    assert second.get_attribute("aria-pressed") == "false"
    page.set_viewport_size({"width": 1440, "height": 1000})
    page.goto(INDEX + "#findings/R-01")
    page.locator("#view-finding .crumbs", has_text="R-01").wait_for()

    # The yarn starts slack and is pulled in as the reader scrolls. Scrolling back reverses it.
    page.set_viewport_size({"width": 1440, "height": 640})
    page.evaluate("scrollTo(0, 0)")
    page.wait_for_timeout(100)
    sag = lambda: max(p[1] for p in drawn(page, "scroll")["wires"][0]["points"])  # noqa: E731
    line = lambda: drawn(page, "scroll")["wires"][0]["from"][1]  # noqa: E731
    loose = sag() - line()
    page.evaluate("scrollTo(0, 400)")
    page.wait_for_timeout(100)
    settled = sag() - line()
    page.evaluate("scrollTo(0, 0)")
    page.wait_for_timeout(100)
    again = sag() - line()
    assert loose > settled + 3 and abs(again - loose) < 0.1, (loose, settled, again)
    assert page.evaluate("document.getAnimations().length") == 0
    page.set_viewport_size({"width": 1440, "height": 1000})

    # Names, focus and the text version of the chart.
    chooser = page.get_by_role("combobox", name="Assessed path")
    chooser.focus()
    page.keyboard.press("ArrowDown")
    expect(view.locator(".thread li")).to_have_count(3)
    assert page.evaluate("document.activeElement.id") == "path"
    assert page.get_by_role("button", name="Dispatch agent , assessed deployment").count() == 1
    page.goto(INDEX + "#plan")
    arrive(page, "plan")
    slider = page.get_by_role("slider", name="Planned budget")
    assert slider.get_attribute("aria-valuetext") == "5 units"
    assert page.get_by_role("slider", name="Compared with").count() == 1
    spoken = page.locator(".coverage ul.sr li")
    assert text(spoken.nth(0)).endswith(": 3 to 20") and text(spoken.nth(1)).endswith(
        ": 2 and 5 to 20"
    )


def pointer(page):
    """The control label must not sit on top of the link it describes."""
    page.set_viewport_size({"width": 1440, "height": 1000})
    for name in ("R-01", "R-02", "R-04"):
        page.goto(INDEX + "#findings/" + name)
        page.wait_for_timeout(700)
        for button in page.locator(".edge, .knot").all():
            button.click()
            assert "true" == page.evaluate("document.activeElement.getAttribute('aria-pressed')")


def layouts(page, folder):
    """No sideways scrolling, including at 200% zoom, which halves the layout width."""
    views = ["#findings", "#findings/R-01", "#findings/R-04", "#plan", "#inbox", "#examples"]
    for width in [*WIDTHS, 720]:
        page.set_viewport_size({"width": width, "height": 900})
        for view in views:
            page.goto(INDEX + view)
            page.locator("main h1:visible").first.wait_for()
            fits(page, (width, view))
            if view == "#findings/R-01":
                heading = page.get_by_role("heading", name="Exposure path").bounding_box()
                chooser = page.locator("#path").bounding_box()
                beside = chooser["x"] >= heading["x"] + heading["width"]
                # The select is 44px tall and its text sits in the middle.
                below = chooser["y"] + 12 >= heading["y"] + heading["height"]
                assert beside or below, (width, "the path chooser covers its heading")
            if folder and view in views[:4]:
                name = view.strip("#").replace("/", "-")
                page.wait_for_timeout(600)
                page.screenshot(path=Path(folder) / f"{name}-{width}.png")
        page.goto(INBOX)
        fits(page, (width, "inbox"))
        page.locator("#records summary").first.click()
        fits(page, (width, "inbox open"))
        if folder:
            page.screenshot(path=Path(folder) / f"inbox-{width}.png")


def resized(browser):
    """One open page taken through every width and back, with a possible and an unknown drop."""
    for calm in ("no-preference", "reduce"):
        page = browser.new_page(viewport={"width": 1024, "height": 900}, reduced_motion=calm)
        for name in ("R-01", "R-04"):
            page.goto(INDEX + "#findings/" + name)
            page.locator("#view-finding .crumbs", has_text=name).wait_for()
            for width in (1024, 768, 390, 320, 390, 768, 1024):
                page.set_viewport_size({"width": width, "height": 900})
                settle(page)
                where = f"{name}, {width}, {calm}"
                assert drawn(page, where)["across"] == (width > 700), where
                fits(page, where)
        page.close()


def motion(browser):
    page = browser.new_page(viewport={"width": 1440, "height": 1000}, reduced_motion="reduce")
    page.goto(INDEX + "#findings/R-01")
    page.locator(".wire").first.wait_for()
    page.locator(".edge").first.click()
    page.locator("#control-C01").click()
    assert page.locator("#sweep").count() == 0
    assert page.evaluate("document.getAnimations().length") == 0
    # The final state from the start, wherever the figure is on the screen.
    page.set_viewport_size({"width": 1440, "height": 640})
    page.evaluate("scrollTo(0, 0)")
    low = drawn(page, "reduced motion, low on the screen")["wires"][0]["d"]
    page.evaluate("scrollTo(0, 400)")
    page.wait_for_timeout(100)
    assert drawn(page, "reduced motion, scrolled")["wires"][0]["d"] == low
    # Paper gets the numbered list, the question and every control in full.
    page.emulate_media(media="print")
    assert page.locator(".wires:visible").count() == 0
    assert page.locator(".thread li:visible").count() == 4
    assert page.locator(".control .detail:visible").count() == 2
    assert page.locator(".ask:visible").count() == 1
    # A phone keeps the evidence closed until asked. Its printout still carries it.
    page.emulate_media(media="screen")
    page.set_viewport_size({"width": 390, "height": 844})
    page.goto(INDEX + "#findings/R-02")
    page.locator("#view-finding .crumbs", has_text="R-02").wait_for()
    expect(page.locator(".reading")).to_be_hidden()
    page.emulate_media(media="print")
    expect(page.locator(".reading")).to_be_visible()
    page.close()


def main():
    with TemporaryDirectory() as tmp, sync_playwright() as pw:
        folder = os.getenv("SHOTS")
        launch = {"headless": True}
        if os.getenv("CHROME"):
            launch["executable_path"] = os.getenv("CHROME")
        browser = pw.chromium.launch(**launch, downloads_path=tmp)
        context = browser.new_context(viewport={"width": 1440, "height": 1000}, offline=True)
        page = context.new_page()
        if os.getenv("SLOW"):  # Expose races by slowing the page down, for example SLOW=8.
            context.new_cdp_session(page).send(
                "Emulation.setCPUThrottlingRate", {"rate": int(os.environ["SLOW"])}
            )
        page.set_default_timeout(15000)
        problems = []
        page.on("console", lambda m: problems.append(m.text) if m.type == "error" else None)
        page.on("pageerror", lambda e: problems.append(str(e)))
        page.on(
            "request",
            lambda r: (
                None if r.url.startswith(("file:", "blob:", "data:")) else problems.append(r.url)
            ),
        )
        for check in (findings, path, plan, records, inbox, pointer):
            check(page)
            print(check.__name__, "· passed")
        variants(page, tmp)
        print("variants · passed")
        resilience(page, tmp)
        print("resilience · passed")
        layouts(page, folder)
        print("layouts · passed")
        resized(browser)
        print("resized · passed")
        motion(browser)
        print("motion and print · passed")
        assert not problems, problems
        browser.close()


if __name__ == "__main__":
    main()
