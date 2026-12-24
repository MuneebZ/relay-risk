"""Exercise both published pages as an analyst would, with every network request refused.

Run from the repository root. Set CHROME to use an installed browser. Set SHOTS to a
directory to keep the screenshots.
"""

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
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
    page.locator("#view-finding h1").wait_for()
    assert focused(page) == "Closed claims persist in new sessions."
    page.go_back()
    assert rows.count() == 2 and focused(page) == "Closed claims persist in new sessions"
    page.locator("#reset").click()
    page.set_viewport_size({"width": 1024, "height": 500})
    page.locator("#rows a").nth(7).scroll_into_view_if_needed()
    before = page.evaluate("scrollY")
    page.locator("#rows a").nth(7).click()
    assert page.evaluate("scrollY") == 0
    page.go_back()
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
    assert [s.get_attribute("data-in") for s in steps.all()] == [
        None, "supported", "supported", "possible",
    ]  # fmt: skip
    assert "C06 · Proposed" in text(steps.nth(2)) and view.locator(".cut").count() == 1
    reading = view.locator(".reading")
    assert "No direct equipment write" in text(reading) and "Twin trace 17" in text(reading)
    assert "impact and severity" in text(view.locator(".against"))
    assert "canary write stays blocked" in text(view.locator(".proposals"))

    # Removing the preview changes the mark and nothing else.
    strands = view.locator(".strand path")
    lines = [s.get_attribute("d") for s in strands.all()]
    page.get_by_role("button", name="Remove preview").click()
    assert view.locator(".cut").count() == 0 and "Proposed" not in text(view.locator(".thread"))
    assert "original assessment" in text(page.locator("#live"))
    assert [s.get_attribute("d") for s in strands.all()] == lines
    assert "112.1" in text(view.locator(".score"))
    page.locator("#control-C01").click()
    assert "C01 · Proposed" in text(steps.nth(2)) and focused(page) == "Remove preview"

    # Every step and link works from the keyboard.
    view.locator(".edge").nth(2).focus()
    page.keyboard.press("Enter")
    assert "Possible, not observed" in reading.inner_text() or "POSSIBLE" in reading.inner_text()
    assert "Stated consequence" in text(reading) and "safety register" in text(reading)
    view.locator(".knot").nth(1).focus()
    page.keyboard.press("Space")
    assert "Plant engineering" in text(reading)

    view.get_by_text("Inspect the calculation").click()
    assert "8.9 × 10 × 1.00 × 0.90 × 1.40 = 112.1" in text(view)
    page.get_by_label("Access to try").select_option("privileged")
    assert "P0 at 99.7 points, down 12.4" in text(view)

    # The draft path makes no claim about anything that outlives the session.
    page.locator("#path").select_option("draft")
    page.wait_for_function("document.querySelectorAll('.thread li').length === 3")
    left = text(view.locator(".major"))
    for claim in ("shift", "survives", "outlives", "safety check", "new session", "retained note"):
        assert claim not in left.lower(), claim
    assert "This path alone would give 69.3 points" in text(view)

    # Without declared steps, only the stated relationships appear.
    page.goto(INDEX + "#findings/R-02")
    page.wait_for_function("document.querySelector('.score').textContent.includes('104.4')")
    assert "Where it acts on the path is not recorded" in text(view)
    claims = text(view.locator(".claims"))
    assert "team/TEAM-42: 8.7" in claims and "desk/DESK-310: 8.2" in claims
    assert "KEV listed 28 Nov 2026" in claims and "No local evidence recorded" in claims

    page.goto(INDEX + "#findings/R-04")
    page.wait_for_function("document.querySelector('.score').textContent.includes('63.9')")
    gap = view.locator(".thread li").nth(3)
    assert gap.get_attribute("data-in") == "unknown" and gap.locator(".strand").count() == 0
    assert "5.5–7.1" in text(view) and "Reassess by 15 Dec 2026" in text(view)


def plan(page):
    """Compare. A smaller window shows what drops out, who owns it and how to verify it."""
    page.goto(INDEX + "#plan")
    view = page.locator("#view-plan")
    title = view.locator("h1")
    title.wait_for()
    assert text(title) == "Five units would cover both P0 findings. At two, R-01 loses coverage."
    changed = view.locator(".changes .changed")
    assert [text(r.locator("a")) for r in changed.all()] == [
        "Work orders inherit stale instructions",
        "Claims assistant can misroute a case",
    ]
    dropped = text(view.locator("#work > section").first)
    for part in ("Dropped at 2 units", "C06", "3 units", "Plant engineering", "canary write"):
        assert part in dropped, part
    assert "Coverage is a planning assumption" in text(view)
    page.locator("#budget").focus()
    page.keyboard.press("ArrowLeft")
    assert "Four units would cover one of two P0 findings." in text(title)
    page.keyboard.press("Home")
    assert text(title) == "Without effort, nothing is covered. At two, R-02 gains coverage."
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
    assert "Issuers differ: 8.7 by team and 8.2 by desk. Relay uses neither." in text(view)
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


def layouts(page, folder):
    """No sideways scrolling, including at 200% zoom, which halves the layout width."""
    views = ["#findings", "#findings/R-01", "#findings/R-04", "#plan", "#inbox", "#examples"]
    for width in [*WIDTHS, 720]:
        page.set_viewport_size({"width": width, "height": 900})
        for view in views:
            page.goto(INDEX + view)
            page.locator("main h1:visible").first.wait_for()
            fits(page, (width, view))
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


def motion(browser):
    page = browser.new_page(viewport={"width": 1440, "height": 1000}, reduced_motion="reduce")
    page.goto(INDEX + "#findings/R-01")
    page.locator(".strand").first.wait_for()
    assert page.evaluate("document.getAnimations().length") == 0
    page.emulate_media(media="print")
    assert page.locator(".strand:visible").count() == 0
    assert page.locator(".thread li").count() == 4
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
        page.set_default_timeout(4000)
        problems = []
        page.on("console", lambda m: problems.append(m.text) if m.type == "error" else None)
        page.on("pageerror", lambda e: problems.append(str(e)))
        page.on(
            "request",
            lambda r: (
                None if r.url.startswith(("file:", "blob:", "data:")) else problems.append(r.url)
            ),
        )
        for check in (findings, path, plan, records, inbox):
            check(page)
            print(check.__name__, "· passed")
        layouts(page, folder)
        print("layouts · passed")
        motion(browser)
        print("motion and print · passed")
        assert not problems, problems
        browser.close()


if __name__ == "__main__":
    main()
