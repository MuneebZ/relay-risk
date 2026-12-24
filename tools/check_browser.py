"""Optional Playwright smoke test. Run from the repository root."""

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from playwright.sync_api import sync_playwright

with TemporaryDirectory() as tmp, sync_playwright() as pw:
    launch = {"headless": True}
    if os.getenv("CHROME"):
        launch["executable_path"] = os.getenv("CHROME")
    browser = pw.chromium.launch(**launch)
    page = browser.new_page(viewport={"width": 1440, "height": 1040}, device_scale_factor=1)
    errors = []
    page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
    page.on("pageerror", lambda err: errors.append(str(err)))
    page.on(
        "request",
        lambda r: errors.append(r.url) if not r.url.startswith(("file:", "blob:")) else None,
    )
    page.set_default_timeout(2500)
    page.goto(Path("docs/index.html").resolve().as_uri())

    page.screenshot(path=os.path.join(tmp, "desktop.png"))

    assert page.locator("#rows button").count() == 9
    page.get_by_role("button", name="OT", exact=True).click()
    assert page.locator("#rows button").count() == 2
    page.locator("#access").select_option("authenticated")
    assert page.locator("#rows button").count() == 1
    page.locator("#reach").select_option("isolated")
    assert page.locator("#rows button").count() == 0
    page.locator("#reset").click()
    page.get_by_text("What if access changes?").click()
    page.get_by_label("Scenario access").select_option("privileged")
    assert "99.7" in page.locator("#detail").inner_text()
    page.locator("#search").fill("R-04")
    assert "5.5–7.1" in page.locator("#detail").inner_text()
    page.locator("#reset").click()
    page.locator("#planTab").click()
    page.screenshot(path=os.path.join(tmp, "planner.png"))
    assert "3 findings covered" in page.locator("#plan").inner_text()
    page.locator("#bars button").nth(0).click()
    assert "0 findings covered" in page.locator("#plan").inner_text()
    with page.expect_download() as export:
        page.locator("#export").click()
    assert json.loads(export.value.path().read_bytes())["budget"] == 0
    page.locator("#method").click()
    page.keyboard.press("Escape")
    page.locator("#mapTab").click()
    assert page.locator(".stage").count() == 4
    for i in range(4):
        page.locator("#patterns button").nth(i).click()
        assert page.locator(".verify").count() == 4
    page.get_by_label("Finding to trace").select_option("1")
    assert "Supplier gateway" in page.locator("#handoff").inner_text()
    page.locator("#patterns button").first.click()
    page.screenshot(path=os.path.join(tmp, "exposure.png"))
    for width in [1440, 1200, 1024, 986, 900, 768, 650, 390, 320]:
        page.set_viewport_size({"width": width, "height": 920})
        for tab in ["#planTab", "#mapTab", "#queueTab"]:
            page.locator(tab).click()
            assert page.locator("body").evaluate("e=>e.scrollWidth<=innerWidth"), (width, tab)
        assert page.locator("#search").bounding_box()["width"] >= 140
        if width == 390:
            page.screenshot(path=os.path.join(tmp, "mobile.png"))

    page.goto(Path("docs/inbox.html").resolve().as_uri())
    assert "24 December 2026" in page.locator("#warnings").inner_text()
    assert page.locator("#records details").count() == 25
    page.locator("#next").click()
    assert page.locator("#records details").count() == 5
    page.locator("#search").fill("CVE-2026-156442")
    assert page.locator("#records details").count() == 1
    page.locator("#records summary").first.click()
    page.locator("#records .fix").first.wait_for()
    link = page.locator("#records a")
    assert link.get_attribute("href").startswith("https://www.cisa.gov/")
    assert link.get_attribute("rel") == "noopener noreferrer"
    page.locator("#reset").click()
    assert page.locator("body").evaluate("e=>e.scrollWidth<=innerWidth")
    for width in [320, 390, 768, 1024, 1440]:
        page.set_viewport_size({"width": width, "height": 900})
        assert page.locator("body").evaluate("e=>e.scrollWidth<=innerWidth"), width
        assert page.locator("#search").bounding_box()["width"] >= 140
    page.locator("#health").click()
    assert "CISA" in page.locator("#about").inner_text()
    assert "1867" in page.locator("#about").inner_text()
    page.keyboard.press("Escape")
    assert page.evaluate(
        "[probability(0),probability(0.00001),probability(0.99999),probability(1)]"
    ) == ["0.00%", "<0.01%", ">99.99%", "100.00%"]
    assert not errors
    browser.close()
