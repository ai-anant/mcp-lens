#!/usr/bin/env python3
"""Verify the deployed site against the live URL.

Home is checked as a minimal search page, registry search is exercised from the
single box, a direct URL audit of a public MCP server produces a report with
download buttons (JSON download parsed), the footer knowledge links work and
no view overflows at mobile width.
"""

import glob
import json
import os
import sys
from playwright.sync_api import sync_playwright

SITE = os.environ.get("SITE", "https://ai-anant.github.io/mcp-lens/?cb=live")
PUBLIC_MCP = os.environ.get("PUBLIC_MCP", "https://mcp.deepwiki.com/mcp")

passed = 0
failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"ok   {name}")
    else:
        failed += 1
        print(f"FAIL {name} {detail}")


def main():
    hits = glob.glob(os.path.expanduser("~/.cache/ms-playwright/chromium_headless_shell-*/chrome-linux/headless_shell"))
    exe = hits[0] if hits else None
    errors = []
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=exe, args=["--no-sandbox", "--disable-gpu"])
        ctx = browser.new_context(viewport={"width": 1280, "height": 900}, accept_downloads=True)
        page = ctx.new_page()
        page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
        page.goto(SITE, wait_until="load")
        page.wait_for_timeout(400)

        style = page.evaluate(
            """() => ({bg: getComputedStyle(document.body).backgroundColor,
                       overflow: document.documentElement.scrollWidth > window.innerWidth + 1,
                       plausible: document.querySelectorAll('script[src*="plausible.io/js/pa-sjpKwHVg4d1VODUkOil7t.js"]').length,
                       title: document.title, topbarHidden: document.getElementById('topbar').hidden,
                       homeVisible: !document.getElementById('view-home').hidden,
                       css: [...document.styleSheets].filter(s => s.href).map(s => s.href.split('/').pop())})"""
        )
        check("live: title MCP Lens", style["title"] == "MCP Lens", style["title"])
        check("live: white background (stylesheet loaded)", style["bg"] == "rgb(255, 255, 255)", style["bg"])
        check("live: hashed css loaded", any(c.startswith("app.") for c in style["css"]), str(style["css"]))
        check("live: plausible once", style["plausible"] == 1)
        check("live: home only, topbar hidden", style["homeVisible"] and style["topbarHidden"])
        check("live: no overflow on home", not style["overflow"])

        # Registry search
        page.fill("#q", "notion")
        page.click("#search-btn")
        page.wait_for_selector("#results .res", timeout=20000)
        page.wait_for_timeout(200)
        check("live: registry search returns results", page.locator("#results .res").count() >= 1)
        check("live: status mentions registry", "Official MCP Registry" in page.inner_text("#home-status"))
        check("live: results offer Audit buttons", page.locator("#results .run-btn").count() >= 1)
        check("live: CORS badges on results", page.locator("#results .cors-badge").count() >= 1, str(page.locator("#results .cors-badge").count()))
        check("live: status reports CORS issue count", "CORS issues" in page.inner_text("#home-status"), page.inner_text("#home-status")[:180])

        # Clicking Audit on a result must leave the search page for the report view
        page.locator("#results .run-btn").first.click()
        page.wait_for_timeout(400)
        check("live: audit click hides search page", not page.is_visible("#view-home"), page.evaluate("getComputedStyle(document.getElementById('view-home')).display"))
        check("live: audit click shows report view", page.is_visible("#view-report"))
        top = page.evaluate("document.getElementById('view-report').getBoundingClientRect().top")
        check("live: report view starts at top of viewport", 0 <= top < 240, str(top))
        check("live: report heading present", "Audit" in page.inner_text("#view-report")[:200])
        page.wait_for_function("document.querySelector('#report-progress').hidden === true", timeout=60000)
        page.wait_for_timeout(300)
        check("live: scan from result ends in report panel", page.locator("#report .summary").count() == 1 or page.locator("#report .error-box").count() == 1)
        page.click('#topbar [data-nav="home"]')
        page.wait_for_timeout(200)

        # Direct audit of a public endpoint
        page.click("details.adv summary")
        page.fill("#target-url", PUBLIC_MCP)
        page.click("#url-btn")
        page.wait_for_selector("#view-report .summary", timeout=30000)
        page.wait_for_timeout(300)
        grade = page.inner_text(".grade-letter").strip()
        check("live: public MCP server report rendered with a grade", grade in list("ABCDF"), grade)
        check("live: download row has five exports", page.locator("#download-row .dl-btn").count() == 5, str(page.locator('#download-row .dl-btn').count()))
        with page.expect_download(timeout=15000) as dl:
            page.click('#download-row [data-dl="json"]')
        parsed = json.loads(open(dl.value.path(), "rb").read().decode("utf-8"))
        check("live: JSON download parses and matches the report", parsed.get("grade") == grade and parsed.get("url") == PUBLIC_MCP, f"grade {parsed.get('grade')}")

        # Footer knowledge links
        page.click('#topbar [data-nav="home"]')
        page.wait_for_timeout(150)
        page.click('.site-footer a[data-nav="attacks"]')
        page.wait_for_timeout(250)
        check("live: attacks view renders entries", page.locator("#attacks-list .kb-entry").count() >= 20)
        page.click('#topbar [data-nav="marketplaces"]')
        page.wait_for_timeout(200)
        check("live: marketplaces view renders", page.locator("#marketplaces-list article").count() >= 10)

        page.set_viewport_size({"width": 390, "height": 844})
        page.wait_for_timeout(200)
        for view in ["home", "report", "top10", "attacks", "defences", "marketplaces", "cli"]:
            page.evaluate("v => { location.hash = '#' + v; }", view)
            page.wait_for_timeout(180)
            mob = page.evaluate("() => ({overflow: document.documentElement.scrollWidth > window.innerWidth + 1})")
            check(f"live: no mobile overflow ({view})", not mob["overflow"], str(mob))

        real_errors = [e for e in errors if "Failed to load resource" not in e and "net::ERR" not in e]
        check("live: no console errors", len(real_errors) == 0, str(real_errors[:2]))
        browser.close()

    print(f"\n{passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
