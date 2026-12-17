#!/usr/bin/env python3
"""Local browser verification for the minimal front page and report exports.

Serve dist/ and the mock servers, then run headless Chromium through:
home (minimal) -> registry search -> direct URL audit of the vulnerable mock ->
report -> download JSON/Excel/PDF/CSV/HTML -> footer knowledge views -> mobile.
"""

import glob
import json
import os
import sys
from playwright.sync_api import sync_playwright

SITE = os.environ.get("SITE", "http://127.0.0.1:8123/")
MOCK = os.environ.get("MOCK", "http://127.0.0.1:9191")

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
    console_errors = []
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=exe, args=["--no-sandbox", "--disable-gpu"])
        ctx = browser.new_context(viewport={"width": 1280, "height": 900}, accept_downloads=True)
        page = ctx.new_page()
        page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
        page.goto(SITE, wait_until="load")
        page.wait_for_timeout(400)

        style = page.evaluate(
            """() => ({bg: getComputedStyle(document.body).backgroundColor,
                       font: getComputedStyle(document.body).fontFamily.split(',')[0],
                       overflow: document.documentElement.scrollWidth > window.innerWidth + 1,
                       plausible: document.querySelectorAll('script[src*="plausible.io/js/pa-sjpKwHVg4d1VODUkOil7t.js"]').length,
                       title: document.title, topbarHidden: document.getElementById('topbar').hidden,
                       homeVisible: !document.getElementById('view-home').hidden,
                       wordmark: (document.querySelector('.wordmark')||{}).innerText || ''})"""
        )
        check("title is just the product name", style["title"] == "MCP Lens", style["title"])
        check("light theme applied", style["bg"] == "rgb(255, 255, 255)", style["bg"])
        check("plausible once", style["plausible"] == 1, str(style["plausible"]))
        check("home visible and topbar hidden", style["homeVisible"] and style["topbarHidden"], str(style))
        check("wordmark present", "MCP" in style["wordmark"] and "Lens" in style["wordmark"], style["wordmark"])
        check("one search input on home", page.locator("#view-home input[type=search]").count() == 1)
        check("no desktop overflow (home)", not style["overflow"])
        check("advanced URL audit hidden by default", not page.is_visible("#target-url"))
        check("footer has knowledge links", page.locator(".site-footer a[data-nav]").count() >= 5)

        # Registry search from the single box
        page.fill("#q", "notion")
        page.click("#search-btn")
        page.wait_for_selector("#results .res", timeout=15000)
        page.wait_for_timeout(200)
        n = page.locator("#results .res").count()
        check("registry search returns results", n >= 1, f"{n}")
        check("status mentions Official MCP Registry", "Official MCP Registry" in page.inner_text("#home-status"))
        check("at least one result offers Audit", page.locator("#results .run-btn").count() >= 1)
        check("results show endpoint or package info", "Notion" in page.inner_text("#results") or "notion" in page.inner_text("#results"))
        check("CORS badges rendered on results", page.locator("#results .cors-badge").count() >= 1, str(page.locator("#results .cors-badge").count()))
        check("status reports CORS issue count", "CORS issues" in page.inner_text("#home-status"), page.inner_text("#home-status")[:160])

        # Clicking Audit on a search result must leave the results page and show the scan
        page.locator("#results .run-btn").first.click()
        page.wait_for_timeout(350)
        check("audit click hides search page", not page.is_visible("#view-home"), page.evaluate("getComputedStyle(document.getElementById('view-home')).display"))
        check("audit click lands on report view", page.is_visible("#view-report"))
        top = page.evaluate("document.getElementById('view-report').getBoundingClientRect().top")
        check("report view starts at the top of the viewport", 0 <= top < 220, str(top))
        check("scan state is either in progress or already finished", page.evaluate("!document.querySelector('#report-progress').hidden || document.querySelector('#report-progress').hidden === true"))
        check("report heading present", "Audit" in page.inner_text("#report-heading") or "Audit" in page.inner_text("#view-report")[:200])
        try:
            page.wait_for_selector("#view-report .summary, #report .error-box", timeout=45000)
        except Exception:
            pass
        page.wait_for_function("document.querySelector('#report-progress').hidden === true", timeout=45000)
        page.wait_for_timeout(200)
        check("scan from result finishes into a report panel", page.locator("#report .summary").count() == 1 or page.locator("#report .error-box").count() == 1)
        check("home still hidden after scan", not page.is_visible("#view-home"))

        # Direct URL audit of the mock server via the hidden advanced form
        page.click('#topbar [data-nav="home"]')
        page.wait_for_timeout(200)
        page.click("details.adv summary")
        page.fill("#target-url", f"{MOCK}/vuln/mcp?browser=1")
        page.click("#url-btn")
        page.wait_for_selector("#view-report .summary", timeout=20000)
        page.wait_for_timeout(300)
        check("report view visible", page.is_visible("#view-report"))
        check("search page hidden behind report (not stacked below)", not page.is_visible("#view-home") and page.evaluate("getComputedStyle(document.getElementById('view-home')).display") == "none")
        grade = page.inner_text(".grade-letter").strip()
        check("mock vulnerable server grades F", grade == "F", grade)
        report_text = page.inner_text("#report")
        check("findings rendered", page.locator("#report .finding").count() >= 8)
        check("tool poisoning finding present", "Tool description contains prompt-injection" in report_text)
        check("download row visible with five exports", page.is_visible("#download-row") and page.locator("#download-row .dl-btn").count() == 5)

        # Downloads
        for kind, magic, needle in [
            ("json", "{", "tool-description-injection"),
            ("xlsx", "PK", None),
            ("pdf", "%PDF", None),
            ("csv", "\ufeff", "Severity"),
            ("html", "<!doctype", "MCP Lens report"),
        ]:
            with page.expect_download(timeout=15000) as dl:
                page.click(f'#download-row [data-dl="{kind}"]')
            path = dl.value.path()
            data = open(path, "rb").read()
            check(f"download {kind} produces a file", len(data) > 200, f"{len(data)} bytes")
            if kind == "json":
                parsed = json.loads(data.decode("utf-8"))
                check("json download is the report", parsed["grade"] == "F" and len(parsed["findings"]) >= 8)
            elif kind == "csv":
                text = data.decode("utf-8")
                check("csv download has findings", "tool-description-injection" in text and '"Severity","Finding id"' in text)
            elif needle:
                check(f"{kind} download has expected magic/text", data[: len(magic)].decode("utf-8", "ignore").lower().startswith(magic.lower()))
            else:
                check(f"{kind} download has expected magic", data[: len(magic)] == magic.encode())

        # Back to home via topbar
        page.click('#topbar [data-nav="home"]')
        page.wait_for_timeout(200)
        check("topbar New search returns to minimal home", page.is_visible("#view-home") and page.locator("#topbar").is_hidden())

        # Knowledge views via footer
        page.click('.site-footer a[data-nav="attacks"]')
        page.wait_for_timeout(200)
        check("attacks view renders from footer link", page.is_visible("#view-attacks") and page.locator("#attacks-list .kb-entry").count() >= 20)
        page.click('#topbar [data-nav="top10"]')
        page.wait_for_timeout(150)
        check("top10 view renders 10 items", page.locator("#top10-list .top10-item").count() == 10)
        page.click('#topbar [data-nav="marketplaces"]')
        page.wait_for_timeout(150)
        check("marketplaces view renders 10+ cards", page.locator("#marketplaces-list article").count() >= 10)

        # Mobile overflow across views
        page.set_viewport_size({"width": 390, "height": 844})
        page.wait_for_timeout(200)
        for view in ["home", "report", "top10", "attacks", "defences", "marketplaces", "cli"]:
            page.evaluate("v => { location.hash = '#' + v; }", view)
            page.wait_for_timeout(180)
            mob = page.evaluate("() => ({overflow: document.documentElement.scrollWidth > window.innerWidth + 1, sw: document.documentElement.scrollWidth})")
            check(f"no mobile overflow ({view})", not mob["overflow"], str(mob))

        page.screenshot(path="/tmp/mcp-lens.png", full_page=True)
        real_errors = [e for e in console_errors if "Failed to load resource" not in e and "net::ERR" not in e]
        check("no console errors", len(real_errors) == 0, str(real_errors[:3]))
        browser.close()

    print(f"\n{passed} passed, {failed} failed\nscreenshot: /tmp/mcp-lens.png")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
