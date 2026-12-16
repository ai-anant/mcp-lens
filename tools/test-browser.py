#!/usr/bin/env python3
"""Browser verification for the built site.

Runs the headless Chromium against the local `dist/` build while the mock MCP
server is up, exercises the scan flow end to end (browser mode, real CORS),
checks the knowledge tabs, checks the layout at mobile width, and saves a
screenshot.

Usage:
  PORT=9191 node tests/mock-server.mjs &
  python3 -m http.server 8080 --directory dist &
  python3 tools/test-browser.py
"""

import glob
import os
import sys
from playwright.sync_api import sync_playwright

SITE = os.environ.get("SITE", "http://127.0.0.1:8080/")
MOCK = os.environ.get("MOCK", "http://127.0.0.1:9191")
SHOT = "/tmp/mcp-lens.png"


def find_chrome():
    if os.environ.get("CHROME_BIN"):
        return os.environ["CHROME_BIN"]
    hits = glob.glob(os.path.expanduser("~/.cache/ms-playwright/chromium_headless_shell-*/chrome-linux/headless_shell"))
    if not hits:
        hits = glob.glob(os.path.expanduser("~/.cache/ms-playwright/chromium-*/chrome-linux/chrome"))
    return hits[0] if hits else None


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
    exe = find_chrome()
    console_errors = []
    page_errors = []
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=exe, args=["--no-sandbox", "--disable-gpu"])
        ctx = browser.new_context(viewport={"width": 1280, "height": 900})
        page = ctx.new_page()
        page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
        page.on("pageerror", lambda e: page_errors.append(str(e)))
        page.goto(SITE, wait_until="load")
        page.wait_for_timeout(400)

        style = page.evaluate(
            """() => ({bg: getComputedStyle(document.body).backgroundColor,
                       font: getComputedStyle(document.body).fontFamily.split(',')[0],
                       overflow: document.documentElement.scrollWidth > window.innerWidth + 1,
                       css: [...document.styleSheets].filter(s => s.href).map(s => s.href.split('/').pop()),
                       plausible: document.querySelectorAll('script[src*="plausible.io/js/pa-sjpKwHVg4d1VODUkOil7t.js"]').length,
                       title: document.title})"""
        )
        check("stylesheet loaded (bg not transparent)", style["bg"] not in ("rgba(0, 0, 0, 0)", "transparent"), str(style))
        check("plausible script present once", style["plausible"] == 1, str(style["plausible"]))
        check("hashed css referenced", any(n.startswith("app.") for n in style["css"]), str(style["css"]))
        check("title set", "MCP" in style["title"], style["title"])
        check("no horizontal overflow at 1280px", not style["overflow"])

        # Top 10 tab
        page.click('nav.tabs button[data-tab="top10"]')
        page.wait_for_timeout(150)
        check("top10 view visible", page.is_visible("#view-top10"))
        check("top10 lists 10 items", page.locator("#top10-list .top10-item").count() == 10)
        check("docs catalogue has 10+ cards", page.locator("#docs-list article").count() >= 10)

        # Attacks tab
        page.click('nav.tabs button[data-tab="attacks"]')
        page.wait_for_timeout(150)
        check("attacks view visible", page.is_visible("#view-attacks"))
        n_entries = page.locator("#attacks-list .kb-entry").count()
        check("attacks renders knowledge entries", n_entries >= 20, f"{n_entries}")
        check("category nav has links", page.locator("#attacks-nav a").count() >= 6)

        # Defences tab
        page.click('nav.tabs button[data-tab="defences"]')
        page.wait_for_timeout(150)
        check("defences view visible", page.is_visible("#view-defences"))
        check("defences renders same count", page.locator("#defences-list .kb-entry").count() == n_entries)

        # Discover tab: marketplace cards + live registry search
        page.click('nav.tabs button[data-tab="discover"]')
        page.wait_for_timeout(150)
        check("discover view visible", page.is_visible("#view-discover"))
        check("marketplaces rendered", page.locator("#marketplaces-list article").count() >= 10)
        page.fill("#discover-q", "notion")
        page.click("#discover-btn")
        page.wait_for_selector("#discover-results article", timeout=15000)
        page.wait_for_timeout(300)
        n_res = page.locator("#discover-results article").count()
        check("registry search returns results", n_res >= 1, f"{n_res}")
        status = page.inner_text("#discover-status")
        check("registry status mentions endpoint counts", "hosted endpoint" in status, status)
        res_text = page.inner_text("#discover-results")
        check("results show endpoint or package info", ("Hosted endpoints" in res_text) or ("Distributed as" in res_text), res_text[:200])

        # CLI tab
        page.click('nav.tabs button[data-tab="cli"]')
        page.wait_for_timeout(150)
        check("cli view visible", page.is_visible("#view-cli"))
        check("cli shows command block", "node src/cli.js" in page.inner_text("#view-cli"))

        # Scan flow (browser mode) against the vulnerable mock server
        page.click('nav.tabs button[data-tab="scan"]')
        page.fill("#target-url", f"{MOCK}/vuln/mcp?browser=1")
        page.click("#run-btn")
        page.wait_for_selector(".summary", timeout=20000)
        page.wait_for_timeout(300)
        grade = page.inner_text(".grade-letter").strip()
        check("scan returns a summary grade", grade in list("ABCDF"), grade)
        check("mock vulnerable server grades F", grade == "F", grade)
        cards = page.locator(".findings .finding").count()
        check("findings rendered", cards >= 8, f"{cards}")
        report_text = page.inner_text("#report")
        check("tool poisoning finding present", "Tool description contains prompt-injection" in report_text)
        check("unauthenticated finding present", "No authentication on the MCP endpoint" in report_text)
        check("plain HTTP finding present", "served over plain HTTP" in report_text)
        check("evidence block present", page.locator(".f-body pre").count() >= 3)
        check("remediation lists present", page.locator(".f-body ul li").count() >= 10)
        check("not-tested note present", "not tested in browser mode" in report_text.lower())
        check("tool inventory present", "Tool inventory" in report_text)
        check("no page errors during scan", len(page_errors) == 0, str(page_errors))

        # Knowledge link from a finding
        first_kb = page.locator(".f-kb button").first
        if first_kb.count():
            first_kb.click()
            page.wait_for_timeout(400)
            check("finding kb link switches to attacks", page.is_visible("#view-attacks"))

        # Screenshot at desktop width of report
        page.click('nav.tabs button[data-tab="scan"]')
        page.wait_for_timeout(200)
        page.screenshot(path=SHOT, full_page=True)

        # Mobile width checks
        page.set_viewport_size({"width": 390, "height": 844})
        page.wait_for_timeout(250)
        mob = page.evaluate("() => ({overflow: document.documentElement.scrollWidth > window.innerWidth + 1, w: window.innerWidth, sw: document.documentElement.scrollWidth})")
        check("no horizontal overflow at 390px (scan)", not mob["overflow"], str(mob))
        for tab in ["discover", "top10", "attacks", "defences", "cli"]:
            page.click(f'nav.tabs button[data-tab="{tab}"]')
            page.wait_for_timeout(120)
            mob = page.evaluate("() => ({overflow: document.documentElement.scrollWidth > window.innerWidth + 1, sw: document.documentElement.scrollWidth})")
            check(f"no horizontal overflow at 390px ({tab})", not mob["overflow"], str(mob))

        # Fresh visit to an already scanned report is not preserved on reload; just verify empty state exists
        page.goto(SITE + "?fresh=1#scan", wait_until="load")
        check("empty state visible on fresh load", page.is_visible("#empty-state"))

        check("no console errors", len(console_errors) == 0, str(console_errors))
        browser.close()

    print(f"\n{passed} passed, {failed} failed")
    print(f"screenshot: {SHOT}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
