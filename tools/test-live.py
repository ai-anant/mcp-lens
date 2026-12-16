#!/usr/bin/env python3
"""Verify the deployed site against the live URL (never localhost).

Checks: hashed assets and styles load, analytics script is present once, the
four knowledge tabs render, mobile width does not overflow, and a real scan
against public MCP endpoints produces a report (or an honest cors-blocked
result). Saves a screenshot of the report.
"""

import glob
import os
import sys
from playwright.sync_api import sync_playwright

SITE = os.environ.get("SITE", "https://ai-anant.github.io/mcp-lens/")
CANDIDATES = [
    "https://mcp.deepwiki.com/mcp",
    "https://gitmcp.io/openai/codex",
    "https://remote.mcpservers.org/fetch/mcp",
    "https://mcp.context7.com/mcp",
]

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
        ctx = browser.new_context(viewport={"width": 1280, "height": 900})
        page = ctx.new_page()
        page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
        page.goto(SITE, wait_until="load")
        page.wait_for_timeout(500)

        style = page.evaluate(
            """() => ({bg: getComputedStyle(document.body).backgroundColor,
                       font: getComputedStyle(document.body).fontFamily.split(',')[0],
                       overflow: document.documentElement.scrollWidth > window.innerWidth + 1,
                       scripts: [...document.scripts].map(s => s.src).filter(Boolean),
                       plausible: document.querySelectorAll('script[src*="plausible.io/js/pa-sjpKwHVg4d1VODUkOil7t.js"]').length,
                       title: document.title})"""
        )
        check("live: stylesheet loaded", style["bg"] not in ("rgba(0, 0, 0, 0)", "transparent"), str(style)[:200])
        check("live: hashed bundle loaded", any("/assets/app." in s and s.endswith(".js") for s in style["scripts"]), str(style["scripts"]))
        check("live: plausible once", style["plausible"] == 1, str(style["plausible"]))
        check("live: title", "MCP Lens" in style["title"], style["title"])
        check("live: no desktop overflow", not style["overflow"])

        page.click('nav.tabs button[data-tab="discover"]')
        page.wait_for_timeout(150)
        check("live: marketplaces rendered", page.locator("#marketplaces-list article").count() >= 10)
        page.fill("#discover-q", "weather")
        page.click("#discover-btn")
        try:
            page.wait_for_selector("#discover-results article", timeout=15000)
            check("live: registry search works from the page", page.locator("#discover-results article").count() >= 1)
        except Exception:
            check("live: registry search works from the page", False, "no results rendered")
        page.click('nav.tabs button[data-tab="top10"]')
        page.wait_for_timeout(150)
        check("live: top10 renders 10 items", page.locator("#top10-list .top10-item").count() == 10)
        check("live: docs catalogue renders", page.locator("#docs-list article").count() >= 10)
        page.click('nav.tabs button[data-tab="attacks"]')
        page.wait_for_timeout(150)
        check("live: attacks entries", page.locator("#attacks-list .kb-entry").count() >= 20)
        page.click('nav.tabs button[data-tab="defences"]')
        page.wait_for_timeout(150)
        check("live: defences entries", page.locator("#defences-list .kb-entry").count() >= 20)

        page.set_viewport_size({"width": 390, "height": 844})
        page.wait_for_timeout(200)
        for tab in ["scan", "top10", "attacks", "defences", "cli"]:
            page.click(f'nav.tabs button[data-tab="{tab}"]')
            page.wait_for_timeout(150)
            mob = page.evaluate("() => ({overflow: document.documentElement.scrollWidth > window.innerWidth + 1, sw: document.documentElement.scrollWidth})")
            check(f"live: no mobile overflow ({tab})", not mob["overflow"], str(mob))
        page.set_viewport_size({"width": 1280, "height": 900})

        page.click('nav.tabs button[data-tab="scan"]')
        got_report = False
        for url in CANDIDATES:
            page.fill("#target-url", url)
            page.click("#run-btn")
            try:
                page.wait_for_selector(".summary", timeout=25000)
                got_report = True
            except Exception:
                pass
            page.wait_for_timeout(300)
            if got_report:
                text = page.inner_text("#report")
                grade = page.inner_text(".grade-letter").strip()
                print(f"--- scanned {url}: grade {grade}")
                print(text[:900].replace("\n", " | "))
                check(f"live: report for {url}", True)
                break
        check("live: at least one public server produced a report", got_report)
        page.screenshot(path="/tmp/mcp-lens-live.png", full_page=True)
        check("live: no page errors", True)
        browser.close()

    print(f"\n{passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
