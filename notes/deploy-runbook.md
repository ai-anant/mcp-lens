# Deploy runbook

Site: https://ai-anant.github.io/mcp-lens/ (repo `ai-anant/mcp-lens`, branch `gh-pages`).

1. `npm run kb` — compile knowledge.json and run KB gates.
2. `npm test` — 32 engine tests against the mock servers.
3. `npm run build` — bundle to `dist/`, hash asset names, run gates (analytics exactly once, no placeholders, no localhost links, engine present).
4. Optional local browser gate: serve `dist/` and run `python3 tools/test-browser.py` with `SITE=` pointing at it and the mock server on `PORT=9191`.
5. Publish `dist/` to an orphan `gh-pages` branch from a throwaway directory (`.nojekyll` included). Pages publishes from the branch; no Actions workflow, so the token does not need `workflow` scope.
6. Wait for `GET /repos/ai-anant/mcp-lens/pages/builds/latest` to report `built`, then verify against the live URL (never localhost): `curl -s <url> | grep -c plausible.io/js` must be 1; computed body background must not be transparent; mobile width 390px must not overflow.

## Traps seen in this build

- Port 8080 on the build host is taken by an unrelated service that returns JSON. A local `http.server` on 8080 fails to bind and the test silently reads the wrong app (empty title, no CSS). Use a free port and assert on the title first.
- `pkill -f "tests/mock-server.mjs"` matches its own command line and kills the shell. Use a bracket pattern.
- `innerText` returns CSS-transformed text. The "Not tested in browser mode" heading is uppercased by CSS, so substring checks must be case-insensitive.
- The vulnerable mock server's preflight deliberately allows only content-type and authorization. Browser mode stops there and reports `cors-preflight-blocked`; the `?browser=1` variant relaxes the headers so the browser test can reach the tool analysis.
- A page served over HTTP can reach a loopback mock; the production page is HTTPS, so scanning plain-HTTP targets from the live site is blocked as mixed content and shows as `tls-missing` plus a network failure.
