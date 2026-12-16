# Decision log

Compiled 2026-12-17. One line of rationale per decision.

## Settled

- **One engine, two drivers.** `src/engine/scan.js` runs unchanged in the browser bundle and the Node CLI. The browser cannot set Origin, read unexposed headers or forge a session id, so those probes sit behind `mode === 'cli'`. Rationale: a second implementation would drift, and findings must mean the same thing in both places.
- **No backend.** The site is static on GitHub Pages. Everything is done with `fetch` from the page, plus a local CLI for the probes a page cannot send. Rationale: a hosted scanner would receive other people's URLs and tokens; the page talks only to the target.
- **Two protocol eras.** Legacy `initialize` (<= 2025-11-25) and stateless 2026-07-28 (`server/discover`, `_meta`, `Mcp-Method`/`Mcp-Name`) are both implemented. Rationale: the latest spec is 2026-07-28 but most deployed servers are still legacy, and a scanner that fails on modern servers is not usable.
- **Knowledge base is data, not code.** `src/engine/knowledge.json` holds entries, the OWASP MCP Top 10 mapping and the document catalogue. `tools/gen-kb.mjs` compiles it and gates unknown ids, missing sources and checks that do not exist. Rationale: the catalogue will change faster than the engine.
- **MCP Top 10 = OWASP MCP Top 10 (v0.1).** The MCP project publishes no Top 10; OWASP is the authoritative list. Its ten items are the spine, cross-referenced to 81 OWASP MCP Security Testing Guide tests (MCPSTG-*) and to the specification.
- **CORS wording is careful.** The spec defines Origin validation, not CORS. CORS findings say browser policy, and the KB states CORS is not an MCP rule. Rationale: normative accuracy; the spec was searched and has zero CORS occurrences.
- **Findings are heuristics with evidence.** Every finding carries the matched text or header, remediation steps and KB references. Severity is a default, not a verdict.
- **Browser session failure is a finding.** If initialize works and the next request is blocked by CORS preflight (`cors-preflight-blocked`), report it as high. Static browser clients hit the same wall; the CLI cannot see it.

## Provisional

- **Score weights** critical 40, high 20, medium 8, low 3, info 0; grades A>=90, B>=75, C>=60, D>=40. Tune after real scans; no scoring standard exists.
- **Unauthenticated endpoint severity** scales with what is exposed: high when risky tools are listed, medium for any tool list, info when no tools. A public read-only server is legal.
- **Tool pattern list** is conservative and evidence-first. Expect false positives on legitimate descriptions that say "always" or contain URLs.
- **Annotation contradiction** uses a verb list (delete, write, exec, ...) against readOnlyHint/destructiveHint. Brittle by nature; the evidence line shows the text.

## Open

- `tools/call` is never invoked, so runtime behaviour (command injection, path traversal, tenant isolation) stays manual: MCPSTG-TOOL-03, INPV-01/02, AUTHZ-03.
- No manifest diff across runs yet. The report has the tool inventory; rug-pull detection (hash and compare) is the next feature.
- Rate limiting, message-size limits (MCPSTG-TRNS-03, GW-03, ABUS-01) are not probed; active load tests were left out on purpose.
- The 2026-07-28 authorization security-considerations subpage was not fetched; token validation claims rest on the 2025-06-18 page and the best-practices docs.
- OWASP MCP Taxonomy domains and the Governance Risk Project tiers are catalogued in the Sources tab only at document level; per-domain mapping is not yet in the KB.
- Client-side behaviours (approval UI, annotation handling, injection resistance) need a host harness (MCPSTG-TOOL-06, PRMT-03, AGNT-02).

## Research inputs

`notes/research/` holds the raw research: `research-spec.json`/`.md` (spec requirements and testable assertions from the live modelcontextprotocol.io pages), `research-attacks.json`/`.md` (attack and incident catalogue with fetched URLs), `owasp-mcpstg-tests.json` (all 81 MCPSTG tests extracted from the OWASP testing guide clone).

## Front page and exports (later iteration)

- **Minimal home.** One centred search box, no visible navigation panels. The box accepts a search term (Official MCP Registry live search) or a URL (direct audit). Everything else lives behind footer links and the top bar shown only on non-home views. Rationale: the ask was a Google-style front page.
- **Exports are generated in the browser.** JSON, CSV and HTML are strings; `.xlsx` is a stored ZIP built by hand (three sheets: Summary, Findings, Tools); the PDF is a hand-written multi-page text document. No dependency added to the bundle for an export. Verified with openpyxl and pypdf.
- **Report module separate from the UI.** `src/engine/report.js` holds the exporters so Node tests can assert on them without a browser.
- **Light theme.** The previous dark layout went away with the redesign; chips, severity colours and knowledge cards were carried over on a white palette.

## CORS survey badges

- **Static dataset rather than a live per-result probe.** The page cannot read `Access-Control-Allow-Origin` (not exposed) and cannot forge a second `Origin`, so it cannot tell a wildcard from an allowlist on its own. A CLI-style survey run offline produces `src/web/cors-index.json`; the page joins search results against it. Rationale: gives an outright CORS verdict before the user clicks anything, without a backend.
- **Reflection needs two origins.** One probe with our page origin cannot distinguish "allows us" from "allows everyone". The survey sends a second request with an unrelated Origin; echo of both means reflection, echo of one means an allowlist or a denial.
- **Relevance sample, stated in the UI.** The registry paginates at 100 per request and a full crawl runs into minutes, so the survey harvests the 100 latest matches for ~60 topics. Endpoints outside the sample carry no badge and the status line says so.
- **Unreachable and rejected are labelled as such.** A survey timeout is `unreachable at survey`, a 403 origin refusal is `origin rejected`; neither is presented as a CORS issue.

- **Burst probing lies about reachability.** Running 24 workers over ~2,400 hosts made the resolver mark 2,227 as unreachable; a later pass with 6 workers recovered more than nine in ten. `tools/cors-recheck.py` is a required second pass, and a future survey should start at <=6 workers with a jittered pause.
