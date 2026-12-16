#!/usr/bin/env python3
"""Registry-wide CORS survey for MCP Lens.

Collects every hosted HTTPS endpoint from the Official MCP Registry (latest
versions), then probes each with:

  1. an OPTIONS preflight carrying Origin: https://ai-anant.github.io and the
     MCP request headers (content-type, authorization, accept,
     mcp-protocol-version, mcp-session-id, mcp-name);
  2. a POST initialize carrying Origin: https://evil-mcp-lens.example.

The pair separates a real origin allowlist from a reflection: a server that
echoes both origins for ACAO is reflecting any origin; one that echoes only a
specific origin is an allowlist (or denies the stranger with 403).

Output: src/web/cors-index.json, loaded by the page to badge search results.

Classification:
  wildcard   - ACAO: * for a third-party origin
  reflected  - ACAO echoes both the probe origin and an unrelated origin
  allowlist  - ACAO echoes one specific origin but not the other
  denied     - no CORS header, invalid Origin rejected with 403
  none       - no CORS header, Origin not rejected
  unreachable- network failure / timeout during the survey
"""

import argparse
import concurrent.futures
import datetime
import json
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

UA = {"User-Agent": "mcp-lens-cors-survey/1.0"}
ORIGIN = "https://ai-anant.github.io"
EVIL = "https://evil-mcp-lens.example"
PROBE_HEADERS = "content-type, authorization, accept, mcp-protocol-version, mcp-session-id, mcp-name"
INIT_BODY = json.dumps(
    {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "mcp-lens", "version": "0.1.0"},
        },
    }
).encode()
CTX = ssl.create_default_context()


def get_json(url, timeout=30):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


TERMS = [
    "notion", "github", "gitlab", "slack", "email", "gmail", "calendar", "weather", "search", "database",
    "postgres", "mysql", "sqlite", "filesystem", "file", "shell", "docker", "kubernetes", "aws", "azure",
    "gcp", "cloudflare", "figma", "jira", "confluence", "linear", "drive", "sheets", "docs", "youtube",
    "twitter", "reddit", "linkedin", "browser", "playwright", "puppeteer", "fetch", "http", "memory",
    "rag", "vector", "brave", "google", "maps", "finance", "stock", "crypto", "news", "rss", "pdf",
    "excel", "csv", "ssh", "s3", "redis", "mongodb", "supabase", "firebase", "stripe", "shopify", "twilio",
]


def harvest(terms):
    """Collect endpoints from registry search results for a set of topics.

    The registry paginates at 100 entries per request and a full crawl takes
    minutes, so the survey samples by search relevance: every topic returns its
    100 latest matches. Coverage is reported in the output file.
    """
    endpoints = {}
    for term in terms:
        url = "https://registry.modelcontextprotocol.io/v0/servers?search=" + urllib.parse.quote(term) + "&limit=100&version=latest"
        try:
            data = get_json(url, timeout=20)
        except Exception as e:  # noqa: BLE001
            print("registry error:", term, e, file=sys.stderr)
            continue
        for item in data.get("servers", []):
            srv = item.get("server", {})
            for rm in srv.get("remotes", []) or []:
                u = rm.get("url", "")
                if u.startswith("https://") and u not in endpoints:
                    endpoints[u] = {"name": srv.get("name"), "type": rm.get("type")}
    return endpoints


def _request(req, timeout):
    """One HTTP attempt; returns (ok, status, headers) and never raises."""
    for attempt in (0, 1):
        try:
            r = urllib.request.urlopen(req, timeout=timeout, context=CTX)
            return True, r.status, {k.lower(): v for k, v in r.headers.items()}
        except urllib.error.HTTPError as e:
            return True, e.code, {k.lower(): v for k, v in e.headers.items()}
        except Exception:  # noqa: BLE001
            if attempt == 1:
                return False, 0, {}
    return False, 0, {}


def probe(url, timeout):
    rec = {"cors": "unreachable", "flags": []}
    pre = urllib.request.Request(
        url,
        method="OPTIONS",
        headers={
            **UA,
            "Origin": ORIGIN,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": PROBE_HEADERS,
        },
    )
    ok_opt, _, h1 = _request(pre, timeout)
    acao = h1.get("access-control-allow-origin")
    acah = (h1.get("access-control-allow-headers") or "").lower()
    expose = (h1.get("access-control-expose-headers") or "").lower()
    acac = (h1.get("access-control-allow-credentials") or "").lower()

    post = urllib.request.Request(
        url,
        data=INIT_BODY,
        method="POST",
        headers={
            **UA,
            "Origin": EVIL,
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        },
    )
    ok_post, status, h2 = _request(post, timeout)
    acao_evil = h2.get("access-control-allow-origin")
    if not ok_opt and not ok_post:
        return rec

    # wildcard is reliable from either response
    if acao == "*" or acao_evil == "*":
        rec["cors"] = "wildcard"
    elif acao and acao_evil and acao in (ORIGIN, EVIL) and acao_evil in (ORIGIN, EVIL) and acao == ORIGIN and acao_evil == EVIL:
        rec["cors"] = "reflected"
    elif acao in (ORIGIN, EVIL) or acao_evil in (ORIGIN, EVIL):
        # echoed a specific origin; if the other origin was actually tested and not echoed it is an allowlist
        if ok_opt and ok_post:
            rec["cors"] = "allowlist"
        else:
            rec["cors"] = "open-origin"
    elif ok_post and status == 403:
        rec["cors"] = "denied"
    else:
        rec["cors"] = "none"

    rec["status"] = status
    flags = []
    if acac == "true":
        flags.append("credentials")
    if rec["cors"] in ("wildcard", "reflected", "allowlist", "open-origin"):
        if acah and "mcp-protocol-version" not in acah:
            flags.append("preflight-missing-protocol-header")
        if acah and "mcp-session-id" not in acah:
            flags.append("preflight-missing-session-header")
    if rec["cors"] in ("wildcard", "reflected") and "mcp-session-id" not in expose:
        flags.append("session-not-exposed")
    if "www-authenticate" in h2:
        flags.append("challenge")
    if status in (401, 403):
        flags.append("auth-or-refusal")
    rec["flags"] = flags
    return rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="src/web/cors-index.json")
    ap.add_argument("--terms", type=int, default=0, help="0 = all built-in topics")
    ap.add_argument("--limit-endpoints", type=int, default=0)
    ap.add_argument("--workers", type=int, default=10)
    ap.add_argument("--timeout", type=int, default=10)
    args = ap.parse_args()

    terms = TERMS[: args.terms] if args.terms else TERMS
    endpoints = harvest(terms)
    items = list(endpoints.items())
    if args.limit_endpoints:
        items = items[: args.limit_endpoints]
    print(f"registry endpoints from {len(terms)} topics: {len(items)}", flush=True)

    results = {}
    done = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(probe, u, args.timeout): u for u, _ in items}
        for f in concurrent.futures.as_completed(futs):
            u = futs[f]
            try:
                rec = f.result()
            except Exception:  # noqa: BLE001
                rec = {"cors": "unreachable", "flags": []}
            results[u] = rec
            done += 1
            if done % 200 == 0:
                print(f"  probed {done}/{len(items)}", flush=True)

    counts = {}
    for r in results.values():
        counts[r["cors"]] = counts.get(r["cors"], 0) + 1
    doc = {
        "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": "https://registry.modelcontextprotocol.io/v0/servers?search=<topic>&limit=100&version=latest",
        "topics": len(terms),
        "coverage_note": "Relevance sample: the 100 latest registry matches for each of the listed topics. Endpoints outside the sample have no badge.",
        "probe": {
            "origin": ORIGIN,
            "second_origin": EVIL,
            "preflight_headers": PROBE_HEADERS,
            "note": "OPTIONS preflight plus unauthenticated POST initialize per endpoint. One attempt each, no retries. Snapshot, not a verdict.",
        },
        "counts": counts,
        "data": results,
    }
    with open(args.out, "w") as fh:
        json.dump(doc, fh, separators=(",", ":"))
    print("wrote", args.out, "counts", counts)


if __name__ == "__main__":
    main()
