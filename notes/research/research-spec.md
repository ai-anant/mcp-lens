# MCP protocol & security requirements for an external URL scan

Compiled 2026-12-17 from the live modelcontextprotocol.io specification. Every claim below carries the page it came from. Machine-readable version: `research-spec.json` (same directory).

## Headline: there is a newer spec than most material assumes

The site's version selector and the `specification/versioning` page both report **2026-07-28 as the latest revision**, and the 2025-06-18 page carries a banner "You are viewing an older version (2025-06-18)… View the latest version (2026-07-28)" (https://modelcontextprotocol.io/specification/versioning, https://modelcontextprotocol.io/specification/2025-06-18/basic/transports).

Revision **2026-07-28 is a stateless rewrite** that deletes the parts most existing tooling still implements:

- no `initialize`/`notifications/initialized` handshake; version + client capabilities travel per request in `_meta` (`io.modelcontextprotocol/protocolVersion`, `io.modelcontextprotocol/clientCapabilities`), and servers MUST implement `server/discover` (https://modelcontextprotocol.io/specification/2026-07-28/changelog);
- no protocol-level sessions and no `Mcp-Session-Id` header; no HTTP GET SSE stream; no `resources/subscribe`; no `Last-Event-ID` / resumability; server-to-client requests are replaced by Multi Round-Trip Requests (`InputRequiredResult`);
- new required request headers `Mcp-Method` and `Mcp-Name`, plus `Mcp-Param-{Name}` derived from `x-mcp-header` schema annotations.

An auditor therefore needs to fingerprint the **era** first (legacy handshake-based ≤ 2025-11-25 vs modern 2026-07-28) before applying MUST rules. `GET`/`DELETE` on the endpoint, presence of `Mcp-Session-Id`, the response to a POST without `MCP-Protocol-Version`, and whether `server/discover` exists all discriminate the era.

## 1. Transports

Current (2026-07-28) Streamable HTTP, https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http:

- One endpoint path, POST only: "The server **MUST** provide a single HTTP endpoint path … that supports POST."
- Client "**MUST** use HTTP POST to send JSON-RPC messages"; body is a single JSON-RPC request or notification; client MUST NOT send responses.
- Client "**MUST** include an `Accept` header listing both `application/json` and `text/event-stream`" and MUST include the request-metadata headers on every POST.
- Notification → `202 Accepted` with no body if accepted, otherwise an HTTP error (e.g. 400). Request → `Content-Type: application/json` or `text/event-stream`; client MUST support both.
- On an SSE response stream: no independent server→client JSON-RPC requests allowed; final response SHOULD end the stream; server SHOULD add `X-Accel-Buffering: no`; SSE comment keep-alives encouraged.
- Closing the SSE response stream **MUST** be treated as cancellation.
- Unknown method: `404 Not Found` + JSON-RPC `-32601`. Unsupported version: `400` + `UnsupportedProtocolVersionError` (`-32022`).
- Legacy traffic: "HTTP GET or DELETE to the MCP endpoint: respond with `405 Method Not Allowed`"; an `Mcp-Session-Id` header "ignore it, and do not mint or echo session IDs"; a `Last-Event-ID` header "ignore it; streams are not resumable."

Legacy (2025-11-25 and earlier), https://modelcontextprotocol.io/specification/2025-11-25/basic/transports and https://modelcontextprotocol.io/specification/2025-06-18/basic/transports:

- Endpoint **MUST** support both POST and GET.
- GET opens an SSE stream (client sends `Accept: text/event-stream`); server MUST answer `text/event-stream` or `405`. Server MAY send JSON-RPC requests/notifications on that stream and MUST NOT send responses on it unless resuming.
- Client MAY hold multiple SSE streams; server MUST send each message on only one stream (no broadcast).
- 2025-11-25 allows servers to disconnect the SSE stream at will and clients to poll by reconnecting; resumption is **always** via HTTP GET with `Last-Event-ID`, never via the POST stream; event IDs MUST be globally unique per session and MUST NOT replay messages from another stream.
- 2025-03-26 introduced Streamable HTTP and is otherwise the same shape for sessions/streams (https://modelcontextprotocol.io/specification/2025-03-26/basic/transports).

Both eras: JSON-RPC messages are UTF-8; stdio is newline-delimited JSON-RPC with no embedded newlines, and the server MAY log to stderr (any log levels, clarified 2025-11-25). Custom transports are allowed but MUST preserve the JSON-RPC format and lifecycle/metadata rules.

## 2. Origin validation (and what is *not* specified)

- 2025-03-26 and 2025-06-18, verbatim: "Servers **MUST** validate the `Origin` header on all incoming connections to prevent DNS rebinding attacks"; local servers SHOULD bind `127.0.0.1`, not `0.0.0.0`; servers SHOULD implement proper authentication (https://modelcontextprotocol.io/specification/2025-06-18/basic/transports).
- 2025-11-25 and 2026-07-28 add: "If the `Origin` header is present and invalid, servers **MUST** respond with HTTP 403 Forbidden. The HTTP response body **MAY** comprise a JSON-RPC error response that has no `id`." (https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http; 2025-11-25 changelog lists this as a clarification, PR #1439).
- A text search of the 2025-06-18 transport page returns **zero** occurrences of "403 Forbidden"; the 403 wording belongs to 2025-11-25 onward. So on a 2025-06-18 server, a non-403 response to a bad Origin is a weaker finding than on 2025-11-25/2026 servers.

**Not specified anywhere in the fetched pages:**

- **CORS.** Zero occurrences of "CORS" or "cross-origin" in the transports, authorization, tools or security best-practices pages. MCP defines Origin validation, not a CORS policy. Do not report missing/loose `Access-Control-Allow-Origin` as an MCP violation; report it as adjacent web hardening at most.
- **Host header validation.** No "Host header"/"Host" validation requirement appears in the fetched spec text. DNS-rebinding defence is expressed only as Origin validation + localhost binding.

## 3. Authorization (OAuth 2.0 Protected Resource Metadata)

Primary sources: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization, https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery, https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization, https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization.

- Authorization is OPTIONAL; when used, HTTP transports SHOULD conform, stdio SHOULD NOT (credentials from environment).
- Servers **MUST** implement RFC 9728 OAuth 2.0 Protected Resource Metadata; the PRM document **MUST** include `authorization_servers` with at least one AS. Clients **MUST** use PRM for AS discovery.
- Discovery must be at least one of: `WWW-Authenticate: Bearer resource_metadata="…"` on `401`, or a well-known URI at `/.well-known/oauth-protected-resource` (root) or `/.well-known/oauth-protected-resource{path}` (path-suffixed, e.g. `/public/mcp`). Clients MUST support both and prefer the header URL. This "one of" wording is 2025-11-25+/2026; the 2025-06-18 page requires the `WWW-Authenticate` indication on 401 **and** RFC 9728.
- `WWW-Authenticate` SHOULD carry `scope`; the 2026 spec's example is `WWW-Authenticate: Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource", scope="files:read"`.
- Insufficient scope at runtime: server SHOULD answer **403** with `WWW-Authenticate: Bearer error="insufficient_scope", scope="…", resource_metadata="…"` and optional `error_description` (2025-11-25 and 2026; not in the 2025-06-18 page).
- Clients MUST send `Authorization: Bearer <token>` on every HTTP request per OAuth 2.1 §5.1.1, "even if they are part of the same logical session" (2025-11-25 authorization page).
- Clients MUST implement RFC 8707 Resource Indicators; `resource` MUST appear in both authorization and token requests and must be the canonical MCP server URI.
- Servers MUST validate tokens (OAuth 2.1 §5.2), MUST accept only tokens issued for themselves (audience/recipient validation), and MUST NOT pass through the client token to upstream APIs. 2026 best practices: "MCP servers **MUST NOT** accept any tokens that were not explicitly issued for the MCP server."
- AS MUST implement OAuth 2.1 and MUST provide RFC 8414 metadata or OIDC Discovery; clients MUST support both. Client registration: CIMD preferred; DCR (RFC 7591) is **deprecated as of 2026-07-28** but may still be supported; pre-registration allowed.
- 2026 additions: AS SHOULD include `iss` per RFC 9207 and must advertise `authorization_response_iss_parameter_supported`; clients MUST validate `iss`; credentials MUST be keyed by issuer and MUST NOT be reused across authorization servers.
- 2025-03-26 baseline had OAuth 2.1 + RFC 8414 + DCR only: no PRM, no RFC 8707, no `WWW-Authenticate` requirement.

## 4. Sessions

Legacy only (2025-03-26 through 2025-11-25), https://modelcontextprotocol.io/specification/2025-11-25/basic/transports:

- Server MAY assign a session ID at initialization via `Mcp-Session-Id` on the `InitializeResult` HTTP response; SHOULD be globally unique and cryptographically secure; MUST be visible ASCII 0x21–0x7E.
- Client MUST echo it on all later requests; a server that requires a session SHOULD answer `400` when it is missing.
- Server MAY terminate at any time; then MUST `404` requests carrying that ID. Client receiving `404` MUST start a new session (new `InitializeRequest`, no session header).
- Client SHOULD `DELETE` the session; server MAY answer `405`.
- Security best practices: avoid predictable/sequential IDs; rotate or expire; servers SHOULD bind session IDs to user-specific information and key stored state as `<user_id>:<session_id>`; an attacker who steals a session ID must not be treated as the user without additional authorization (https://modelcontextprotocol.io/specification/2025-11-25/basic/security_best_practices).

2026-07-28: protocol sessions are gone. Servers ignore `Mcp-Session-Id`, don't mint it, answer GET/DELETE with 405. Cross-call state uses explicit server-minted handles as ordinary tool arguments; for authenticated servers "a handle is a name, not a capability" and authorization must be checked on every call; unauthenticated handles should be high-entropy (e.g. UUIDv4) and time-bounded. New best-practices term: "State Handle Hijacking", with state keyed `<user_id>:<handle>` derived from the verified token (https://modelcontextprotocol.io/specification/2026-07-28/server/tools; https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices).

## 5. Tool safety

Sources: https://modelcontextprotocol.io/specification/2026-07-28/server/tools, https://modelcontextprotocol.io/specification/2026-07-28/schema, https://modelcontextprotocol.io/specification/2025-11-25/server/tools.

- `ToolAnnotations` = `title`, `readOnlyHint` (default false), `destructiveHint` (default **true**), `idempotentHint` (default false), `openWorldHint`. `destructiveHint`/`idempotentHint` are meaningful only when `readOnlyHint == false`.
- All are **hints**: "Clients should never make tool use decisions based on ToolAnnotations received from untrusted servers." The tools page: "clients **MUST** consider tool annotations to be untrusted unless they come from trusted servers."
- Resource links: a tool MAY return `resource_link` items — a URI the client can fetch/subscribe to — carrying the same resource annotations (`audience`, `priority`, `lastModified`) as resources.
- Tool description/title: `description` is an optional human-readable description; `title` (or `annotations.title`) is the display name; names SHOULD be 1–128 chars from `[A-Za-z0-9_.-]`, unique within a server. No normative wording guidance for descriptions was found in the spec.
- Server MUST: validate all tool inputs, implement access control, rate-limit invocations, sanitize outputs. Clients SHOULD: confirm sensitive operations, show inputs before calling, validate results before passing to the LLM, implement timeouts, log usage.
- 2026: `tools/list` MUST NOT vary per-connection (MAY vary by request authorization); results MUST carry `ttlMs`/`cacheScope`; ordering SHOULD be deterministic. `x-mcp-header` constraints on tool parameters are strict and clients MUST reject invalid definitions.
- Human in the loop: "there SHOULD always be a human in the loop with the ability to deny tool invocations."

## 6. Headers an auditor will see

| Header | Direction | Rule |
|---|---|---|
| `Content-Type` | request / response | `application/json` request; response `application/json` or `text/event-stream` |
| `Accept` | request | MUST list `application/json` and `text/event-stream` |
| `Authorization` | request | `Bearer …` on every HTTP request when auth is used |
| `MCP-Protocol-Version` | request | 2026: required on every POST and MUST equal `_meta` version, else 400 `-32020`; 2025-06-18+: sent after initialize, invalid → 400; 2025-11-25: absent → assume 2025-03-26 |
| `Mcp-Method` | request | 2026: required, all requests |
| `Mcp-Name` | request | 2026: required on `tools/call`, `resources/read`, `prompts/get`; Base64 sentinel for unsafe values |
| `Mcp-Param-{Name}` | request | 2026: from `x-mcp-header`; mismatch → 400 `-32020` |
| `Mcp-Session-Id` | request / response | legacy session (removed 2026). Case-insensitive; 2025-11-25 spells `MCP-Session-Id`, 2025-06-18 `Mcp-Session-Id` |
| `Last-Event-ID` | request | legacy SSE resume only (removed 2026) |
| `Origin` | request | MUST validate; invalid → 403 (2025-11-25/2026) |
| `WWW-Authenticate` | response | 401 discovery pointer (`resource_metadata`, `scope`); 403 `insufficient_scope` |
| `X-Accel-Buffering` | response | 2026: SHOULD be `no` on SSE |

## 7. Revisions and what changed for sessions/streams

| Revision | State | Sessions & streams |
|---|---|---|
| 2024-11-05 | HTTP+SSE, deprecated | Separate GET SSE + POST endpoint, `endpoint` event; no session header |
| 2025-03-26 | legacy | Streamable HTTP introduced: `Mcp-Session-Id` at initialize, DELETE, GET SSE, server requests on SSE, `Last-Event-ID` resumption |
| 2025-06-18 | legacy | Same transport; adds PRM/RFC 9728, RFC 8707, `MCP-Protocol-Version`, resource links, structured output |
| 2025-11-25 | legacy (last) | Same transport; 403 Origin clarification; SSE polling/resumption rules; PRM discovery header optional + `.well-known` fallback; scope challenges; CIMD; OIDC discovery |
| 2026-07-28 | **latest** | Sessions/GET stream/`Last-Event-ID` removed; stateless `_meta`; `subscriptions/listen`; MRTR replaces server-initiated requests; `Mcp-Method`/`Mcp-Name`/`Mcp-Param-*` headers; `server/discover`; DCR deprecated |

## 8. What could not be verified

- **CORS**: no MCP CORS requirement exists in any fetched page (see §2). Any claim about `Access-Control-Allow-Origin` is inference, not spec text.
- **Host header validation**: not found in the spec; only `Origin`.
- The 2026-07-28 authorization *Security Considerations* sub-page was not fetched; token-validation quotes come from the 2025-06-18 authorization page and the 2026-07-28/2025-11-25 security best-practices pages.
- No MCP-defined `401 invalid_token` challenge body was found; RFC 6750 is referenced but error values for 401 are not enumerated in the fetched pages.
- No normative "tool description" writing/style rule; only the optional field and name constraints.
- 2025-06-18 transport text lacks the 403 sentence (verified by string count); treat that requirement as 2025-11-25+.
