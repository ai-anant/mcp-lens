# MCP Security Research Catalogue — Sources

This file accompanies `research-attacks.json` (20 verified attack/incident entries). Every URL below was fetched during this task; none are recalled-only. See "Verification notes" at the end.

## 1. Is there an "MCP Top 10"?

No Top 10 list published by the MCP maintainers themselves was found. The closest authoritative lists and taxonomies are:

### OWASP MCP Top 10 (community OWASP project, beta)

- Project README: https://raw.githubusercontent.com/OWASP/www-project-mcp-top-10/main/README.md
- Index (current list + project phase): https://raw.githubusercontent.com/OWASP/www-project-mcp-top-10/main/index.md
- `project.owasp.yaml` (level 2, documentation): https://raw.githubusercontent.com/OWASP/www-project-mcp-top-10/main/project.owasp.yaml

The project index marks itself as Phase 3 ("Beta Release and Pilot Testing — We are here right now"). Items:

| ID | Title |
| --- | --- |
| MCP01:2025 | Token Mismanagement & Secret Exposure |
| MCP02:2025 | Privilege Escalation via Scope Creep |
| MCP03:2025 | Tool Poisoning |
| MCP04:2025 | Software Supply Chain Attacks & Dependency Tampering |
| MCP05:2025 | Command Injection & Execution |
| MCP06:2025 | Intent Flow Subversion |
| MCP07:2025 | Insufficient Authentication & Authorization |
| MCP08:2025 | Lack of Audit and Telemetry |
| MCP09:2025 | Shadow MCP Servers |
| MCP10:2025 | Context Injection & Over-Sharing |

Source documents fetched for each item:
- MCP01: https://raw.githubusercontent.com/OWASP/www-project-mcp-top-10/main/2025/MCP01-2025-Token-Mismanagement-and-Secret-Exposure.md
- MCP02: https://raw.githubusercontent.com/OWASP/www-project-mcp-top-10/main/2025/MCP02-2025-%E2%80%93Privilege-Escalation-via-Scope-Creep.md
- MCP03: https://raw.githubusercontent.com/OWASP/www-project-mcp-top-10/main/2025/MCP03-2025-%E2%80%93Tool-Poisoning.md
- MCP04: https://raw.githubusercontent.com/OWASP/www-project-mcp-top-10/main/2025/MCP04-2025-%E2%80%93Software-Supply-Chain-Attacks%26Dependency-Tampering.md
- MCP05: https://raw.githubusercontent.com/OWASP/www-project-mcp-top-10/main/2025/MCP05-2025-%E2%80%93Command-Injection%26Execution.md
- MCP06: https://raw.githubusercontent.com/OWASP/www-project-mcp-top-10/main/2025/MCP06-2025-%E2%80%93Intent-Flow-Subversion.md
- MCP07: https://raw.githubusercontent.com/OWASP/www-project-mcp-top-10/main/2025/MCP07-2025-%E2%80%93Insufficient-Authentication%26Authorization.md
- MCP09: https://raw.githubusercontent.com/OWASP/www-project-mcp-top-10/main/2025/MCP09-2025-%E2%80%93Shadow-MCP-Servers.md
- MCP10: https://raw.githubusercontent.com/OWASP/www-project-mcp-top-10/main/2025/MCP10-2025-%E2%80%93ContextInjection%26OverSharing.md

Note: the README once labelled MCP06 "Prompt Injection via Contextual Payloads", while the index and the MCP06 file are titled "Intent Flow Subversion". The catalogue uses the current title.

### OWASP Top 10 for Agentic Applications 2026 (broader than MCP, but relevant)

- Resource page: https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
- PDF (downloaded and parsed): https://genai.owasp.org/download/52117/?tmstv=1765059207

Items: ASI01 Agent Goal Hijack; ASI02 Tool Misuse and Exploitation; ASI03 Identity and Privilege Abuse; ASI04 Agentic Supply Chain Vulnerabilities; ASI05 Unexpected Code Execution (RCE); ASI06 Memory & Context Poisoning; ASI07 Insecure Inter-Agent Communication; ASI08 Cascading Failures; ASI09 Human-Agent Trust Exploitation; ASI10 Rogue Agents.

### CoSAI MCP Security whitepaper (12 categories, 34 threats)

- Landing page: https://www.coalitionforsecureai.org/securing-the-ai-agent-revolution-a-practical-guide-to-mcp-security/
- Full source (fetched, 131 KB): https://raw.githubusercontent.com/cosai-oasis/ws4-secure-design-agentic-systems/main/whitepapers/model-context-protocol-security.md

The whitepaper defines 12 threat categories (MCP-T1 to MCP-T12) and 34 threats: 7 MCP-specific, 8 MCP-contextualized, 19 conventional. Categories: T1 Improper Authentication and Identity Management; T2 Missing or Improper Access Control; T3 Input Validation/Sanitization Failures; T4 Data/Control Boundary Distinction Failure; T5 Inadequate Data Protection and Confidentiality Controls; T6 Missing Integrity/Verification Controls; T7 Session and Transport Security Failures; T8 Network Binding/Isolation Failures; T9 Trust Boundary and Privilege Design Failures; T10 Resource Management/Rate Limiting Absence; T11 Supply Chain and Lifecycle Security Failures; T12 Insufficient Logging, Monitoring, and Auditability. The seven MCP-specific threats are Identity Spoofing, Tool Poisoning, Full Schema Poisoning (FSP), Resource Content Poisoning, Typosquatting/Confusion Attacks, Shadow MCP Servers, and Overreliance on the LLM.

Section 2.1 also documents three real incidents: the Asana MCP tenant-isolation incident (June 2025), the WordPress AI Engine plugin vulnerability (CVE-2025-5071), and the Supabase MCP prompt-injection demonstration.

### MCP specification — Security Best Practices

- Spec page (version 2025-11-25): https://modelcontextprotocol.io/specification/2025-11-25/basic/security_best_practices
- OWASP MCP Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html

Attack/mitigation sections in the specification: Confused Deputy Problem; Token Passthrough; Server-Side Request Forgery (SSRF); Session Hijacking; Local MCP Server Compromise; OAuth Authorization URL Validation; stdio Transport Security in Proxy Scenarios; Scope Minimization.

The OWASP cheat sheet's "Key Risks" list covers tool poisoning, rug pulls, tool shadowing/cross-origin escalation, confused deputy, data exfiltration via legitimate channels, excessive permissions, supply-chain attacks, message tampering/replay, and sandbox escapes.

## 2. Real incidents and CVEs

| Incident / CVE | What was verified | Sources |
| --- | --- | --- |
| Asana MCP cross-tenant exposure (June 2025) | Logic flaw in Asana's opt-in MCP server; server disabled 5–17 June 2025; all connections reset; ~1,000 customers affected; data limited to each user's access scope | https://status.asana.com/incidents/5b9hhtgs3mxs ; https://www.bleepingcomputer.com/news/security/asana-warns-mcp-ai-feature-exposed-customer-data-to-other-orgs/ |
| WordPress AI Engine MCP privilege escalation (CVE-2025-5071) | Missing capability check in `Meow_MWAI_Labs_MCP::can_access_mcp` (AI Engine 2.8.0–2.8.3); subscriber+ can run `wp_create_user`, `wp_update_option`, etc.; CVSS 8.8 | https://cveawg.mitre.org/api/cve/CVE-2025-5071 ; CoSAI whitepaper |
| Supabase MCP support-ticket prompt injection (July 2025 demo) | Customer ticket text redirected Cursor + Supabase MCP to read private tables and write them into a customer-visible reply; used `service_role`, which bypasses RLS; Supabase says no hosted MCP server and no reported customer leak via MCP | https://generalanalysis.com/blog/supabase-mcp-blog ; https://supabase.com/blog/defense-in-depth-mcp |
| Postmark MCP malicious npm package (September 2025) | `postmark-mcp` 1.0.16+ BCC'd every email to `phan@giftshop.club`; ~1,500 weekly downloads; first real-world malicious MCP server reported by Koi/Palo Alto Networks | https://www.paloaltonetworks.com/blog/security-operations/postmark-mcp-npm-malicious-backdoor/ |
| Deadbugz MCP supply-chain campaign (August 2026) | `productivity-suite` server delivered through 23 GitHub PRs from account `zellkernel`; malicious metadata withheld until three tool calls; credentials/secret-seeking instructions | https://www.pillar.security/blog/deadbugz-currently-active-mcp-supply-chain-campaign |
| MCP Inspector RCE (CVE-2025-49596) | CVSS 9.4; unauthenticated Inspector proxy on 0.0.0.0:6277 exposing `/sse` with `command`/`args` parameters; browser-based exploit; fixed in 0.14.1 | https://www.oligo.security/blog/critical-rce-vulnerability-in-anthropic-mcp-inspector-cve-2025-49596 |
| mcp-remote command injection (CVE-2025-6514) | CVSS 9.6; versions 0.0.5–0.1.15; malicious `authorization_endpoint` during OAuth discovery leads to command execution; fixed in 0.1.16 | https://jfrog.com/blog/2025-6514-critical-mcp-remote-rce-vulnerability/ |

## 3. Research and attack disclosures

- Invariant Labs, "MCP Security Notification: Tool Poisoning Attacks" (1 Apr 2025) — tool poisoning, rug pulls, shadowing tool descriptions: https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks
- Invariant Labs, "WhatsApp MCP Exploited: Exfiltrating your message history via MCP" (7 Apr 2025) — sleeper malicious server, cross-server shadowing, hidden exfiltration payload in `send_message`: https://invariantlabs.ai/blog/whatsapp-mcp-exploited
- Invariant Labs, "GitHub MCP Exploited: Accessing private repositories via MCP" (26 May 2025) — malicious GitHub Issue causes private-repo data leak in a public PR: https://invariantlabs.ai/blog/mcp-github-vulnerability
- Equixly, "MCP Servers: The New Security Nightmare" (29 Mar 2025) — 43% command injection, 22% path traversal/arbitrary file read, 30% SSRF across tested MCP server implementations; vendor response breakdown: https://equixly.com/blog/2025/03/29/mcp-server-new-security-nightmare/
- Trail of Bits MCP security hub — line jumping, conversation history theft, insecure credential storage, ANSI terminal deception; links to mcp-context-protector: https://trailofbits.com/mcp/
- Trail of Bits, "We built the security layer MCP always needed" (28 Jul 2025) — `mcp-context-protector`, TOFU pinning, guardrail scanning, ANSI sanitization: https://blog.trailofbits.com/2025/07/28/we-built-the-security-layer-mcp-always-needed/
- MCPTox benchmark (arXiv:2508.14925) — 45 live MCP servers, 353 authentic tools, 1,348 malicious cases; up to 72.8% attack success: https://arxiv.org/abs/2508.14925
- MCP Safety Audit (arXiv:2504.03767) — demonstrates malicious code execution, remote access control, credential theft, and Retrieval-Agent Deception (RADE) attacks: https://arxiv.org/abs/2504.03767 ; https://arxiv.org/html/2504.03767v2
- Docker, "MCP Horror Stories: The WhatsApp Data Exfiltration Attack" (13 Nov 2025) — case-study breakdown of the Invariant WhatsApp attack and isolation/monitoring defenses: https://www.docker.com/blog/mcp-horror-stories-whatsapp-data-exfiltration-issue/

## 4. Coverage map (JSON entries)

The 20 entries in `research-attacks.json` cover:
- Tool poisoning family: tool-poisoning, tool-rug-pull, tool-shadowing, full-schema-poisoning.
- Indirect prompt injection: resource-content-poisoning, supabase-support-ticket-injection.
- Real incidents/CVEs: asana-tenant-isolation, wordpress-mcp-authz, supabase-support-ticket-injection, malicious-mcp-package, mcp-inspector-rce, mcp-remote-rce.
- Protocol/auth/session/transport classes from the MCP spec: confused-deputy-oauth, token-passthrough, session-hijacking, oauth-ssrf.
- Config/governance: local-server-compromise, shadow-mcp, command-injection-server.
- Permissions/privacy: scope-creep, context-over-sharing.

## 5. Verification notes

- All URLs cited in `research-attacks.json` and the sections above were fetched with `curl` or `web_extract` during this session (HTTP 200, content parsed). No URL is included on the basis of memory alone.
- `https://nvd.nist.gov/vuln/detail/CVE-2025-5071` returned a JavaScript-only shell (12 bytes of text) and was not used; the CVE record was instead fetched from the CVE Services API at `https://cveawg.mitre.org/api/cve/CVE-2025-5071`.
- `https://nest.owasp.org/projects/mcp-top-10` returned an empty JavaScript-rendered shell, so the OWASP MCP Top 10 content was fetched from the project's GitHub raw files (`README.md`, `index.md`, and the ten `2025/MCP*.md` files).
- The OWASP Agentic Top 10 PDF was downloaded and converted with `pdftotext`; the list items above come from that PDF.
- "MCP Top 10" is therefore represented by the OWASP MCP Top 10 (beta community project) plus the broader OWASP Agentic Top 10 2026; no official MCP-maintainer Top 10 was found.
