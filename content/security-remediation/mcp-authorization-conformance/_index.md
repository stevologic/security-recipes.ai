---
title: MCP Authorization Conformance
linkTitle: MCP Authorization Conformance
weight: 10
date: 2026-05-02
lastmod: 2026-12-26
toc: true
description: >
  Generate an MCP authorization conformance pack for resource-bound tokens,
  audience validation, PKCE S256 metadata, RFC 9207 issuer mix-up checks, SSRF-safe OAuth
  metadata fetches, authorization-URL scheme allowlisting, sender-constrained
  presentation, enterprise-managed ID-JAG grants, client metadata, scope
  challenges, and step-up authorization.
sidebar:
  exclude: true
breadcrumb_parent: /agentic-security/
---

{{< callout type="info" >}}
**Why this page exists.** MCP makes tool connection easy. Enterprises
need the missing authorization proof: which agent was delegated, which
resource the token was minted for, which scopes were granted, and whether
the tool call stayed inside the workflow.
{{< /callout >}}

Rechecked source anchors against the public MCP specification [2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28), the current [authorization security considerations](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations), the current [security best practices](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices), the stable [Enterprise-Managed Authorization](https://modelcontextprotocol.io/extensions/auth/enterprise-managed-authorization) extension, NIST's [August 27, 2026 agent identity guidance](https://www.nist.gov/blogs/cybersecurity-insights/back-future-why-agentic-ai-needs-strong-identity-foundation), and NIST NCCoE's [September 29, 2026 comments summary](https://pages.nist.gov/nccoe-ai-identity/summary-of-comments.html) on December 26, 2026. MCP `latest` still redirects to 2026-07-28. The 2026-07-28 Authorization Code Protection rule still stands: clients **MUST** implement PKCE, **MUST** use `S256` when technically capable, and **MUST** refuse to proceed when OAuth 2.0 Authorization Server Metadata or OpenID Connect Discovery omits `code_challenge_methods_supported`. ID-JAG JWT bearer grants are not authorization-code flows, so they skip this check. The 2026-07-28 SSRF rule for OAuth metadata and Client ID Metadata Document fetches still stands: server-side clients **MUST** treat those URLs as SSRF-capable, **SHOULD** require HTTPS, and **SHOULD** block private, loopback, and link-local destinations as recommended by [RFC 9728 Section 7.7](https://www.rfc-editor.org/rfc/rfc9728.html#section-7.7). Clients **MUST** only allow `http://` and `https://` authorization URLs, **MUST** reject `javascript:`, `data:`, `file:`, `vbscript:`, and other dangerous schemes, and may use `http://` only for loopback during local development. NCCoE, drawing on more than 600 comments, says sender-constrained credentials (OAuth DPoP or mTLS using SPIFFE or WIMSE identities) are essential to reduce bearer-token replay, and that ephemeral credentials should be bound to a stable identity anchor via proof-of-possession. MCP 2026-07-28 still issues audience-bound bearer tokens; this pack treats explicit unconstrained bearer presentation as an enterprise deny. The Enterprise-Managed Authorization extension (`io.modelcontextprotocol/enterprise-managed-authorization`) became stable on June 18, 2026: when a server requires it, the client must declare the extension, redeem an Identity Assertion JWT Authorization Grant (ID-JAG) with the JWT bearer grant, bind `id_jag_audience` to the MCP authorization-server issuer, and **MUST NOT** redirect the user through the MCP authorization-server authorization endpoint. Unspecified authorization endpoints, confirmation methods, PKCE fields, and enterprise-managed evidence stay on the prior allow path because the extension is opt-in and never active by default. This editorial pass does not claim human review of the pack.

## The product bet

SecurityRecipes is positioned as **the secure context layer for
agentic AI**. Context trust, egress controls, and run receipts are not
enough if MCP authorization is loose. A production reviewer will ask:

- Is the token bound to the MCP resource, not a generic upstream API?
- Does the MCP server validate audience, issuer, expiry, and scope?
- Are raw user tokens ever passed through to downstream tools?
- Is the scope tied to workflow, namespace, access mode, agent, and run?
- Was the OAuth client ID metadata document validated for this client?
- Was the authorization-response `iss` checked against the recorded
  authorization-server issuer before the code was redeemed?
- Are client credentials keyed to that same issuer, not reused across
  authorization servers?
- Are protected-resource metadata, authorization-server metadata, and
  Client ID Metadata Document URLs HTTPS and free of private, loopback,
  or link-local destinations?
- Is the authorization endpoint `https://`, or `http://` on loopback
  only, rather than `javascript:`, `data:`, `file:`, or `vbscript:`?
- Is the access token sender-constrained (OAuth DPoP or mTLS), or is it
  an unconstrained bearer secret that can be replayed?
- Did OAuth or OpenID Connect discovery advertise
  `code_challenge_methods_supported` including `S256`, and did the
  client use `S256` for the authorization-code grant?
- If the server requires enterprise-managed authorization, did the
  client declare `io.modelcontextprotocol/enterprise-managed-authorization`
  and redeem an ID-JAG instead of interactive per-server consent?
- Did the client satisfy an authoritative `WWW-Authenticate` scope challenge?
- Is a typed step-up authorization receipt present for approval-required access?
- Can the gateway prove consent, session binding, and audit correlation?
- Which new MCP servers fail before promotion?

The MCP Authorization Conformance pack answers those questions in a
machine-readable artifact and exposes a runtime evaluator for pre-call
authorization decisions. Rechecked August 29, 2026: MCP
[2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28)
is still current and **stateless**. There is no negotiation handshake.
Each request carries protocol version and capabilities. Servers
**MUST** implement
[`server/discover`](https://modelcontextprotocol.io/specification/2026-07-28/server/discover).
Authorization servers **SHOULD** include RFC 9207 `iss` on
authorization responses; clients **MUST** record the issuer from
validated authorization-server metadata and apply
[RFC 9207 Section 2.4](https://www.rfc-editor.org/rfc/rfc9207.html#section-2.4)
with simple string comparison before redeeming a code. Dynamic Client
Registration is **deprecated**; Client ID Metadata Documents remain the
preferred registration method. `--session-id` and `kill_session` here
are local run identifiers and host-session kill switches, not
`Mcp-Session-Id`. Session binding in this pack means OAuth and
token-to-run binding. Streamable HTTP revisions through
[2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25)
could assign that header; 2026-07-28 ignores it and does not mint
session IDs.

{{< playbook-workflow >}}

## What was added

- Source profile:
  `data/assurance/mcp-authorization-conformance-profile.json`
- Generator: `scripts/generate_mcp_authorization_conformance_pack.py`
- Evidence pack:
  `data/evidence/mcp-authorization-conformance-pack.json`
- Runtime evaluator: `scripts/evaluate_mcp_authorization_decision.py`
- MCP tools:
  `recipes_mcp_authorization_conformance_pack`, paired with `recipes_playbook_plan` using playbook id `mcp-authorization-conformance`.

Regenerate and validate the pack:

```bash
python3 scripts/generate_mcp_authorization_conformance_pack.py
python3 scripts/generate_mcp_authorization_conformance_pack.py --check
```

Evaluate a runtime authorization request:

```bash
python3 scripts/evaluate_mcp_authorization_decision.py \
  --workflow-id vulnerable-dependency-remediation \
  --connector-id repository-contents \
  --namespace repo.contents \
  --agent-id sr-agent::vulnerable-dependency-remediation::codex \
  --run-id ci-allow \
  --client-id https://agent.security-recipes.ai/client-metadata/codex.json \
  --client-metadata-document-url https://agent.security-recipes.ai/client-metadata/codex.json \
  --client-metadata-document-validated \
  --authorization-server-discovery-method www_authenticate \
  --protected-resource-metadata-url https://mcp.security-recipes.ai/.well-known/oauth-protected-resource \
  --requested-access-mode write_branch \
  --resource-indicator https://mcp.security-recipes.ai/mcp \
  --token-audience https://mcp.security-recipes.ai/mcp \
  --token-issuer https://auth.security-recipes.ai \
  --expected-authorization-issuer https://auth.security-recipes.ai \
  --authorization-response-iss https://auth.security-recipes.ai \
  --authorization-response-iss-parameter-supported \
  --token-expires-at 2099-01-01T00:15:00Z \
  --token-scope repo.contents:write_branch \
  --scope-challenge repo.contents:write_branch \
  --consent-record-id consent-ci \
  --session-id session-ci \
  --correlation-id corr-ci \
  --gateway-policy-hash sha256:ci-policy \
  --expect-decision allow_authorized_mcp_request
```

Reject a mix-up grant whose authorization-response `iss` does not match
the recorded authorization-server issuer:

```bash
python3 scripts/evaluate_mcp_authorization_decision.py \
  --workflow-id vulnerable-dependency-remediation \
  --connector-id repository-contents \
  --namespace repo.contents \
  --agent-id sr-agent::vulnerable-dependency-remediation::codex \
  --run-id ci-mixup \
  --client-id https://agent.security-recipes.ai/client-metadata/codex.json \
  --client-metadata-document-url https://agent.security-recipes.ai/client-metadata/codex.json \
  --client-metadata-document-validated \
  --authorization-server-discovery-method www_authenticate \
  --protected-resource-metadata-url https://mcp.security-recipes.ai/.well-known/oauth-protected-resource \
  --requested-access-mode write_branch \
  --resource-indicator https://mcp.security-recipes.ai/mcp \
  --token-audience https://mcp.security-recipes.ai/mcp \
  --token-issuer https://auth.security-recipes.ai \
  --expected-authorization-issuer https://auth.security-recipes.ai \
  --authorization-response-iss https://attacker.example/as \
  --authorization-response-iss-parameter-supported \
  --token-expires-at 2099-01-01T00:15:00Z \
  --token-scope repo.contents:write_branch \
  --scope-challenge repo.contents:write_branch \
  --consent-record-id consent-ci \
  --session-id session-ci \
  --correlation-id corr-ci \
  --gateway-policy-hash sha256:ci-policy \
  --expect-decision deny_authorization_issuer_mismatch
```

Reject a grant whose protected-resource metadata URL points at a
link-local or cloud-metadata destination:

```bash
python3 scripts/evaluate_mcp_authorization_decision.py \
  --workflow-id vulnerable-dependency-remediation \
  --connector-id repository-contents \
  --namespace repo.contents \
  --agent-id sr-agent::vulnerable-dependency-remediation::codex \
  --run-id ci-ssrf \
  --client-id https://agent.security-recipes.ai/client-metadata/codex.json \
  --client-metadata-document-url https://agent.security-recipes.ai/client-metadata/codex.json \
  --client-metadata-document-validated \
  --authorization-server-discovery-method www_authenticate \
  --protected-resource-metadata-url http://169.254.169.254/latest/meta-data/ \
  --requested-access-mode write_branch \
  --resource-indicator https://mcp.security-recipes.ai/mcp \
  --token-audience https://mcp.security-recipes.ai/mcp \
  --token-issuer https://auth.security-recipes.ai \
  --expected-authorization-issuer https://auth.security-recipes.ai \
  --authorization-response-iss https://auth.security-recipes.ai \
  --authorization-response-iss-parameter-supported \
  --token-expires-at 2099-01-01T00:15:00Z \
  --token-scope repo.contents:write_branch \
  --scope-challenge repo.contents:write_branch \
  --consent-record-id consent-ci \
  --session-id session-ci \
  --correlation-id corr-ci \
  --gateway-policy-hash sha256:ci-policy \
  --expect-decision deny_oauth_metadata_ssrf
```

Reject a grant whose authorization endpoint uses a dangerous URL scheme:

```bash
python3 scripts/evaluate_mcp_authorization_decision.py \
  --workflow-id vulnerable-dependency-remediation \
  --connector-id repository-contents \
  --namespace repo.contents \
  --agent-id sr-agent::vulnerable-dependency-remediation::codex \
  --run-id ci-auth-url \
  --client-id https://agent.security-recipes.ai/client-metadata/codex.json \
  --client-metadata-document-url https://agent.security-recipes.ai/client-metadata/codex.json \
  --client-metadata-document-validated \
  --authorization-server-discovery-method www_authenticate \
  --protected-resource-metadata-url https://mcp.security-recipes.ai/.well-known/oauth-protected-resource \
  --authorization-endpoint 'javascript:alert(1)' \
  --requested-access-mode write_branch \
  --resource-indicator https://mcp.security-recipes.ai/mcp \
  --token-audience https://mcp.security-recipes.ai/mcp \
  --token-issuer https://auth.security-recipes.ai \
  --expected-authorization-issuer https://auth.security-recipes.ai \
  --authorization-response-iss https://auth.security-recipes.ai \
  --authorization-response-iss-parameter-supported \
  --token-expires-at 2099-01-01T00:15:00Z \
  --token-scope repo.contents:write_branch \
  --scope-challenge repo.contents:write_branch \
  --consent-record-id consent-ci \
  --session-id session-ci \
  --correlation-id corr-ci \
  --gateway-policy-hash sha256:ci-policy \
  --expect-decision deny_unsafe_authorization_url
```

Reject a grant that presents an unconstrained bearer token instead of a
sender-constrained credential:

```bash
python3 scripts/evaluate_mcp_authorization_decision.py \
  --workflow-id vulnerable-dependency-remediation \
  --connector-id repository-contents \
  --namespace repo.contents \
  --agent-id sr-agent::vulnerable-dependency-remediation::codex \
  --run-id ci-unconstrained-bearer \
  --client-id https://agent.security-recipes.ai/client-metadata/codex.json \
  --client-metadata-document-url https://agent.security-recipes.ai/client-metadata/codex.json \
  --client-metadata-document-validated \
  --authorization-server-discovery-method www_authenticate \
  --protected-resource-metadata-url https://mcp.security-recipes.ai/.well-known/oauth-protected-resource \
  --requested-access-mode write_branch \
  --resource-indicator https://mcp.security-recipes.ai/mcp \
  --token-audience https://mcp.security-recipes.ai/mcp \
  --token-issuer https://auth.security-recipes.ai \
  --expected-authorization-issuer https://auth.security-recipes.ai \
  --authorization-response-iss https://auth.security-recipes.ai \
  --authorization-response-iss-parameter-supported \
  --token-expires-at 2099-01-01T00:15:00Z \
  --token-scope repo.contents:write_branch \
  --scope-challenge repo.contents:write_branch \
  --consent-record-id consent-ci \
  --session-id session-ci \
  --correlation-id corr-ci \
  --gateway-policy-hash sha256:ci-policy \
  --unconstrained-bearer-token \
  --expect-decision deny_unconstrained_bearer_token
```

Reject a grant that uses interactive per-server consent against a
server that requires enterprise-managed authorization:

```bash
python3 scripts/evaluate_mcp_authorization_decision.py \
  --workflow-id vulnerable-dependency-remediation \
  --connector-id repository-contents \
  --namespace repo.contents \
  --agent-id sr-agent::vulnerable-dependency-remediation::codex \
  --run-id ci-interactive-enterprise \
  --client-id https://agent.security-recipes.ai/client-metadata/codex.json \
  --client-metadata-document-url https://agent.security-recipes.ai/client-metadata/codex.json \
  --client-metadata-document-validated \
  --authorization-server-discovery-method www_authenticate \
  --protected-resource-metadata-url https://mcp.security-recipes.ai/.well-known/oauth-protected-resource \
  --requested-access-mode write_branch \
  --resource-indicator https://mcp.security-recipes.ai/mcp \
  --token-audience https://mcp.security-recipes.ai/mcp \
  --token-issuer https://auth.security-recipes.ai \
  --expected-authorization-issuer https://auth.security-recipes.ai \
  --authorization-response-iss https://auth.security-recipes.ai \
  --authorization-response-iss-parameter-supported \
  --token-expires-at 2099-01-01T00:15:00Z \
  --token-scope repo.contents:write_branch \
  --scope-challenge repo.contents:write_branch \
  --consent-record-id consent-ci \
  --session-id session-ci \
  --correlation-id corr-ci \
  --gateway-policy-hash sha256:ci-policy \
  --enterprise-managed-authorization-required \
  --authorization-grant-type authorization_code \
  --expect-decision deny_interactive_enterprise_authorization
```

Reject a grant whose authorization-server metadata omits PKCE `S256`:

```bash
python3 scripts/evaluate_mcp_authorization_decision.py \
  --workflow-id vulnerable-dependency-remediation \
  --connector-id repository-contents \
  --namespace repo.contents \
  --agent-id sr-agent::vulnerable-dependency-remediation::codex \
  --run-id ci-pkce-plain \
  --client-id https://agent.security-recipes.ai/client-metadata/codex.json \
  --client-metadata-document-url https://agent.security-recipes.ai/client-metadata/codex.json \
  --client-metadata-document-validated \
  --authorization-server-discovery-method www_authenticate \
  --protected-resource-metadata-url https://mcp.security-recipes.ai/.well-known/oauth-protected-resource \
  --requested-access-mode write_branch \
  --resource-indicator https://mcp.security-recipes.ai/mcp \
  --token-audience https://mcp.security-recipes.ai/mcp \
  --token-issuer https://auth.security-recipes.ai \
  --expected-authorization-issuer https://auth.security-recipes.ai \
  --authorization-response-iss https://auth.security-recipes.ai \
  --authorization-response-iss-parameter-supported \
  --token-expires-at 2099-01-01T00:15:00Z \
  --token-scope repo.contents:write_branch \
  --scope-challenge repo.contents:write_branch \
  --consent-record-id consent-ci \
  --session-id session-ci \
  --correlation-id corr-ci \
  --gateway-policy-hash sha256:ci-policy \
  --code-challenge-methods-supported plain \
  --expect-decision deny_pkce_unsupported
```

## Decision model

| Decision | Meaning |
| --- | --- |
| `allow_authorized_mcp_request` | The request is bound to the expected MCP resource and stays inside the connector and workflow scope. |
| `hold_for_authorization_evidence` | The connector or candidate server still needs authorization metadata, gateway evidence, or conformance controls. |
| `hold_for_client_metadata_evidence` | The remote MCP request lacks a validated HTTPS OAuth client ID metadata document that matches `client_id`. |
| `hold_for_step_up_authorization` | Approval-required MCP access lacks a typed step-up authorization receipt. |
| `deny_token_passthrough` | The request would pass raw user or upstream tokens through the agent/tool path. |
| `deny_unbound_token` | The token is missing the expected resource indicator or audience binding. |
| `deny_unconstrained_bearer_token` | The token is an unconstrained bearer secret instead of a sender-constrained credential (OAuth DPoP or mTLS) bound to the agent identity anchor. |
| `deny_pkce_unsupported` | Authorization-server metadata omitted `code_challenge_methods_supported` or did not advertise `S256`, or the client used a non-S256 PKCE method. ID-JAG JWT bearer grants skip this check. |
| `deny_interactive_enterprise_authorization` | The server requires enterprise-managed authorization, but the client used interactive per-server consent, omitted the extension declaration, or presented an ID-JAG whose audience is not the MCP authorization-server issuer. |
| `deny_authorization_issuer_mismatch` | The authorization-response `iss` or token issuer does not match the recorded authorization-server issuer. |
| `deny_oauth_metadata_ssrf` | A protected-resource, authorization-server, or Client ID Metadata Document URL is HTTP or points at a private, loopback, or link-local destination. |
| `deny_unsafe_authorization_url` | The authorization endpoint uses a scheme other than `https://`, or `http://` on a non-loopback host, including `javascript:`, `data:`, `file:`, or `vbscript:`. |
| `deny_scope_challenge_mismatch` | The token scopes do not satisfy the authoritative MCP scope challenge for the resource. |
| `deny_scope_drift` | The workflow, namespace, connector, or access mode is outside the approved authorization scope. |
| `kill_session_on_secret_or_signer_scope` | The request includes credential, signer, deploy, publish, or live-funds authority. |

## What the pack proves

The generated pack joins:

- the MCP connector trust pack,
- the MCP connector intake pack,
- the workflow control plane,
- the gateway policy pack,
- and the authorization conformance profile.

For production connector namespaces, it records the gateway attestation
controls that must exist: per-client consent, short-lived workload
identity, token-passthrough denial, audit, session binding, and write or
approval controls where applicable.

For the latest MCP authorization revision, it also records the metadata
evidence a production gateway should retain: protected-resource metadata
discovery, authorization-server discovery, client ID metadata document
validation, the recorded authorization-server issuer, RFC 9207 `iss`
support, resource indicator and audience values, JWKS or introspection
validation, redirect policy, scope challenge policy, token confirmation
method, PKCE `S256` and `code_challenge_methods_supported`, and
step-up authorization policy.

For candidate MCP servers, it evaluates the detailed intake profile for
resource indicators, audience validation, PKCE, short-lived tokens,
client ID metadata documents, OAuth metadata SSRF, authorization URL
scheme allowlisting, sender-constrained presentation, enterprise-managed
ID-JAG grants when required, scope challenge handling, step-up
authorization, private-network exposure, token passthrough, session
binding, and audit evidence before promotion.

## Industry alignment

This feature follows current primary guidance:

- [Model Context Protocol Authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
  for protected-resource metadata discovery, OAuth client ID metadata
  documents, resource indicators, audience-bound bearer tokens, HTTPS,
  PKCE, RFC 9207 authorization-response issuer validation, issuer-bound
  client credentials, scope challenges, step-up authorization, and token
  validation. Dynamic Client Registration remains available only as a
  deprecated compatibility path. Per-user authorization-code consent
  remains the default HTTP path.
- [MCP Enterprise-Managed Authorization](https://modelcontextprotocol.io/extensions/auth/enterprise-managed-authorization)
  for the stable June 18, 2026 extension
  `io.modelcontextprotocol/enterprise-managed-authorization`. The
  enterprise IdP is the decision-maker: clients declare the extension,
  obtain an ID-JAG via RFC 8693 token exchange with audience set to the
  MCP authorization-server issuer, redeem it with the JWT bearer grant,
  and MUST NOT redirect the user to the MCP authorization-server
  authorization endpoint. The extension is opt-in and never active by
  default.
- [MCP Security Best Practices](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices)
  for confused-deputy prevention, token-passthrough avoidance, SSRF
  controls on OAuth metadata and Client ID Metadata Document fetches
  (HTTPS plus RFC 9728 Section 7.7 private/loopback/link-local
  blocking), authorization URL scheme allowlisting (`https://`, or
  `http://` loopback only; reject `javascript:`, `data:`, `file:`,
  `vbscript:`), session safety, scope minimization, and audit trails.
- [MCP Authorization Security Considerations (2026-07-28)](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations)
  for token audience binding, authorization-code protection (PKCE with
  required `S256` and `code_challenge_methods_supported` in OAuth or
  OpenID Connect discovery metadata), mix-up and confused-deputy, open
  redirection, and Client ID Metadata Document security.
- [NIST: Design Tenets for Agent Identity Management Systems](https://www.nist.gov/blogs/cybersecurity-insights/design-tenets-agent-identity-management-systems)
  for cryptographically verifiable agent identities, attenuated
  sub-agent delegation, zero standing privilege, and independent
  append-only evidence on the MCP tool path.
- [NIST NCCoE Summary of Comments on Software and Agentic AI Identity
  and Authorization](https://pages.nist.gov/nccoe-ai-identity/summary-of-comments.html)
  for sender-constrained credentials (OAuth DPoP or mTLS using SPIFFE or
  WIMSE identities) and proof-of-possession binding of ephemeral tokens
  to a stable identity anchor. MCP 2026-07-28 still uses audience-bound
  bearer tokens; this pack treats unconstrained bearer presentation as an
  enterprise deny rather than a protocol MUST.
- [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
  for tool misuse, identity abuse, agentic supply-chain risk, context
  poisoning, cascading failures, and rogue-agent containment.
- [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/)
  for the current LLM risk ranking and mappings to NIST, MITRE ATLAS,
  CWE, and the Agentic Top 10. The 2025 edition is kept as a prior
  source ID.
- [CISA AI Data Security](https://www.cisa.gov/resources-tools/resources/ai-data-security-best-practices-securing-data-used-train-operate-ai-systems)
  for provenance, integrity, access control, monitoring, third-party data
  handling, and incident evidence.
- [NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework)
  and the
  [NIST Generative AI Profile](https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-generative-artificial-intelligence)
  for governed, mapped, measured, and managed AI risk.

## Trusted-source path

The open pack is the proof model. The reviewed production opportunity is
a hosted MCP authorization scanner:

- discover live protected-resource and authorization-server metadata,
- validate OAuth client ID metadata documents,
- diff resource indicators, audiences, scopes, and redirect policy,
- alert on scope challenge drift and token-passthrough regressions,
- enforce step-up authorization receipts for approval-required calls,
- replay confused-deputy, issuer mix-up, missing PKCE S256 metadata, metadata-SSRF, unbound-token, unconstrained-bearer, and interactive enterprise-authorization tests,
- attach signed authorization receipts to agent run receipts,
- export fleet-wide evidence for AI platform review and procurement.

That is the path from open knowledge to a production MCP security
platform that a model provider, AI platform vendor, or security company
would understand.

## MCP examples

Inspect the overall pack:

```text
recipes_mcp_authorization_conformance_pack()
```

Review one connector:

```text
recipes_mcp_authorization_conformance_pack(
  connector_id="repository-contents"
)
```

Plan one runtime request:

```text
recipes_playbook_plan(
  playbook_id="mcp-authorization-conformance",
  finding="Repository-write MCP request needs OAuth and authorization conformance review."
)
```

## See also

- [MCP Connector Intake Scanner]({{< relref "/security-remediation/mcp-connector-intake-scanner" >}})
  for pre-promotion MCP server review.
- [MCP Connector Trust Registry]({{< relref "/security-remediation/mcp-connector-trust-registry" >}})
  for namespace tiers and connector evidence.
- [MCP Gateway Policy Pack]({{< relref "/security-remediation/mcp-gateway-policy" >}})
  for default-deny tool access decisions.
- [Agentic Run Receipts]({{< relref "/security-remediation/agentic-run-receipts" >}})
  for run-level proof objects that can carry authorization evidence.
