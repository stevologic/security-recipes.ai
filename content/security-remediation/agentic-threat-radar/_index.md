---
title: Agentic Threat Radar
linkTitle: Agentic Threat Radar
weight: 18
date: 2026-05-02
lastmod: 2027-01-02
toc: true
description: >
  Source-backed radar that maps current agentic AI and MCP security
  guidance to SecurityRecipes controls, MCP tools, reviewer triggers, and
  source roadmap priorities.
sidebar:
  exclude: true
breadcrumb_parent: /agentic-security/
---

{{< callout type="info" >}}
**What this is.** The threat radar is the strategy and diligence layer
for SecurityRecipes. It answers: what changed in agentic AI security,
which source says so, which SecurityRecipes control covers it, and what
product capability should be built next.
{{< /callout >}}

SecurityRecipes is positioned as **the secure context layer for
agentic AI**. That claim is stronger when the site can prove that its
controls track the current threat landscape, not only a static set of
prompts. The Agentic Threat Radar does that by turning external
guidance into a generated evidence pack:

- Source-backed threat signals from OWASP, MCP, NIST, CISA, Microsoft,
  OpenAI, and CSA.
- Mapped SecurityRecipes capabilities such as the Secure Context Trust
  Pack, Context Poisoning Guard, MCP Gateway Policy, Agent Identity
  Ledger, Red-Team Drill Pack, Readiness Scorecard, Agentic System BOM,
  and this radar.
- Reviewer triggers that explain when an enterprise should care.
- Source roadmap actions that keep the open knowledge base aligned
  with a future hosted MCP/server business.
- Rechecked January 2, 2027 against CISA's
  [Careful Adoption of Agentic AI Services](https://www.cisa.gov/resources-tools/resources/careful-adoption-agentic-ai-services)
  (published May 1, 2026; revision date December 11, 2026). The current
  resource URL returns HTTP 200. The prior
  `/careful-adoption-agentic-si-services` path returns HTTP 301 to it.
  Joint guidance from CISA, ASD's ACSC, NSA, and international partners.
  The December 11 revision defines the system's harness and integrates
  harness-specific considerations across the recommendations, adds managed
  service providers as a security-critical dependency because they operate
  agents on behalf of organizations, and includes a vendor-neutral case
  study that illustrates defense-in-depth. Prior December 16, 2026
  corroboration for CISA's
  [Defending Against Malicious Use of Agentic Offensive Frameworks](https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks)
  (published November 30, 2026; last revised December 15, 2026), OWASP
  [Securing Agentic Applications V2](https://genai.owasp.org/resource/securing-agentic-applications-v2/),
  the [Agent Control Standard](https://genai.owasp.org/resource/agent-control-standard-acs/),
  MCP [2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28),
  and NIST's
  [identity design tenets](https://www.nist.gov/blogs/cybersecurity-insights/design-tenets-agent-identity-management-systems)
  remains current. In our reading, a buyer can still fail if unique
  short-lived agent identities are treated as enough while the harness stays
  unmanaged or a managed service provider operates agents outside the
  identity and control plane. This editorial pass does not claim human
  review of the pack. Invented version floors in leftover CVE drafts remain
  a content-risk signal: treat them as untrusted context, not a named fix.

## Generated artifact

- Source registry:
  `data/intelligence/agentic-threat-radar-sources.json`
- Generator: `scripts/generate_agentic_threat_radar.py`
- Evidence pack:
  `data/evidence/agentic-threat-radar.json`
- MCP tool:
  `recipes_agentic_threat_radar`

Regenerate and validate the pack:

```bash
python3 scripts/generate_agentic_threat_radar.py
python3 scripts/generate_agentic_threat_radar.py --check
```

{{< playbook-workflow >}}

## Current source-backed signals

| Signal | Priority | Why it matters |
| --- | --- | --- |
| Indirect prompt injection as social engineering | Critical | Agents now process hostile emails, websites, documents, tickets, and tool results; string filters are not enough. |
| MCP token passthrough and scope creep | Critical | MCP 2026-07-28 forbids token passthrough, requires per-client proxy consent, binds state handles to the authenticated user, and treats metadata fetches as SSRF-sensitive. |
| Agent identity explosion | Critical | NIST and NCCoE warn agents need distinct verifiable non-human identities and short-lived scoped credentials, reusing OAuth, SPIFFE, and MCP. NIST's October 27, 2026 design tenets add attenuated sub-agent delegation, zero standing privilege, signed mandates, and policy/reasoning separation; in our reading, unique short-lived credentials alone are not sufficient. CISA's December 11, 2026 careful-adoption revision adds that unique short-lived credentials still fail on an unmanaged harness or an unreviewed provider-operated surface. |
| Agentic offensive framework speed and scale | Critical | CISA's November 30, 2026 AOF alert, revised December 15, 2026 with a SIGMA detection rule, says ARTEX, Cairn, PentAGI, HexStrike, and Cyber Strike AI raise intrusion speed and scale without new TTPs. Least privilege, tamper-protected SIEM offload, and rehearsed containment are required. |
| Tool poisoning and shadow MCP | High | Tool descriptions, schemas, local servers, and connector updates are now part of the attack surface. |
| Context over-sharing and memory poisoning | High | Retrieval and egress policy need provenance, freshness, data-class gates, tenant isolation, and destination controls before context reaches or leaves agents. |
| Audit telemetry and evidence chain | High | Enterprises need correlated records for context retrieval, tool calls, policy decisions, reviews, and scanner proof. NIST requires independent append-only evidence of identity, delegated intent, and actions so a compromised agent cannot rewrite its own logs. |
| Human approval and tool safeguards | High | Approval must become a typed, policy-enforced control at defined risk thresholds, with signed mandate statements and consent-fatigue-aware HITL rather than habitual unstructured prompts. |
| AI data security and provenance | High | Guidance is converging on data integrity, monitoring, lifecycle governance, and provenance for AI operations. |
| Continuous red-team replay and evals | High | Model, prompt, connector, and context drift can invalidate a previously safe workflow. OWASP V2 treats assurance testing as a lifecycle control, so architecture, tool, prompt, or memory changes re-open the test surface. |
| Runtime protection as a lifecycle control | High | OWASP V2 treats runtime protection, identity/access, supply-chain security, and assurance testing as build, deploy, and operate controls, not post-deployment policy memos. ACS still requires runtime enforcement hooks. |
| Secure-by-design agentic products | Medium | Procurement and diligence will reject products that rely on careful prompting instead of safe defaults. |

## How to use it

**AI platform review.** Use the radar to decide which agentic workflows
can move from pilot to production. Critical or high signals should map
to enforced policy, identity, context, evidence, or red-team coverage
before scale.

**MCP server intake.** Ask for signals tied to `mcp-gateway-policy`,
`mcp-connector-trust-pack`, or `agent-identity-ledger` before approving
new MCP servers or connector namespaces.

**Quarterly threat model.** Treat the radar as the agenda for a
quarterly agentic security review. If a source changes, regenerate the
pack and review affected capabilities.

**Trust-review diligence.** Use the generated pack to show that
SecurityRecipes is not only content. It is a machine-readable control
story: sources, mapped risks, product surfaces, MCP tools, and roadmap
actions.

## MCP examples

Get critical signals:

```json
{
  "priority": "critical"
}
```

Get signals that support the secure context layer:

```json
{
  "capability_id": "secure-context-trust-pack",
  "minimum_score": 85
}
```

Get signals tied to outbound context movement:

```json
{
  "capability_id": "context-egress-boundary"
}
```

Get one signal with sources and mapped capabilities:

```json
{
  "signal_id": "indirect-prompt-injection-social-engineering"
}
```

Get the CISA AOF speed-and-scale signal:

```json
{
  "signal_id": "agentic-offensive-framework-speed-and-scale"
}
```

## Source anchors

The source registry should be updated when major guidance changes.
The current anchors include:

- [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/2025/12/09/owasp-genai-security-project-releases-top-10-risks-and-mitigations-for-agentic-ai-security/)
- [Securing Agentic Applications V2](https://genai.owasp.org/resource/securing-agentic-applications-v2/)
- [OWASP Agent Control Standard](https://genai.owasp.org/resource/agent-control-standard-acs/)
- [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/)
- [MCP Authorization Specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
- [MCP Security Best Practices](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices)
- [NIST agent identity foundation](https://www.nist.gov/blogs/cybersecurity-insights/back-future-why-agentic-ai-needs-strong-identity-foundation)
- [NIST NCCoE comments on software and agentic AI identity](https://pages.nist.gov/nccoe-ai-identity/summary-of-comments.html)
- [NIST design tenets for agent identity management systems](https://www.nist.gov/blogs/cybersecurity-insights/design-tenets-agent-identity-management-systems)
- [Microsoft guidance on indirect prompt injection](https://learn.microsoft.com/en-us/security/zero-trust/sfi/defend-indirect-prompt-injection)
- [OpenAI guidance on prompt injections](https://openai.com/index/prompt-injections)
- [OpenAI Agent Builder safety guidance](https://developers.openai.com/api/docs/guides/agent-builder-safety)
- [NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework)
- [NIST AI RMF Generative AI Profile](https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-generative-artificial-intelligence)
- [CISA AI Data Security guidance](https://www.cisa.gov/resources-tools/resources/ai-data-security-best-practices-securing-data-used-train-operate-ai-systems)
- [CISA Careful Adoption of Agentic AI Services](https://www.cisa.gov/resources-tools/resources/careful-adoption-agentic-ai-services)
- [CISA Defending Against Malicious Use of Agentic Offensive Frameworks](https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks)
- [CISA Secure by Design for AI](https://www.cisa.gov/news-events/news/software-must-be-secure-design-and-artificial-intelligence-no-exception)
- [CSA MCP Security Resource Center announcement](https://cloudsecurityalliance.org/articles/securing-the-agentic-ai-control-plane-announcing-the-mcp-security-resource-center)
- [CSA agentic AI and MCP identity guidance](https://cloudsecurityalliance.org/blog/2025/07/10/agentic-ai-mcp-and-the-identity-explosion-you-can-t-ignore)
