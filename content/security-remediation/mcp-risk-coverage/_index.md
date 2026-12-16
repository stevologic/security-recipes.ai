---
title: MCP and Agentic Skills Risk Coverage
linkTitle: MCP Risk Coverage
weight: 18
date: 2026-05-04
lastmod: 2026-12-16
toc: true
description: >
  Map OWASP MCP Top 10 and Agentic Skills Top 10 risks to SecurityRecipes
  controls, evidence packs, MCP tools, and hosted readiness gates.
sidebar:
  exclude: true
breadcrumb_parent: /agentic-security/
---

{{< callout type="info" >}}
**What this is.** This pack turns fresh MCP and agent-skill risk
language into a reviewer-readable coverage artifact. It shows which
SecurityRecipes evidence paths and MCP tools answer each OWASP MCP Top
10 and OWASP Agentic Skills Top 10 risk.
{{< /callout >}}

SecurityRecipes is positioned as **The Secure Context Layer for Agentic
AI**. That claim needs to cover both sides of the emerging control
plane:

- **MCP and tools:** how an agent discovers, authorizes, describes,
  invokes, and audits external tools.
- **Agentic skills:** the behavior packages, rules, hooks, extensions,
  and workflow instructions that tell agents how to combine tools into
  real actions.

The **MCP and Agentic Skills Risk Coverage Pack** maps those two layers
to existing SecurityRecipes artifacts. It is designed for platform teams,
procurement reviewers, GRC, reviewers, and reviewers who need to know
whether the project tracks the newest risks without reading the whole
site. Rechecked December 16, 2026: MCP
[2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28)
is still current and **stateless**. The current
[security best practices](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices)
page is the canonical 2026-07-28 document. Servers **MUST** implement
[`server/discover`](https://modelcontextprotocol.io/specification/2026-07-28/server/discover)
and **MUST NOT** treat possession of a state handle as authentication.
CISA's [AOF alert](https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks)
(revised December 15, 2026 with a SIGMA detection rule) maps onto MCP08
telemetry and MCP09 shadow-server coverage: host-local logs, missing
burst or disabled-tool detections, and unregistered servers leave
AOF-enabled tool abuse on triage-and-monitor. OWASP
[MCP Top 10](https://owasp.org/www-project-mcp-top-10/) remains
**beta / v0.1** with IDs MCP01–MCP10:2025; the project is in Phase 3
pilot testing, with the next planned release in October 2026. OWASP
[Agentic Skills Top 10](https://owasp.org/www-project-agentic-skills-top-10/)
is a **v1.0 (2026 Edition)** project in active development. AST05 is now
**Untrusted External Instructions**; unsafe YAML/JSON loading is treated
under AST04. The pack keeps source-reference id
`mcp-security-best-practices-2025` as a labeled 2025-06-18 prior
revision and uses `mcp-security-best-practices-2026-07-28` for current
controls. This editorial pass does not claim human review of the pack.

## Generated artifact

- Source model:
  `data/assurance/mcp-risk-coverage-profile.json`
- Generator: `scripts/generate_mcp_risk_coverage_pack.py`
- Evidence pack:
  `data/evidence/mcp-risk-coverage-pack.json`
- MCP tool:
  `recipes_mcp_risk_coverage_pack`

Regenerate and validate the pack:

```bash
python3 scripts/generate_mcp_risk_coverage_pack.py
python3 scripts/generate_mcp_risk_coverage_pack.py --check
```

{{< playbook-workflow >}}

## Why this matters

MCP gives agents a common way to reach tools and context. Skills give
agents reusable workflows for using those tools. Enterprise failure
modes now cross both layers: a safe-looking tool can be poisoned, a safe
looking skill can over-request authority, and a well-scoped context
package can become unsafe when it is handed to a different agent, model,
or runtime.

This pack makes that coverage explicit:

| Risk surface | SecurityRecipes evidence |
| --- | --- |
| MCP token, scope, and authorization failures | MCP Authorization Conformance, Gateway Policy, Elicitation Boundary, Agent Identity Ledger, Entitlement Review |
| Tool poisoning and drift | MCP Tool Risk Contract, MCP Tool Surface Drift Sentinel, Connector Intake, Context Poisoning Guard |
| Local server and command execution | MCP STDIO Launch Boundary, Agent Skill Supply Chain, Action Runtime Pack |
| Shadow MCP servers | Connector Intake, Connector Trust, STDIO Launch Boundary, SOC Detection Pack, Agentic System BOM |
| Context injection and over-sharing | Secure Context Trust Pack, Context Poisoning Guard, Context Egress Boundary, Memory Boundary, Handoff Boundary |
| Malicious or over-privileged skills | Agent Skill Supply Chain, Gateway Policy, Identity Ledger, Entitlement Review, Action Runtime Pack |
| Untrusted external skill instructions | Agent Skill Supply Chain, Context Poisoning Guard, Secure Context Trust Pack, Measurement Probes, Red-Team Drills |
| Skill isolation, scanning, and update drift | Browser Agent Boundary, Measurement Probes, Red-Team Drills, Tool Surface Drift |
| Governance and trust review evidence | Enterprise Trust Center Export, Agentic System BOM, Telemetry Contract, SOC Detection Pack, Run Receipts |

## MCP examples

Get the full coverage summary:

```json
{}
```

Inspect one risk:

```json
{
  "risk_id": "MCP03"
}
```

Inspect one standard:

```json
{
  "standard_id": "owasp-agentic-skills-top-10-2026"
}
```

Find every risk covered by one capability:

```json
{
  "capability_id": "agent-skill-supply-chain-pack"
}
```

Filter for critical risks:

```json
{
  "risk_tier": "critical"
}
```

## Readiness gate

The open pack proves that SecurityRecipes understands the current MCP and
skills risk landscape. The trusted-source layer is the natural hosted
version of those controls:

- live MCP connector discovery and admission,
- tool-surface and annotation drift monitoring,
- skill registry scanning and permission review,
- endpoint launch policy for local MCP servers,
- hosted action firewall APIs,
- signed run and approval receipts,
- telemetry redaction validation,
- customer-private trust-center exports.

That is the path from useful public knowledge to a production control
plane a frontier lab, AI coding platform, cloud provider, or security
vendor could buy.

## Source anchors

Review and regenerate the pack when these sources change:

- [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/)
- [OWASP Agentic Skills Top 10](https://owasp.org/www-project-agentic-skills-top-10/)
- [Model Context Protocol Security Best Practices](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices)
- [MCP Authorization Security Considerations (2026-07-28)](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations)
- [OWASP GenAI and Agentic AI Exploit Roundup Q3 2026](https://genai.owasp.org/2026/10/08/genai-and-agentic-ai-exploit-roundup-q3-2026/)
- [NIST AI RMF Generative AI Profile](https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-generative-artificial-intelligence)
- [CISA Secure by Design](https://www.cisa.gov/securebydesign)

## See also

- [Agentic Standards Crosswalk]({{< relref "/security-remediation/agentic-standards-crosswalk" >}})
- [Enterprise Trust Center Export]({{< relref "/security-remediation/enterprise-trust-center-export" >}})
- [MCP Authorization Conformance]({{< relref "/security-remediation/mcp-authorization-conformance" >}})
- [MCP Elicitation Boundary]({{< relref "/security-remediation/mcp-elicitation-boundary" >}})
- [MCP Tool Surface Drift Sentinel]({{< relref "/security-remediation/mcp-tool-surface-drift-sentinel" >}})
- [Agentic SOC Detection Pack]({{< relref "/security-remediation/agentic-soc-detection-pack" >}})
- [Agent Skill Supply Chain]({{< relref "/security-remediation/agent-skill-supply-chain" >}})
- [Agentic Action Runtime Pack]({{< relref "/security-remediation/agentic-action-runtime" >}})
