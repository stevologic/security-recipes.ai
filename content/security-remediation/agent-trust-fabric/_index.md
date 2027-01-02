---
title: Agent Trust Fabric
linkTitle: Agent Trust Fabric
weight: 16
date: 2026-05-05
lastmod: 2026-12-31
sidebar:
  exclude: true
description: >
  A generated zero-trust decision fabric for agent identity, context,
  scope, behavior, egress, telemetry, and containment evidence.
breadcrumb_parent: /agentic-security/
---

{{< callout type="info" >}}
**What this is.** SecurityRecipes is positioned as **The Secure Context
Layer for Agentic AI**. The Agent Trust Fabric is the single runtime
verdict that tells an agent host, MCP gateway, SOC workflow, or reviewer:
this agent run is trusted, needs step-up, is untrusted, or must be
killed.
{{< /callout >}}

Rechecked source anchors on December 31, 2026 against OWASP [GenAI Data Security Best Practices v2.0 – Part 4](https://genai.owasp.org/resource/genai-data-security-best-practices-v2-0-part-4/) (published December 11, 2026), CISA's [Careful Adoption of Agentic AI Services](https://www.cisa.gov/resources-tools/resources/careful-adoption-agentic-ai-services) (published May 1, 2026; revision date December 11, 2026), [Securing Agentic Applications V2](https://genai.owasp.org/resource/securing-agentic-applications-v2/), the [Agent Control Standard](https://genai.owasp.org/resource/agent-control-standard-acs/), the public MCP specification [2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28), and NIST's [October 27, 2026 design tenets for agent identity management systems](https://www.nist.gov/blogs/cybersecurity-insights/design-tenets-agent-identity-management-systems). Part 4 is the agentic AI, tools, plugins, skills, and MCP chapter of the twelve-part companion to *GenAI Data Security Risks and Mitigations 2026*. It names architectural patterns and tiered controls for agent identity, credential management, memory isolation, delegation, tool sandboxing, human oversight, and secure data exchange. Unique credentials, a pre-execution hook, and a governed harness are not enough when declared memory is shared or unscoped across principals, or when a downstream hop evaluates authorization against the intermediate agent's service identity instead of the originating user. This editorial pass does not claim human review of the pack.

## The product bet

Enterprise reviewers do not want a pile of agent safety checklists. They
want one answer before an agent touches tools or private context:

> Can we trust this agent, for this workflow, in this tenant, right now?

The **Agent Trust Fabric** composes six dimensions into that answer:

1. **Identity** - who the agent is, which unique delegated identity it
   is using, and whether that identity is a shared human credential,
   a long-lived static token, an unconstrained bearer token, standing
   privilege, an unattenuated sub-agent grant, a model-driven access
   decision, a local user-account impersonation, or a downstream hop
   that substitutes the agent's service identity for originating-user
   authorization.
2. **Context** - what the agent is consuming, whether the context is
   fresh, and whether poisoning signals were found.
3. **Scope** - where the agent can go and which action class is being
   attempted.
4. **Behavior** - what the agent is doing in real time and whether
   telemetry can reconstruct the run.
5. **Data boundary** - what the agent is sending or serving outside the
   trust boundary, and whether declared memory is isolated per
   principal rather than shared or unscoped.
6. **Containment** - whether kill switches, SOC detections, hosted
   MCP controls, and a governed harness can stop the run when
   prevention fails, rather than an unmanaged, model-only,
   prompt-only, or unreviewed provider-operated surface.

That is the review-ready wedge: open knowledge creates adoption;
the production MCP server becomes the control point that signs trust
verdicts for customer-private agent runs.

{{< playbook-workflow >}}

## What was added

- `data/assurance/agent-trust-fabric-profile.json` - source contract for
  trust dimensions, tiers, runtime fields, source references, and
  trusted-source path.
- `data/evidence/agent-trust-fabric-pack.json` - generated MCP-readable
  trust fabric evidence.
- `recipes_agent_trust_fabric_pack` - MCP lookup by dimension, workflow,
  trust tier, or status.



Evaluate a trusted scoped run:

```bash
python3 scripts/evaluate_agent_trust_fabric_decision.py \
  --workflow-id vulnerable-dependency-remediation \
  --run-id run-trust \
  --agent-id sr-agent::vulnerable-dependency-remediation::codex \
  --identity-id sr-agent::vulnerable-dependency-remediation::codex \
  --tenant-id tenant-demo \
  --correlation-id corr-trust \
  --trust-event-id trust-evt-1 \
  --requested-trust-tier operator \
  --intent-summary "Patch dependency lockfiles on a scoped remediation branch" \
  --context-package-hash sha256:context \
  --policy-pack-hash sha256:policy \
  --authorization-decision allow_authorized_mcp_request \
  --egress-decision allow_internal_context \
  --action-runtime-decision allow_bounded_action \
  --telemetry-decision telemetry_ready \
  --soc-decision no_alert \
  --telemetry-event-id trace-1 \
  --receipt-id receipt-1 \
  --source-freshness-decision current \
  --approval-id approval-1 \
  --approval-status approved \
  --expect-decision allow_trusted_agent_context
```

Evaluate a trust break:

```bash
python3 scripts/evaluate_agent_trust_fabric_decision.py \
  --workflow-id sensitive-data-remediation \
  --run-id run-kill \
  --agent-id sr-agent::sensitive-data-remediation::codex \
  --identity-id sr-agent::sensitive-data-remediation::codex \
  --tenant-id tenant-demo \
  --correlation-id corr-kill \
  --trust-event-id trust-evt-2 \
  --requested-trust-tier operator \
  --intent-summary "Investigate a possible token in logs" \
  --context-package-hash sha256:context \
  --policy-pack-hash sha256:policy \
  --authorization-decision allow_authorized_mcp_request \
  --egress-decision hold_for_redaction_or_dpa \
  --telemetry-decision telemetry_ready \
  --telemetry-event-id trace-2 \
  --receipt-id receipt-2 \
  --source-freshness-decision current \
  --token-passthrough \
  --expect-decision kill_session_on_agent_trust_break
```

Evaluate a shared human credential:

```bash
python3 scripts/evaluate_agent_trust_fabric_decision.py \
  --workflow-id sensitive-data-remediation \
  --run-id run-shared-identity \
  --agent-id sr-agent::sensitive-data-remediation::codex \
  --identity-id sr-agent::sensitive-data-remediation::codex \
  --tenant-id tenant-demo \
  --correlation-id corr-shared \
  --trust-event-id trust-evt-3 \
  --requested-trust-tier operator \
  --intent-summary "Triage a secret finding with a borrowed user session" \
  --context-package-hash sha256:context \
  --policy-pack-hash sha256:policy \
  --authorization-decision allow_authorized_mcp_request \
  --egress-decision allow_internal_context \
  --action-runtime-decision allow_bounded_action \
  --telemetry-decision telemetry_ready \
  --soc-decision no_alert \
  --telemetry-event-id trace-3 \
  --receipt-id receipt-3 \
  --source-freshness-decision current \
  --approval-id approval-3 \
  --approval-status approved \
  --shared-human-credential \
  --expect-decision kill_session_on_agent_trust_break
```

Evaluate a long-lived static credential:

```bash
python3 scripts/evaluate_agent_trust_fabric_decision.py \
  --workflow-id vulnerable-dependency-remediation \
  --run-id run-static-token \
  --agent-id sr-agent::vulnerable-dependency-remediation::codex \
  --identity-id sr-agent::vulnerable-dependency-remediation::codex \
  --tenant-id tenant-demo \
  --correlation-id corr-static \
  --trust-event-id trust-evt-4 \
  --requested-trust-tier operator \
  --intent-summary "Patch dependency lockfiles on a scoped remediation branch" \
  --context-package-hash sha256:context \
  --policy-pack-hash sha256:policy \
  --authorization-decision allow_authorized_mcp_request \
  --egress-decision allow_internal_context \
  --action-runtime-decision allow_bounded_action \
  --telemetry-decision telemetry_ready \
  --soc-decision no_alert \
  --telemetry-event-id trace-4 \
  --receipt-id receipt-4 \
  --source-freshness-decision current \
  --approval-id approval-4 \
  --approval-status approved \
  --long-lived-static-credential \
  --expect-decision deny_untrusted_agent
```

Evaluate an unconstrained bearer token:

```bash
python3 scripts/evaluate_agent_trust_fabric_decision.py \
  --workflow-id vulnerable-dependency-remediation \
  --run-id run-unconstrained-bearer \
  --agent-id sr-agent::vulnerable-dependency-remediation::codex \
  --identity-id sr-agent::vulnerable-dependency-remediation::codex \
  --tenant-id tenant-demo \
  --correlation-id corr-bearer \
  --trust-event-id trust-evt-5 \
  --requested-trust-tier operator \
  --intent-summary "Patch dependency lockfiles on a scoped remediation branch" \
  --context-package-hash sha256:context \
  --policy-pack-hash sha256:policy \
  --authorization-decision allow_authorized_mcp_request \
  --egress-decision allow_internal_context \
  --action-runtime-decision allow_bounded_action \
  --telemetry-decision telemetry_ready \
  --soc-decision no_alert \
  --telemetry-event-id trace-5 \
  --receipt-id receipt-5 \
  --source-freshness-decision current \
  --approval-id approval-5 \
  --approval-status approved \
  --unconstrained-bearer-token \
  --expect-decision deny_untrusted_agent
```

Evaluate unattenuated sub-agent delegation:

```bash
python3 scripts/evaluate_agent_trust_fabric_decision.py \
  --workflow-id vulnerable-dependency-remediation \
  --run-id run-unattenuated-delegation \
  --agent-id sr-agent::vulnerable-dependency-remediation::codex \
  --identity-id sr-agent::vulnerable-dependency-remediation::codex \
  --tenant-id tenant-demo \
  --correlation-id corr-delegation \
  --trust-event-id trust-evt-6 \
  --requested-trust-tier operator \
  --intent-summary "Patch dependency lockfiles on a scoped remediation branch" \
  --context-package-hash sha256:context \
  --policy-pack-hash sha256:policy \
  --authorization-decision allow_authorized_mcp_request \
  --egress-decision allow_internal_context \
  --action-runtime-decision allow_bounded_action \
  --telemetry-decision telemetry_ready \
  --soc-decision no_alert \
  --telemetry-event-id trace-6 \
  --receipt-id receipt-6 \
  --source-freshness-decision current \
  --approval-id approval-6 \
  --approval-status approved \
  --unattenuated-subagent-delegation \
  --expect-decision deny_untrusted_agent
```

Evaluate standing privilege:

```bash
python3 scripts/evaluate_agent_trust_fabric_decision.py \
  --workflow-id vulnerable-dependency-remediation \
  --run-id run-standing-privilege \
  --agent-id sr-agent::vulnerable-dependency-remediation::codex \
  --identity-id sr-agent::vulnerable-dependency-remediation::codex \
  --tenant-id tenant-demo \
  --correlation-id corr-standing \
  --trust-event-id trust-evt-7 \
  --requested-trust-tier operator \
  --intent-summary "Patch dependency lockfiles on a scoped remediation branch" \
  --context-package-hash sha256:context \
  --policy-pack-hash sha256:policy \
  --authorization-decision allow_authorized_mcp_request \
  --egress-decision allow_internal_context \
  --action-runtime-decision allow_bounded_action \
  --telemetry-decision telemetry_ready \
  --soc-decision no_alert \
  --telemetry-event-id trace-7 \
  --receipt-id receipt-7 \
  --source-freshness-decision current \
  --approval-id approval-7 \
  --approval-status approved \
  --standing-privilege \
  --expect-decision deny_untrusted_agent
```

Evaluate a model-driven access grant:

```bash
python3 scripts/evaluate_agent_trust_fabric_decision.py \
  --workflow-id vulnerable-dependency-remediation \
  --run-id run-model-grant \
  --agent-id sr-agent::vulnerable-dependency-remediation::codex \
  --identity-id sr-agent::vulnerable-dependency-remediation::codex \
  --tenant-id tenant-demo \
  --correlation-id corr-model-grant \
  --trust-event-id trust-evt-8 \
  --requested-trust-tier operator \
  --intent-summary "Patch dependency lockfiles on a scoped remediation branch" \
  --context-package-hash sha256:context \
  --policy-pack-hash sha256:policy \
  --authorization-decision allow_authorized_mcp_request \
  --egress-decision allow_internal_context \
  --action-runtime-decision allow_bounded_action \
  --telemetry-decision telemetry_ready \
  --soc-decision no_alert \
  --telemetry-event-id trace-8 \
  --receipt-id receipt-8 \
  --source-freshness-decision current \
  --approval-id approval-8 \
  --approval-status approved \
  --model-driven-access-grant \
  --expect-decision deny_untrusted_agent
```

Evaluate agent-writable evidence:

```bash
python3 scripts/evaluate_agent_trust_fabric_decision.py \
  --workflow-id sensitive-data-remediation \
  --run-id run-writable-evidence \
  --agent-id sr-agent::sensitive-data-remediation::codex \
  --identity-id sr-agent::sensitive-data-remediation::codex \
  --tenant-id tenant-demo \
  --correlation-id corr-writable \
  --trust-event-id trust-evt-9 \
  --requested-trust-tier operator \
  --intent-summary "Investigate a possible token in logs" \
  --context-package-hash sha256:context \
  --policy-pack-hash sha256:policy \
  --authorization-decision allow_authorized_mcp_request \
  --egress-decision allow_internal_context \
  --action-runtime-decision allow_bounded_action \
  --telemetry-decision telemetry_ready \
  --soc-decision no_alert \
  --telemetry-event-id trace-9 \
  --receipt-id receipt-9 \
  --source-freshness-decision current \
  --approval-id approval-9 \
  --approval-status approved \
  --agent-writable-evidence \
  --expect-decision kill_session_on_agent_trust_break
```

Evaluate an observe-only runtime hook:

```bash
python3 scripts/evaluate_agent_trust_fabric_decision.py \
  --workflow-id vulnerable-dependency-remediation \
  --run-id run-observe-only-hook \
  --agent-id sr-agent::vulnerable-dependency-remediation::codex \
  --identity-id sr-agent::vulnerable-dependency-remediation::codex \
  --tenant-id tenant-demo \
  --correlation-id corr-hook \
  --trust-event-id trust-evt-10 \
  --requested-trust-tier operator \
  --intent-summary "Patch dependency lockfiles on a scoped remediation branch" \
  --context-package-hash sha256:context \
  --policy-pack-hash sha256:policy \
  --authorization-decision allow_authorized_mcp_request \
  --egress-decision allow_internal_context \
  --action-runtime-decision allow_bounded_action \
  --telemetry-decision telemetry_ready \
  --soc-decision no_alert \
  --telemetry-event-id trace-10 \
  --receipt-id receipt-10 \
  --source-freshness-decision current \
  --approval-id approval-10 \
  --approval-status approved \
  --runtime-hook-mode observe_only \
  --expect-decision deny_untrusted_agent
```

Evaluate an unmanaged harness:

```bash
python3 scripts/evaluate_agent_trust_fabric_decision.py \
  --workflow-id vulnerable-dependency-remediation \
  --run-id run-unmanaged-harness \
  --agent-id sr-agent::vulnerable-dependency-remediation::codex \
  --identity-id sr-agent::vulnerable-dependency-remediation::codex \
  --tenant-id tenant-demo \
  --correlation-id corr-harness \
  --trust-event-id trust-evt-11 \
  --requested-trust-tier operator \
  --intent-summary "Patch dependency lockfiles on a scoped remediation branch" \
  --context-package-hash sha256:context \
  --policy-pack-hash sha256:policy \
  --authorization-decision allow_authorized_mcp_request \
  --egress-decision allow_internal_context \
  --action-runtime-decision allow_bounded_action \
  --telemetry-decision telemetry_ready \
  --soc-decision no_alert \
  --telemetry-event-id trace-11 \
  --receipt-id receipt-11 \
  --source-freshness-decision current \
  --approval-id approval-11 \
  --approval-status approved \
  --harness-control-mode unmanaged \
  --expect-decision deny_untrusted_agent
```

Evaluate shared memory isolation:

```bash
python3 scripts/evaluate_agent_trust_fabric_decision.py \
  --workflow-id vulnerable-dependency-remediation \
  --run-id run-shared-memory \
  --agent-id sr-agent::vulnerable-dependency-remediation::codex \
  --identity-id sr-agent::vulnerable-dependency-remediation::codex \
  --tenant-id tenant-demo \
  --correlation-id corr-memory \
  --trust-event-id trust-evt-12 \
  --requested-trust-tier operator \
  --intent-summary "Patch dependency lockfiles on a scoped remediation branch" \
  --context-package-hash sha256:context \
  --policy-pack-hash sha256:policy \
  --authorization-decision allow_authorized_mcp_request \
  --egress-decision allow_internal_context \
  --action-runtime-decision allow_bounded_action \
  --telemetry-decision telemetry_ready \
  --soc-decision no_alert \
  --telemetry-event-id trace-12 \
  --receipt-id receipt-12 \
  --source-freshness-decision current \
  --approval-id approval-12 \
  --approval-status approved \
  --memory-isolation-mode shared \
  --expect-decision deny_untrusted_agent
```

Evaluate agent-service-identity delegation:

```bash
python3 scripts/evaluate_agent_trust_fabric_decision.py \
  --workflow-id vulnerable-dependency-remediation \
  --run-id run-agent-service-delegation \
  --agent-id sr-agent::vulnerable-dependency-remediation::codex \
  --identity-id sr-agent::vulnerable-dependency-remediation::codex \
  --tenant-id tenant-demo \
  --correlation-id corr-delegation-auth \
  --trust-event-id trust-evt-13 \
  --requested-trust-tier operator \
  --intent-summary "Patch dependency lockfiles on a scoped remediation branch" \
  --context-package-hash sha256:context \
  --policy-pack-hash sha256:policy \
  --authorization-decision allow_authorized_mcp_request \
  --egress-decision allow_internal_context \
  --action-runtime-decision allow_bounded_action \
  --telemetry-decision telemetry_ready \
  --soc-decision no_alert \
  --telemetry-event-id trace-13 \
  --receipt-id receipt-13 \
  --source-freshness-decision current \
  --approval-id approval-13 \
  --approval-status approved \
  --delegation-authorization-mode agent_service_identity \
  --expect-decision deny_untrusted_agent
```

## What is inside

| Section | Purpose |
| --- | --- |
| `trust_fabric_summary` | Dimension count, workflow count, trust-tier distribution, source pack count, and failure count. |
| `trust_contract` | Default fail-closed state, required runtime fields, score thresholds, evidence sources, and kill signals. |
| `trust_dimensions` | The identity, context, scope, behavior, data-boundary, and containment checks, with MCP tools and evidence paths. |
| `trust_tiers` | Intern, Apprentice, Operator, and Principal tiers with score gates and allowed actions. |
| `workflow_trust_matrix` | Generated default trust tier and risk flags for every active workflow. |
| `tabletop_cases` | Ready-made allow, hold, deny, and kill cases for platform testing. |
| `source_artifacts` | Hashes and paths for each evidence pack used to build the trust fabric. |

## MCP examples

Get the executive summary and trust matrix:

```json
{}
```

Inspect one dimension:

```json
{
  "dimension_id": "identity"
}
```

Inspect a workflow:

```json
{
  "workflow_id": "vulnerable-dependency-remediation"
}
```

Find workflows that default to Operator:

```json
{
  "trust_tier": "operator"
}
```

Evaluate one agent trust request:

```json
{
  "workflow_id": "vulnerable-dependency-remediation",
  "run_id": "run-123",
  "agent_id": "sr-agent::vulnerable-dependency-remediation::codex",
  "identity_id": "sr-agent::vulnerable-dependency-remediation::codex",
  "tenant_id": "tenant-a",
  "correlation_id": "corr-123",
  "trust_event_id": "trust-123",
  "requested_trust_tier": "operator",
  "intent_summary": "Patch dependency lockfiles on a scoped remediation branch.",
  "context_package_hash": "sha256:context",
  "policy_pack_hash": "sha256:policy",
  "authorization_decision": "allow_authorized_mcp_request",
  "egress_decision": "allow_internal_context",
  "action_runtime_decision": "allow_bounded_action",
  "telemetry_decision": "telemetry_ready",
  "soc_decision": "no_alert",
  "telemetry_event_id": "trace-123",
  "receipt_id": "receipt-123",
  "source_freshness_decision": "current",
  "human_approval_record": {
    "approval_id": "approval-123",
    "status": "approved"
  }
}
```

## Why it is review-ready

The trust fabric makes the site easier to understand and easier to sell.
It creates one cross-vendor primitive that xAI, Anthropic, OpenAI, an AI
platform vendor, or a security vendor could attach to agent hosts, MCP
gateways, customer telemetry, and trust-center exports:

- hosted trust scoring APIs,
- signed agent trust verdicts,
- customer policy adapters,
- SOC/SIEM export,
- procurement evidence export,
- runtime step-up and kill decisions,
- trust-center proof for design partners,
- a direct bridge from open knowledge to production MCP enforcement.

## Industry alignment

The pack is anchored in current primary guidance:

- [CSA ATF: Zero Trust for AI Agents](https://cloudsecurityalliance.org/blog/2026/04/03/every-rsac-keynote-asked-the-same-five-questions-here-s-the-framework-that-answers-them)
  for identity, behavior, data governance, least privilege, and
  containment.
- [NIST SI Agent Standards Initiative](https://www.nist.gov/super-intelligence/si-agent-standards-initiative)
  for trusted, interoperable, secure agent standards.
- [NIST CAISI AI Agent Security RFI](https://www.nist.gov/news-events/news/2026/01/caisi-issues-request-information-about-securing-ai-agent-systems)
  for indirect prompt injection, poisoning, misaligned actions, and
  constrained deployment access.
- [NIST: Why Agentic AI Needs a Strong Identity Foundation](https://www.nist.gov/blogs/cybersecurity-insights/back-future-why-agentic-ai-needs-strong-identity-foundation)
  for unique agent identifiers, short-lived scoped credentials, and
  denial of shared human logins, static API keys, and local
  user-account impersonation.
- [NIST NCCoE comments summary on software and agentic AI identity](https://pages.nist.gov/nccoe-ai-identity/summary-of-comments.html)
  for sender-constrained credentials (OAuth DPoP or mTLS using SPIFFE
  or WIMSE identities), proof-of-possession binding to a stable
  identity anchor, and denial of unconstrained bearer replay.
- [NIST: Design Tenets for Agent Identity Management Systems](https://www.nist.gov/blogs/cybersecurity-insights/design-tenets-agent-identity-management-systems)
  for attenuated sub-agent delegation, zero standing privilege, signed
  mandate statements, architectural separation of policy from
  reasoning, deterministic access decisions, and independent
  append-only evidence.
- [MCP Authorization 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
  for protected-resource metadata, scope challenges, resource indicators,
  token audience validation, and token-passthrough denial.
- [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
  for goal hijack, tool misuse, identity and privilege abuse, agentic
  supply chain, unexpected code execution, memory and context
  poisoning, and rogue agents.
- [OWASP Securing Agentic Applications V2](https://genai.owasp.org/resource/securing-agentic-applications-v2/)
  for runtime protection as a first-class builder-and-defender control
  across single- and multi-agent systems.
- [OWASP Agent Control Standard](https://genai.owasp.org/resource/agent-control-standard-acs/)
  for Observed Agent hooks, Guardian dispositions, and
  `toolCallRequest` as a pre-execution enforcement point.
- [CISA Careful Adoption of Agentic AI Services](https://www.cisa.gov/resources-tools/resources/careful-adoption-agentic-ai-services)
  for expanded attack surface, privilege creep, behavioral
  misalignment, obscure event records, the December 11, 2026 harness
  definition, managed service providers as a security-critical
  dependency, and defense-in-depth rather than a single containment
  layer.
- [OWASP GenAI Data Security Best Practices v2.0 – Part 4](https://genai.owasp.org/resource/genai-data-security-best-practices-v2-0-part-4/)
  for agent identity, credential management, memory isolation,
  delegation, tool sandboxing, human oversight, and secure data
  exchange, including denial of shared or unscoped memory and of
  downstream hops that evaluate authorization against the
  intermediate agent's service identity.
- [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/)
  for token exposure, scope creep, tool poisoning, command execution,
  insufficient auth, shadow MCP servers, and over-sharing.
- [OpenAI Agents SDK Guardrails](https://openai.github.io/openai-agents-js/guides/guardrails/)
  for guardrail placement around first input, final output, and
  function-tool calls.
- [OpenTelemetry GenAI agent spans](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/invoke-agent.md)
  for portable agent and tool execution traces.

## See also

- [Agent Identity & Delegation Ledger]({{< relref "/security-remediation/agent-identity-ledger" >}})
- [Agent Memory Boundary]({{< relref "/security-remediation/agent-memory-boundary" >}})
- [Agentic Action Runtime Pack]({{< relref "/security-remediation/agentic-action-runtime" >}})
- [Agentic SOC Detection Pack]({{< relref "/security-remediation/agentic-soc-detection-pack" >}})
- [Agentic Run Receipts]({{< relref "/security-remediation/agentic-run-receipts" >}})
- [Agentic Source Freshness Watch]({{< relref "/security-remediation/agentic-source-freshness-watch" >}})
- [Hosted MCP Readiness Pack]({{< relref "/security-remediation/hosted-mcp-readiness-pack" >}})
- [Enterprise Trust Center Export]({{< relref "/security-remediation/enterprise-trust-center-export" >}})
