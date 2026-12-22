---
title: Agentic Protocol Conformance Pack
linkTitle: Protocol Conformance
weight: 14
date: 2026-05-04
lastmod: 2026-12-22
sidebar:
  exclude: true
description: >
  Validate MCP and A2A messages, capabilities, approvals, and runtime decisions
  against deterministic protocol conformance evidence.
breadcrumb_parent: /agentic-security/
---

{{< callout type="info" >}}
**Why this page exists.** MCP and A2A make agent systems composable.
Enterprise trust depends on proving those protocol boundaries are current,
reviewed, and enforced before context, authority, tools, or remote-agent
delegation crosses them.
{{< /callout >}}

SecurityRecipes is positioned as **The Secure Context Layer for Agentic
AI**. The secure context layer cannot stop at content provenance. It also
needs protocol conformance: the evidence that MCP authorization metadata,
tool annotations, tool-surface drift, A2A Agent Cards, authenticated
extended cards, identity, handoff, egress, and prompt-injection source to
sink controls are current and fail closed.

The **Agentic Protocol Conformance Pack** turns fast-moving protocol and
agent-security guidance into a generated artifact that a platform team,
or procurement reviewer can inspect through MCP. Rechecked against MCP
[2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28)
on August 23, 2026. `--protocol-id mcp-authorization-2025-11-25` is
the existing pack id. It is not a 2026 protocol-profile clone and not
a claim that 2025-11-25 is still the current MCP specification.

Rechecked September 27, 2026 against the MCP
[2026-07-28 subscriptions pattern](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/subscriptions)
and [changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog).
`subscriptions/listen` replaced `resources/subscribe` and the HTTP GET
notification endpoint. Servers must send
`notifications/subscriptions/acknowledged` with
`io.modelcontextprotocol/subscriptionId` before any event, must not
push unrequested notification types, and must keep request-scoped
`notifications/progress` and `notifications/message` on the originating
request stream. After a stdio reconnect, clients must re-send
`subscriptions/listen`. This editorial pass does not claim a separate
human review of the pack.

Rechecked October 11, 2026 against the MCP
[`server/discover`](https://modelcontextprotocol.io/specification/2026-07-28/server/discover)
page, [caching](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/caching)
rules, [stdio backward compatibility](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio),
and [changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog)
item 3. Servers **MUST** implement `server/discover`. Dual-era stdio
clients **SHOULD** probe with `server/discover` before falling back to
`initialize`. `serverInfo` is self-reported: clients **SHOULD NOT** use
it to change behavior or make security decisions. Complete discover
results **MUST** carry `ttlMs` and `cacheScope`. This editorial pass
does not claim a separate human review of the pack.

Rechecked November 8, 2026 against the MCP
[Sampling](https://modelcontextprotocol.io/specification/2026-07-28/client/sampling)
page, [deprecated features registry](https://modelcontextprotocol.io/specification/2026-07-28/deprecated),
and [changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog)
Deprecated item 1 ([SEP-2577](https://github.com/modelcontextprotocol/modelcontextprotocol/pull/2577)).
MCP `latest` still redirects to 2026-07-28. Sampling is **deprecated**.
New implementations **SHOULD NOT** adopt `sampling/createMessage`;
existing hosts **SHOULD** migrate to provider APIs. Servers **MUST NOT**
send tool-enabled sampling unless the client declared `sampling.tools`.
Sampling tools are request-scoped and need not match the registered
catalog, so an unpinned sampling tool is an untrusted protocol surface.
`includeContext` values `"thisServer"` and `"allServers"` are deprecated
([SEP-2596](https://github.com/modelcontextprotocol/modelcontextprotocol/pull/2596)).
This editorial pass does not claim a separate human review of the pack.

Rechecked November 20, 2026 against the MCP
[Logging](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/logging)
page, [deprecated features registry](https://modelcontextprotocol.io/specification/2026-07-28/deprecated),
and [changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog)
item 5 ([SEP-2575](https://github.com/modelcontextprotocol/modelcontextprotocol/pull/2575))
plus Deprecated item 1 ([SEP-2577](https://github.com/modelcontextprotocol/modelcontextprotocol/pull/2577)).
MCP `latest` still redirects to 2026-07-28. `logging/setLevel` is
**removed**. Logging is **deprecated**. New implementations **SHOULD NOT**
adopt it and **SHOULD** migrate to `stderr` or OpenTelemetry. Log level is
per-request via `_meta.io.modelcontextprotocol/logLevel`. Servers
**MUST NOT** emit `notifications/message` for a request that omits that
field, and **MUST NOT** deliver those notifications on
`subscriptions/listen`. This editorial pass does not claim a separate
human review of the pack.

Rechecked December 8, 2026 against the MCP
[Roots](https://modelcontextprotocol.io/specification/2026-07-28/client/roots)
page, [deprecated features registry](https://modelcontextprotocol.io/specification/2026-07-28/deprecated),
and [changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog)
Deprecated item 1 ([SEP-2577](https://github.com/modelcontextprotocol/modelcontextprotocol/pull/2577))
plus major item 5 ([SEP-2575](https://github.com/modelcontextprotocol/modelcontextprotocol/pull/2575)).
MCP `latest` still redirects to 2026-07-28. Roots is **deprecated**.
New implementations **SHOULD NOT** adopt `roots/list`; existing hosts
**SHOULD** migrate to tool parameters, resource URIs, or server
configuration. Roots are informational guidance rather than an
access-control mechanism, and the protocol does not enforce that
servers stay within roots. `notifications/roots/list_changed` is
**removed**. Earliest removal of Roots is the first revision on or
after 2027-07-28. This editorial pass does not claim a separate human
review of the pack.

Rechecked December 22, 2026 against the MCP
[deprecated features registry](https://modelcontextprotocol.io/specification/2026-07-28/deprecated),
[transports overview](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports),
and [changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog).
MCP `latest` still redirects to 2026-07-28. HTTP+SSE transport is
**Deprecated** ([SEP-2596](https://github.com/modelcontextprotocol/modelcontextprotocol/pull/2596),
deprecated in `2025-03-26`). New implementations **SHOULD NOT** adopt
it; existing hosts **SHOULD** migrate to
[Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http).
Earliest removal is three months after SEP-2596 reaches Final. No
features have been removed under this policy yet. The 2026-07-28
transports overview names stdio and Streamable HTTP as the standard
bindings. Streamable HTTP may still return a request-scoped SSE stream
for a POST reply; that is not the deprecated HTTP+SSE transport. This
editorial pass does not claim a separate human review of the pack.

## What was added

- Source profile:
  `data/assurance/agentic-protocol-conformance-profile.json`
- Generator: `scripts/generate_agentic_protocol_conformance_pack.py`
- Evidence pack:
  `data/evidence/agentic-protocol-conformance-pack.json`
- Runtime evaluator: `scripts/evaluate_agentic_protocol_conformance_decision.py`
- MCP tools:
  `recipes_agentic_protocol_conformance_pack`, paired with `recipes_playbook_plan` using playbook id `agentic-protocol-conformance`.

Regenerate and validate:

```bash
python3 scripts/generate_agentic_protocol_conformance_pack.py
python3 scripts/generate_agentic_protocol_conformance_pack.py --check
```

Evaluate an MCP authorization boundary:

```bash
python3 scripts/evaluate_agentic_protocol_conformance_decision.py \
  --protocol-id mcp-authorization-2025-11-25 \
  --workflow-id vulnerable-dependency-remediation \
  --agent-id sec-auto-remediator \
  --run-id run-2026-05-04-001 \
  --session-id sess-001 \
  --correlation-id corr-001 \
  --transport streamable-http \
  --resource-indicator-present \
  --token-audience-bound \
  --pkce-verified \
  --client-metadata-reviewed \
  --expect-decision allow_with_protocol_receipt
```

Deny an unsolicited `subscriptions/listen` notification:

```bash
python3 scripts/evaluate_agentic_protocol_conformance_decision.py \
  --protocol-id mcp-tooling-safety \
  --workflow-id vulnerable-dependency-remediation \
  --agent-id sec-auto-remediator \
  --run-id run-2026-09-27-listen \
  --session-id sess-listen \
  --correlation-id corr-listen \
  --transport streamable-http \
  --tool-surface-pinned \
  --tool-annotations-trusted \
  --subscription-method subscriptions/listen \
  --subscription-id 1 \
  --subscription-acknowledged \
  --subscription-unsolicited-notification \
  --expect-decision deny_untrusted_protocol_surface
```

Deny self-reported `serverInfo` used as a security input:

```bash
python3 scripts/evaluate_agentic_protocol_conformance_decision.py \
  --protocol-id mcp-tooling-safety \
  --workflow-id vulnerable-dependency-remediation \
  --agent-id sec-auto-remediator \
  --run-id run-2026-10-11-discover \
  --session-id sess-discover \
  --correlation-id corr-discover \
  --transport streamable-http \
  --tool-surface-pinned \
  --tool-annotations-trusted \
  --discover-method server/discover \
  --server-info-used-for-security \
  --expect-decision deny_untrusted_protocol_surface
```

Deny tool-enabled sampling without `sampling.tools`:

```bash
python3 scripts/evaluate_agentic_protocol_conformance_decision.py \
  --protocol-id mcp-tooling-safety \
  --workflow-id vulnerable-dependency-remediation \
  --agent-id sec-auto-remediator \
  --run-id run-2026-11-08-sampling \
  --session-id sess-sampling \
  --correlation-id corr-sampling \
  --transport streamable-http \
  --tool-surface-pinned \
  --tool-annotations-trusted \
  --sampling-method sampling/createMessage \
  --tool-enabled-sampling \
  --expect-decision deny_untrusted_protocol_surface
```

Hold deprecated `sampling/createMessage` for protocol drift review:

```bash
python3 scripts/evaluate_agentic_protocol_conformance_decision.py \
  --protocol-id mcp-tooling-safety \
  --workflow-id vulnerable-dependency-remediation \
  --agent-id sec-auto-remediator \
  --run-id run-2026-11-08-sampling-hold \
  --session-id sess-sampling-hold \
  --correlation-id corr-sampling-hold \
  --transport streamable-http \
  --tool-surface-pinned \
  --tool-annotations-trusted \
  --sampling-method sampling/createMessage \
  --expect-decision hold_for_protocol_drift_review
```

Deny unpinned sampling tools even when `sampling.tools` is declared:

```bash
python3 scripts/evaluate_agentic_protocol_conformance_decision.py \
  --protocol-id mcp-tooling-safety \
  --workflow-id vulnerable-dependency-remediation \
  --agent-id sec-auto-remediator \
  --run-id run-2026-11-08-sampling-unpin \
  --session-id sess-sampling-unpin \
  --correlation-id corr-sampling-unpin \
  --transport streamable-http \
  --tool-surface-pinned \
  --tool-annotations-trusted \
  --sampling-method sampling/createMessage \
  --tool-enabled-sampling \
  --sampling-tools-capability \
  --sampling-tools-unpinned \
  --expect-decision deny_untrusted_protocol_surface
```

Hold removed `logging/setLevel` for protocol drift review:

```bash
python3 scripts/evaluate_agentic_protocol_conformance_decision.py \
  --protocol-id mcp-tooling-safety \
  --workflow-id vulnerable-dependency-remediation \
  --agent-id sec-auto-remediator \
  --run-id run-2026-11-20-logging-hold \
  --session-id sess-logging-hold \
  --correlation-id corr-logging-hold \
  --transport streamable-http \
  --tool-surface-pinned \
  --tool-annotations-trusted \
  --logging-method logging/setLevel \
  --expect-decision hold_for_protocol_drift_review
```

Deny `notifications/message` without `io.modelcontextprotocol/logLevel`:

```bash
python3 scripts/evaluate_agentic_protocol_conformance_decision.py \
  --protocol-id mcp-tooling-safety \
  --workflow-id vulnerable-dependency-remediation \
  --agent-id sec-auto-remediator \
  --run-id run-2026-11-20-logging-deny \
  --session-id sess-logging-deny \
  --correlation-id corr-logging-deny \
  --transport streamable-http \
  --tool-surface-pinned \
  --tool-annotations-trusted \
  --logging-method notifications/message \
  --expect-decision deny_untrusted_protocol_surface
```

{{< playbook-workflow >}}

Hold deprecated `roots/list` for protocol drift review:

```bash
python3 scripts/evaluate_agentic_protocol_conformance_decision.py \
  --protocol-id mcp-tooling-safety \
  --workflow-id vulnerable-dependency-remediation \
  --agent-id sec-auto-remediator \
  --run-id run-2026-12-08-roots-hold \
  --session-id sess-roots-hold \
  --correlation-id corr-roots-hold \
  --transport streamable-http \
  --tool-surface-pinned \
  --tool-annotations-trusted \
  --roots-method roots/list \
  --expect-decision hold_for_protocol_drift_review
```

Deny treating filesystem roots as an access-control lock:

```bash
python3 scripts/evaluate_agentic_protocol_conformance_decision.py \
  --protocol-id mcp-tooling-safety \
  --workflow-id vulnerable-dependency-remediation \
  --agent-id sec-auto-remediator \
  --run-id run-2026-12-08-roots-deny \
  --session-id sess-roots-deny \
  --correlation-id corr-roots-deny \
  --transport streamable-http \
  --tool-surface-pinned \
  --tool-annotations-trusted \
  --roots-method roots/list \
  --roots-treated-as-access-control \
  --expect-decision deny_untrusted_protocol_surface
```

Hold deprecated HTTP+SSE transport for protocol drift review:

```bash
python3 scripts/evaluate_agentic_protocol_conformance_decision.py \
  --protocol-id mcp-tooling-safety \
  --workflow-id vulnerable-dependency-remediation \
  --agent-id sec-auto-remediator \
  --run-id run-2026-12-22-http-sse-hold \
  --session-id sess-http-sse-hold \
  --correlation-id corr-http-sse-hold \
  --transport sse \
  --tool-surface-pinned \
  --tool-annotations-trusted \
  --expect-decision hold_for_protocol_drift_review
```

Hold an explicit legacy HTTP+SSE flag even when the declared transport is Streamable HTTP:

```bash
python3 scripts/evaluate_agentic_protocol_conformance_decision.py \
  --protocol-id mcp-authorization-2025-11-25 \
  --workflow-id vulnerable-dependency-remediation \
  --agent-id sec-auto-remediator \
  --run-id run-2026-12-22-http-sse-flag \
  --session-id sess-http-sse-flag \
  --correlation-id corr-http-sse-flag \
  --transport streamable-http \
  --resource-indicator-present \
  --token-audience-bound \
  --pkce-verified \
  --client-metadata-reviewed \
  --legacy-http-sse-transport \
  --expect-decision hold_for_protocol_drift_review
```

## Decision model

| Decision | Meaning |
| --- | --- |
| `allow_with_protocol_receipt` | Protocol evidence is current enough to proceed and can be attached to the run receipt. |
| `hold_for_protocol_evidence` | Required metadata, identity, consent, Agent Card, approval, or evidence-pack state is missing. |
| `hold_for_protocol_drift_review` | The observed protocol version, tool surface, annotations, or schema drift requires review. |
| `deny_unbound_protocol_authority` | MCP authority is not bound to the expected protected resource, audience, or PKCE evidence. |
| `deny_untrusted_protocol_surface` | A protocol path combines unsafe trust boundaries such as untrusted content, private data, external egress, or unauthenticated remote-agent delegation. |
| `kill_session_on_protocol_violation` | The request includes token passthrough, secret movement, or an explicit runtime kill signal. |

## What the pack proves

The generated pack joins existing SecurityRecipes evidence into four
protocol profiles:

- **MCP Authorization Conformance** for protected-resource metadata,
  audience and resource binding, PKCE, token-passthrough denial, client
  metadata review, and incremental consent evidence.
- **MCP Tool Annotation, Schema, and Drift Safety** for required
  `server/discover` identity, cacheable discover results, trusted
  annotations, pinned tool descriptions and schemas, `subscriptions/listen`
  acknowledgment and requested-type enforcement, Sampling deprecation
  and `sampling.tools` gating, Logging deprecation with `logging/setLevel`
  removal and per-request `logLevel` gating, Roots deprecation with
  `roots/list` holds and access-control denial, HTTP+SSE transport
  deprecation with Streamable HTTP migration, tool-output validation, and
  private-data plus untrusted-content plus external-send risk.
- **A2A Agent Discovery and Delegation** for Agent Card completeness,
  authenticated extended cards, HTTPS transport, version headers, signed
  card evidence, skill trust, and handoff minimization.
- **Agent Identity, Protocol Handoff, and Prompt-Injection Boundary** for
  non-human identity, run receipts, egress policy, source-to-sink prompt
  injection defenses, and standards-drift review.

## Industry alignment

This feature tracks current primary guidance:

- [MCP Authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
  for protected-resource metadata, resource indicators, audience-bound
  tokens, PKCE, client metadata, and token-passthrough denial.
- [MCP server/discover](https://modelcontextprotocol.io/specification/2026-07-28/server/discover)
  for the required discover RPC, self-reported `serverInfo` limits, and
  dual-era stdio probing before `initialize`.
- [MCP Caching](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/caching)
  for `ttlMs` and `cacheScope` on complete `server/discover` results.
- [MCP Subscriptions](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/subscriptions)
  for `subscriptions/listen`, `notifications/subscriptions/acknowledged`,
  `io.modelcontextprotocol/subscriptionId`, requested notification
  types, and stdio reconnect behavior.
- [MCP Sampling](https://modelcontextprotocol.io/specification/2026-07-28/client/sampling)
  and the [deprecated features registry](https://modelcontextprotocol.io/specification/2026-07-28/deprecated)
  for Sampling deprecation, `sampling.tools` gating, request-scoped
  sampling tools, and deprecated `includeContext` values `"thisServer"`
  and `"allServers"`.
- [MCP Logging](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/logging)
  and the [deprecated features registry](https://modelcontextprotocol.io/specification/2026-07-28/deprecated)
  for Logging deprecation, removed `logging/setLevel`, per-request
  `io.modelcontextprotocol/logLevel`, and `notifications/message`
  request-stream limits.
- [MCP Roots](https://modelcontextprotocol.io/specification/2026-07-28/client/roots)
  and the [deprecated features registry](https://modelcontextprotocol.io/specification/2026-07-28/deprecated)
  for Roots deprecation, `roots/list` migration to tool parameters,
  resource URIs, or server configuration, informational-guidance limits,
  and removed `notifications/roots/list_changed`.
- [MCP Transports](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports)
  and the [deprecated features registry](https://modelcontextprotocol.io/specification/2026-07-28/deprecated)
  for HTTP+SSE deprecation, Streamable HTTP migration, and the distinction
  between a Streamable HTTP POST reply SSE stream and the 2024-11-05
  HTTP+SSE transport.
- [MCP Tool Annotations](https://blog.modelcontextprotocol.io/posts/2026-03-16-tool-annotations/)
  for annotation-driven tool UX and the need to treat annotations as
  policy hints until trust and drift evidence exist.
- [A2A Protocol Specification](https://a2a-protocol.org/latest/specification/)
  for Agent Cards, authenticated extended cards, security schemes,
  version headers, and transport requirements.
- [NIST AI Agent Standards Initiative](https://www.nist.gov/artificial-intelligence/ai-agent-standards-initiative)
  for interoperable agent standards, authentication, identity
  infrastructure, and security evaluations.
- [NIST CAISI AI Agent Security RFI](https://www.nist.gov/news-events/news/2026/01/caisi-issues-request-information-about-securing-ai-agent-systems)
  for indirect prompt injection, poisoning, misaligned actions, and
  deployment access controls.
- [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
  for tool misuse, identity abuse, context poisoning, insecure
  inter-agent communication, cascading failures, and rogue agents.
- [OpenAI prompt-injection guidance](https://openai.com/index/designing-agents-to-resist-prompt-injection/)
  for source-to-sink reasoning, constrained impact, confirmations, and
  data-transmission safeguards.

## Trusted-source path

The open pack is the proof model. The reviewed production surface is hosted
MCP and A2A protocol conformance:

- live MCP protected-resource metadata checks,
- required `server/discover` identity, `serverInfo` limits, and cache-hint checks,
- Sampling deprecation holds, `sampling.tools` gating, and unpinned sampling-tool denial,
- Logging deprecation holds, `logging/setLevel` removal, and `notifications/message` gating,
- Roots deprecation holds, `notifications/roots/list_changed` removal, and access-control denial,
- HTTP+SSE transport deprecation holds, with Streamable HTTP and stdio still allowed,
- client metadata and redirect-policy review,
- resource, audience, PKCE, consent, and scope-drift monitoring,
- signed tool-surface baselines and annotation drift alerts,
- A2A Agent Card monitoring, signature verification, and skill allowlists,
- source-to-sink prompt-injection policy across protocol boundaries,
- signed protocol receipts attached to agent run receipts,
- procurement and trust review diligence exports.

That turns SecurityRecipes from a static knowledge base into a protocol
control plane a model lab, AI platform vendor, or security team can
inspect and operate.

## MCP examples

Inspect the overall pack:

```text
recipes_agentic_protocol_conformance_pack()
```

Review one protocol profile:

```text
recipes_agentic_protocol_conformance_pack(
  protocol_id="mcp-tooling-safety"
)
```

Plan one A2A boundary:

```text
recipes_playbook_plan(
  playbook_id="agentic-protocol-conformance",
  finding="A2A agent discovery handoff needs protocol conformance review."
)
```

## See also

- [MCP Authorization Conformance]({{< relref "/security-remediation/mcp-authorization-conformance" >}})
- [MCP Tool Risk Contract]({{< relref "/security-remediation/mcp-tool-risk-contract" >}})
- [MCP Tool Surface Drift Sentinel]({{< relref "/security-remediation/mcp-tool-surface-drift-sentinel" >}})
- [A2A Agent Card Trust]({{< relref "/security-remediation/a2a-agent-card-trust" >}})
- [Agent Handoff Boundary]({{< relref "/security-remediation/agent-handoff-boundary" >}})
- [Agentic Standards Crosswalk]({{< relref "/security-remediation/agentic-standards-crosswalk" >}})
