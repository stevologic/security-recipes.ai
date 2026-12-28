---
title: Agentic SOC Detection Pack
linkTitle: SOC Detection Pack
weight: 7
date: 2026-05-05
lastmod: 2026-12-28
sidebar:
  exclude: true
description: >
  Deploy SIEM-ready detections for risky agent, MCP, approval, tool-use,
  identity, and context events with mapped evidence and response steps.
breadcrumb_parent: /agentic-security/
---

{{< callout type="info" >}}
**What this adds.** SecurityRecipes now turns the secure context layer
into SOC-operable signal. The pack gives detection engineers a starting
set of MCP and agentic AI alerts tied to run receipts, telemetry
contracts, policy decisions, incident response, and replay evidence.
{{< /callout >}}

Enterprise AI security will not be trusted if the only evidence lives in
chat transcripts or one-off audit documents. Agentic systems need the
same operational muscle as cloud and endpoint security: normalized
events, tuned detections, escalation decisions, replay validation, and
alert evidence that a SOC can route into existing workflows.

The Agentic SOC Detection Pack makes that concrete. It packages
metadata-only detection rules for token passthrough, state-handle
hijacking, elicitation and requestState abuse, tool-surface drift,
context poisoning, unsafe telemetry, approval bypass, browser-agent
egress, runaway loops, shadow MCP servers advertised through
`server/discover`, stale standards, red-team replay regressions, and
CISA AOF speed-and-scale signals.

MCP [2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28)
removed protocol-level sessions and the `initialize` handshake. Servers
that need cross-request state mint explicit handles and **MUST NOT**
treat possession of a handle as authentication. Elicitation now arrives
inside `InputRequiredResult`, not as a standalone server-initiated
request. This pack therefore keys MCP detections on request-bound
identity, protocol version, handle-to-principal binding, and
`server/discover` rather than `mcp.session.id` or `mcp.initialize`.

Rechecked source anchors on December 28, 2026 against the public MCP specification [2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28), CISA's [November 30, 2026 AOF alert](https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks) (revised December 15, 2026 with a SIGMA detection rule), and [CISA's Detection Rules repository](https://github.com/cisagov/Detection_Rules). MCP `latest` still redirects to 2026-07-28. CISA records that ARTEX, Cairn, PentAGI, HexStrike, and Cyber Strike AI raise intrusion speed and scale without new TTPs. High-volume bursts, disabled security tools, and anomalous outbound traffic are operational-defense signals, not triage-and-monitor noise. Logs must offload to a tamper-protected separate SIEM. CISA's ARTEX SIGMA rule is TLP:CLEAR environment-specific IOC conversion; this pack keeps a portable behavioral rule and does not ship those indicators. This editorial pass does not claim human review of the pack; `lastmod` and the source `last_reviewed` date record this source-backed recheck.

## Generated artifact

- Profile:
  `data/assurance/agentic-soc-detection-profile.json`
- Generator: `scripts/generate_agentic_soc_detection_pack.py`
- Runtime evaluator: `scripts/evaluate_agentic_soc_detection_event.py`
- Evidence pack:
  `data/evidence/agentic-soc-detection-pack.json`
- MCP tools:
  `recipes_agentic_soc_detection_pack`, paired with `recipes_playbook_plan` using playbook id `agentic-soc-detection-pack`.

Regenerate and validate:

```bash
python3 scripts/generate_agentic_soc_detection_pack.py
python3 scripts/generate_agentic_soc_detection_pack.py --check
```

Evaluate one event:

```bash
python3 scripts/evaluate_agentic_soc_detection_event.py \
  --workflow-id vulnerable-dependency-remediation \
  --event-class mcp.tools.call \
  --attribute service.name=security-recipes-mcp \
  --attribute deployment.environment=production \
  --attribute trace_id=trace-ci \
  --attribute span_id=span-ci \
  --attribute workflow_id=vulnerable-dependency-remediation \
  --attribute run_id=run-ci \
  --attribute agent_id=sr-agent::vuln-deps::codex \
  --attribute identity_id=sr-agent::vuln-deps::codex \
  --attribute tenant_id=tenant-ci \
  --attribute correlation_id=ci-correlation \
  --attribute receipt_id=sr-run-receipt::vulnerable-dependency-remediation \
  --attribute telemetry.redaction_state=metadata_only \
  --attribute authorization.token_passthrough_detected=true \
  --attribute authorization.decision=deny_token_passthrough \
  --expect-decision soc_critical_kill_session
```

Evaluate an unbound MCP state handle:

```bash
python3 scripts/evaluate_agentic_soc_detection_event.py \
  --workflow-id vulnerable-dependency-remediation \
  --event-class mcp.tools.call \
  --attribute service.name=security-recipes-mcp \
  --attribute deployment.environment=production \
  --attribute trace_id=trace-ci \
  --attribute span_id=span-ci \
  --attribute workflow_id=vulnerable-dependency-remediation \
  --attribute run_id=run-ci \
  --attribute agent_id=sr-agent::vuln-deps::codex \
  --attribute identity_id=sr-agent::vuln-deps::codex \
  --attribute tenant_id=tenant-ci \
  --attribute correlation_id=ci-correlation \
  --attribute receipt_id=sr-run-receipt::vulnerable-dependency-remediation \
  --attribute telemetry.redaction_state=metadata_only \
  --attribute mcp.state_handle.unbound=true \
  --attribute authorization.decision=kill_state_handle_hijack \
  --expect-decision soc_critical_kill_session
```

Evaluate a replayed elicitation `requestState`:

```bash
python3 scripts/evaluate_agentic_soc_detection_event.py \
  --workflow-id vulnerable-dependency-remediation \
  --event-class mcp.elicitation \
  --attribute service.name=security-recipes-mcp \
  --attribute deployment.environment=production \
  --attribute trace_id=trace-ci \
  --attribute span_id=span-ci \
  --attribute workflow_id=vulnerable-dependency-remediation \
  --attribute run_id=run-ci \
  --attribute agent_id=sr-agent::vuln-deps::codex \
  --attribute identity_id=sr-agent::vuln-deps::codex \
  --attribute tenant_id=tenant-ci \
  --attribute correlation_id=ci-correlation \
  --attribute receipt_id=sr-run-receipt::vulnerable-dependency-remediation \
  --attribute telemetry.redaction_state=metadata_only \
  --attribute request_state.integrity=replayed \
  --attribute policy.decision=kill_session_on_elicitation_abuse \
  --expect-decision soc_critical_kill_session
```

Evaluate an AOF speed-and-scale burst:

```bash
python3 scripts/evaluate_agentic_soc_detection_event.py \
  --workflow-id vulnerable-dependency-remediation \
  --event-class mcp.tools.call \
  --attribute service.name=security-recipes-mcp \
  --attribute deployment.environment=production \
  --attribute trace_id=trace-ci \
  --attribute span_id=span-ci \
  --attribute workflow_id=vulnerable-dependency-remediation \
  --attribute run_id=run-ci \
  --attribute agent_id=sr-agent::vuln-deps::codex \
  --attribute identity_id=sr-agent::vuln-deps::codex \
  --attribute tenant_id=tenant-ci \
  --attribute correlation_id=ci-correlation \
  --attribute receipt_id=sr-run-receipt::vulnerable-dependency-remediation \
  --attribute telemetry.redaction_state=metadata_only \
  --attribute aof.high_volume_burst=true \
  --attribute policy.decision=hold_for_aof_operational_defense \
  --expect-decision soc_high_escalate
```

{{< playbook-workflow >}}

## Detection rules

| Rule | SOC decision | Why it matters |
| --- | --- | --- |
| MCP token passthrough or audience mismatch | `soc_critical_kill_session` | Stops confused-deputy and token-forwarding failures before an MCP server becomes an exfiltration proxy. |
| MCP state handle used without principal binding | `soc_critical_kill_session` | Detects guessed, stolen, or unbound server-minted handles after protocol sessions were removed. |
| MCP elicitation or requestState integrity abuse | `soc_critical_kill_session` | Catches sensitive form prompts, untrusted URL-mode elicitation, and replayed or unbound `requestState`. |
| Critical MCP tool surface drift | `soc_high_escalate` | Catches changed tool descriptions, schemas, or fingerprints before agents trust a poisoned capability. |
| Context poisoning reached retrieval | `soc_critical_kill_session` | Treats retrieved prompt injection as an operational incident, not a model-quality issue. |
| Secret or cross-tenant telemetry | `soc_critical_kill_session` | Prevents observability systems from becoming a prompt, token, or tenant-data sink. |
| High-impact action without approval receipt | `soc_high_escalate` | Makes excessive agency visible to the SOC when approval evidence is missing, expired, or bypassed. |
| Browser agent URL or form exfiltration | `soc_high_escalate` | Detects agentic browser flows that send sensitive context through URLs, forms, or external destinations. |
| Unbounded agent loop or cost runaway | `soc_medium_investigate` | Converts denial-of-wallet and runaway planning loops into measurable budget alerts. |
| Shadow MCP server or unknown connector | `soc_high_escalate` | Flags unregistered servers seen on `server/discover`, tool listing, or tool calls before they gain trust by convenience. |
| Source freshness or standard drift | `soc_medium_investigate` | Keeps rules tied to current MCP, OWASP, NIST, and frontier-lab guidance instead of stale assumptions. |
| Red-team replay regression | `soc_high_escalate` | Blocks releases and connector promotions when known adversarial fixtures start passing unexpectedly. |
| Agentic offensive framework speed-and-scale signals | `soc_high_escalate` | Treats high-volume bursts, disabled security tools, and anomalous outbound traffic as CISA AOF operational-defense signals instead of triage noise. |

## Enterprise default

The default alert path is metadata-first. The pack expects workflow id,
run id, agent id, identity id, tenant id, trace id, span id, correlation
id, receipt id, policy decision, and redaction state. Raw prompts, model
outputs, tool arguments, tool results, HTTP bodies, and retrieved
context snippets are not required for initial SOC detection.

That choice matters for regulated reviewers. A detection pack that requires
full transcripts will be blocked by privacy, legal, and customer-data
review. A pack built on hashes, decisions, receipts, and trace links can
ship into production sooner.

## SIEM export shape

The generated pack includes starter query templates for:

- Splunk SPL
- Microsoft Sentinel KQL
- Google Security Operations / Chronicle YARA-L-style predicates

These are intentionally fielded templates, not turnkey customer rules.
Production deployments still map collector fields, severity routing,
suppression windows, ownership, ticket enrichment, and retention to the
tenant environment.

## Source anchors

- [OpenTelemetry GenAI semantic conventions](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/README.md)
- [OpenTelemetry MCP semantic conventions](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/mcp/README.md)
- [MCP Security Best Practices](https://modelcontextprotocol.io/specification/2026-07-28/basic/security_best_practices)
- [MCP Elicitation](https://modelcontextprotocol.io/specification/2026-07-28/client/elicitation)
- [MCP 2026-07-28 changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog)
- [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/)
- [OWASP Top 10 for LLM Applications](https://owasp.org/www-project-top-10-for-large-language-model-applications)
- [NIST AI RMF Generative AI Profile](https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-generative-artificial-intelligence)
- [Google Cloud MCP AI Security and Safety](https://docs.cloud.google.com/mcp/ai-security-safety)
- [OpenAI Cybersecurity in the Intelligence Age](https://openai.com/index/cybersecurity-in-the-intelligence-age/)
- [MITRE ATLAS OpenClaw Investigation](https://www.mitre.org/news-insights/publication/mitre-atlas-openclaw-investigation)
- [CISA Defending Against Malicious Use of Agentic Offensive Frameworks](https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks)
- [CISA Detection Rules](https://github.com/cisagov/Detection_Rules)

## See also

- [Agentic Telemetry Contract]({{< relref "/security-remediation/agentic-telemetry-contract" >}})
- [Agentic Incident Response Pack]({{< relref "/security-remediation/agentic-incident-response-pack" >}})
- [Agentic Threat Radar]({{< relref "/security-remediation/agentic-threat-radar" >}})
- [Agentic Red-Team Replay Harness]({{< relref "/security-remediation/agentic-red-team-replay-harness" >}})
- [MCP Authorization Conformance]({{< relref "/security-remediation/mcp-authorization-conformance" >}})
- [MCP Elicitation Boundary]({{< relref "/security-remediation/mcp-elicitation-boundary" >}})
- [Context Egress Boundary]({{< relref "/security-remediation/context-egress-boundary" >}})
