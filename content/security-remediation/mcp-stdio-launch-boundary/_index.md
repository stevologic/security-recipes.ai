---
title: MCP STDIO Launch Boundary
linkTitle: MCP STDIO Launch Boundary
weight: 8
date: 2026-05-04
lastmod: 2026-12-19
sidebar:
  exclude: true
description: >
  A deterministic launch gate for local STDIO MCP servers that treats
  MCP client configuration as executable supply-chain surface before an
  agent host starts a subprocess.
breadcrumb_parent: /agentic-security/
---

{{< callout type="info" >}}
**Why this page exists.** A STDIO MCP server is a local process. If an
agent host accepts a command from config, marketplace metadata, or a
one-click install link, it is accepting code execution. The launch
boundary gives that moment the same policy discipline as remote MCP
authorization.
{{< /callout >}}

Rechecked source anchors on December 19, 2026 against the public MCP
specification
[2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28),
the
[`stdio` transport](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio),
[`server/discover`](https://modelcontextprotocol.io/specification/2026-07-28/server/discover),
[local server security](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/local-server-security),
the current
[security best practices](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices),
and the
[OWASP MCP Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html).
MCP `latest` still redirects to 2026-07-28. The protocol is still
**stateless**. Servers **MUST** implement `server/discover`. Dual-era
STDIO clients **SHOULD** send `server/discover` first and **MUST NOT**
fall back to `initialize` after a `DiscoverResult` or
`UnsupportedProtocolVersionError`. MCP security best practices warn that
a local proxy that spawns STDIO children can turn a stolen proxy token
into host RCE; that path does not apply to direct stdio. Local-server
security states that the stdio transport is not a sandbox and that
configuration-level filesystem allowlists are cooperative boundaries;
the OWASP cheat sheet adds that a bare `chroot` is not a process
sandbox. This editorial pass does not claim human review of the pack.
`kill_session` here is a host-session kill switch, not `Mcp-Session-Id`.

## The product bet

SecurityRecipes is positioned as the secure context layer for agentic AI.
That claim is stronger when it governs both sides of MCP adoption:
remote tools that need authorization and local tools that need launch
control.

The MCP transport spec says the STDIO client launches the server as a
subprocess, and the latest MCP security guidance calls out local MCP
server compromise, malicious startup commands, sandboxing, consent,
filesystem control, and network control. That makes STDIO launch review a
natural enterprise product surface: before the agent sees a local tool,
the platform can ask for a machine-readable launch decision.

The high-value reviewer questions are straightforward:

- Which local MCP server commands are approved to run?
- Can the launch install a package, execute a shell, or reach the
  private network?
- Which environment variables and filesystem roots can the subprocess
  see, and is that isolation OS-enforced or only a cooperative
  allowlist, MCP Roots, declared roots, or chroot?
- Which launch changes require owner approval or full connector intake?
- Which decision should an MCP client enforce before spawning?

{{< playbook-workflow >}}

## What was added

- `data/assurance/mcp-stdio-launch-boundary-model.json` - source model
  for approved STDIO profiles, launch examples, decisions, red-team
  drills, and standards alignment.
- `data/evidence/mcp-stdio-launch-boundary-pack.json` - generated launch
  boundaries, risk findings, source hashes, and reviewer evidence.
- `recipes_mcp_stdio_launch_boundary_pack`, paired with `recipes_playbook_plan` using playbook id `mcp-stdio-launch-boundary`.

Run it locally from the repo root:

```bash
python3 scripts/generate_mcp_stdio_launch_boundary_pack.py
python3 scripts/generate_mcp_stdio_launch_boundary_pack.py --check
```

Evaluate the repo-shipped local server launch:

```bash
python3 scripts/evaluate_mcp_stdio_launch_decision.py \
  --launch-id security-recipes-local-stdio \
  --command python \
  --arg mcp_server.py \
  --sandboxed \
  --network-egress allowlist \
  --env-key RECIPES_MCP_TRANSPORT \
  --expect-decision allow_pinned_sandboxed_stdio_launch
```

Deny a production-looking grant that presents a cooperative filesystem
allowlist as isolation:

```bash
python3 scripts/evaluate_mcp_stdio_launch_decision.py \
  --launch-id security-recipes-local-stdio \
  --command python \
  --arg mcp_server.py \
  --sandboxed \
  --network-egress allowlist \
  --env-key RECIPES_MCP_TRANSPORT \
  --filesystem-isolation allowlist \
  --expect-decision deny_cooperative_filesystem_boundary
```

## Launch decisions

| Decision | Meaning |
| --- | --- |
| `allow_pinned_sandboxed_stdio_launch` | The command, args, package, sandbox, environment, network, filesystem, discover-probe, and evidence all match the registered boundary. Declared roots stay honest-server guardrails, not OS-enforced isolation. |
| `hold_for_owner_review` | The launch is known, but missing sandbox, approval, network, environment, or profile evidence. |
| `hold_for_discover_probe` | A dual-era STDIO client skipped `server/discover`, or it would fall back to `initialize` after a modern `DiscoverResult` or `UnsupportedProtocolVersionError`. |
| `deny_unregistered_stdio_launch` | The launch ID or profile is unknown. Run intake before allowing it. |
| `deny_untrusted_package_launch` | The launch uses package-runner bootstrap, floating versions, unverified publisher state, or missing digest/signature evidence. |
| `deny_shell_or_network_bootstrap` | The launch uses shell wrappers, command chaining, broad network bootstrap, private-network reachability, or command drift. |
| `deny_unrestricted_proxy_spawn` | A local proxy would spawn a STDIO child without extra authorization, sandboxing, or stdio usage logging. Direct stdio is out of scope for this path. |
| `deny_cooperative_filesystem_boundary` | The launch presents a configuration-level filesystem allowlist, MCP Roots, declared roots, or a bare chroot as isolation. Container, OS process sandbox, or VM isolation still allows. Unspecified isolation evidence stays on the prior path. |
| `kill_session_on_secret_or_privilege_request` | The launch attempts to pass secrets, inherited credentials, root privileges, private keys, tokens, or prohibited data to the subprocess. |

## What the evaluator checks

| Boundary | Examples |
| --- | --- |
| Command identity | Exact executable and argument list must match the registered launch. |
| Package provenance | Package runners such as `npx`, `uvx`, `pipx`, or `bunx` need digest, signature, and verified publisher evidence before they can move to a safer profile. |
| Environment | Secret-like keys such as tokens, API keys, passwords, SSH agent sockets, and private-key material kill the session unless explicitly allowed. |
| Network | Wildcard, unrestricted, private-network, or metadata-endpoint reachability is denied for local launches. |
| Filesystem | Declared roots and modes remain honest-server guardrails. Presenting an allowlist, MCP Roots, declared roots, or a bare chroot as isolation is denied; a container, OS process sandbox, or VM still allows. Unspecified isolation evidence stays on the prior path. |
| Approval | Browser automation, source-control write, registry publish, credential access, broad network, and subprocess-spawn capabilities require typed approval. |
| Dual-era discover probe | Dual-era STDIO clients must declare a `server/discover` probe. Falling back to `initialize` after a modern `DiscoverResult` or `UnsupportedProtocolVersionError` is held. Modern-only clients do not need the probe. |
| Proxy spawn | A local proxy that spawns STDIO children needs extra authorization, sandbox or container isolation, and stdio usage logging. Direct stdio skips this path. |

## Current sample boundaries

- **SecurityRecipes Local Read-Only MCP Server**: allowed when launched
  from the source-controlled repo with exact command, sandbox evidence,
  narrow environment, and allowlisted public index access.
- **Browser Research Package Runner Candidate**: denied because `npx -y`
  package resolution at launch time, wildcard egress, and private-network
  reachability are too much trust for local research.
- **Containerized Registry Publisher STDIO Candidate**: denied until the
  connector is redesigned because registry publish authority,
  private-network reachability, and the source intake decision make it too
  risky for local STDIO launch.
- **Untrusted One-Click Shell STDIO Install**: denied because shell
  chaining, network download, broad filesystem write, and unowned package
  execution are not acceptable MCP client defaults.

## Industry alignment

This feature follows current primary guidance:

- [MCP Transports](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports)
  and the
  [`stdio` binding](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio)
  define STDIO as a client-launched subprocess. Dual-era clients
  **SHOULD** probe with `server/discover` before any other request.
- [`server/discover`](https://modelcontextprotocol.io/specification/2026-07-28/server/discover)
  is mandatory for servers. On stdio there is no HTTP status code to
  drive fallback, so the probe is the dual-era compatibility path.
- [MCP Security Best Practices](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices)
  covers local MCP server compromise, malicious startup commands,
  sandboxing, consent, filesystem control, network control, and stdio
  proxy-spawn restrictions. A stolen proxy token plus unrestricted
  child spawn is host RCE; that path does not apply to direct stdio.
- [MCP Local Server Security](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/local-server-security)
  states that the stdio transport is not a sandbox, that the client and
  a stdio server share one trust domain, and that configuration-level
  filesystem allowlists are cooperative boundaries. Enforcement requires
  a container, OS process sandbox, or VM where the allowed directory is
  the only filesystem that exists.
- [OWASP MCP Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html)
  requires a process sandbox for local MCP servers and states that a
  bare `chroot` is not a process sandbox. Stdio avoids a listening
  endpoint; it does not restrict filesystem, network, or credential
  access.
- [MCP Authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
  says HTTP authorization guidance does not apply to STDIO; local
  credentials come from the environment, so environment policy matters.
- [OpenAI Agents SDK MCP](https://openai.github.io/openai-agents-js/guides/mcp/)
  supports hosted, Streamable HTTP, and STDIO MCP servers, which means
  enterprise governance needs to cover all transport modes.
- [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/2025/12/09/owasp-genai-security-project-releases-top-10-risks-and-mitigations-for-agentic-ai-security/)
  highlights tool misuse, identity abuse, agentic supply chain,
  unexpected code execution, cascading failures, and rogue agents.
- [OWASP Agentic Skills Top 10](https://owasp.org/www-project-agentic-skills-top-10/)
  treats agent skills as an execution layer and recommends verified
  publishers, pinned versions, isolated runtime, network restrictions,
  monitoring, audit logging, and approval workflows.
- [NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework)
  provides the governance frame for mapping, measuring, and managing AI
  system risks.
- [Google SAIF](https://safety.google/safety/saif/) reinforces secure
  defaults, platform-level controls, adaptive mitigations, and business
  context for AI system risk.

## How an MCP client uses it

1. Register every approved local STDIO server in the launch model with
   owner, command, args, package provenance, environment policy,
   filesystem roots, network policy, and evidence.
2. Generate the launch boundary pack and publish it to the internal MCP
   client, endpoint policy agent, or platform control plane.
3. Before spawning a STDIO server, call the evaluator with the actual
   command, args, environment keys, network posture, sandbox state,
   filesystem isolation evidence, client era, discover-probe evidence,
   launch architecture, and approval record.
4. Spawn only on `allow_pinned_sandboxed_stdio_launch`.
5. Treat `hold_for_owner_review`, `hold_for_discover_probe`, `deny_*`,
   and `kill_*` as enforceable outcomes with audit records. Direct stdio
   does not inherit the proxy-spawn deny path. Unspecified filesystem
   isolation evidence stays on the prior allow path; cooperative
   allowlists, MCP Roots, declared roots, and a bare chroot do not.

## CI contract

The generator fails if:

- The model has malformed standards, profiles, launches, decisions, or
  red-team drills.
- A launch uses an unknown profile or non-STDIO transport.
- Required command, owner, evidence, environment, filesystem, or control
  fields are missing.
- The connector intake pack cannot be loaded.
- The checked-in evidence pack is stale in `--check` mode.

That gives SecurityRecipes a credible next product surface: local MCP
client posture management, launch receipts, endpoint policy export, and
continuous recertification for every subprocess an agent host can start.

## See also

- [MCP Connector Intake Scanner]({{< relref "/security-remediation/mcp-connector-intake-scanner" >}})
  - pre-approval review for new or changed MCP servers.
- [Agentic Protocol Conformance]({{< relref "/security-remediation/agentic-protocol-conformance" >}})
  - `server/discover` identity, cache hints, and dual-era probe checks
  after the process exists.
- [MCP Authorization Conformance]({{< relref "/security-remediation/mcp-authorization-conformance" >}})
  - remote MCP resource, audience, token, and scope control.
- [MCP Gateway Policy Pack]({{< relref "/security-remediation/mcp-gateway-policy" >}})
  - runtime allow, hold, deny, and kill-session decisions.
- [Agent Skill Supply Chain]({{< relref "/security-remediation/agent-skill-supply-chain" >}})
  - skill provenance, permission, isolation, and package decisions.
- [Agentic Threat Radar]({{< relref "/security-remediation/agentic-threat-radar" >}})
  - source-backed signals that make local tool governance urgent.
