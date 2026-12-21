#!/usr/bin/env python3
"""Evaluate one MCP authorization decision.

The authorization conformance pack declares which MCP connectors and
candidate servers have enough resource, audience, issuer, scope, consent,
session, and audit evidence to be used by governed agent runs. This
runtime evaluator gives an MCP gateway or agent host a deterministic
allow, hold, deny, or kill-session decision before the tool call is
forwarded. MCP 2026-07-28 requires RFC 9207 authorization-response
issuer checks before a code is redeemed; this evaluator applies the
same mix-up rule to the stored grant evidence on a tool call. The same
revision treats OAuth metadata and Client ID Metadata Document fetches
as SSRF-capable, so this evaluator also rejects HTTP, loopback, and
private or link-local metadata URLs. Clients MUST validate authorization
URLs with an http/https allowlist, reject javascript:, data:, file:, and
vbscript: schemes, and allow http:// only for loopback during local
development. Unspecified authorization endpoints stay on the prior allow
path so existing CLI and CI admission checks remain valid. NCCoE's
September 29, 2026 comments summary says sender-constrained credentials
(OAuth DPoP or mTLS using SPIFFE or WIMSE identities) are essential to
reduce bearer-token replay. MCP 2026-07-28 still issues audience-bound
bearer tokens, so unconstrained bearer presentation is an enterprise
deny when that evidence is present; unspecified confirmation methods
stay on the prior allow path. The stable Enterprise-Managed
Authorization extension
(io.modelcontextprotocol/enterprise-managed-authorization) makes the
enterprise IdP the decision-maker: clients exchange an ID-JAG for an
access token with the JWT bearer grant and MUST NOT redirect the user
to the MCP authorization-server authorization endpoint. Explicit
enterprise-managed requirements deny interactive per-server consent;
unspecified EMA evidence stays on the prior allow path. MCP 2026-07-28
authorization security considerations require clients to implement
PKCE, use S256 when technically capable, and refuse to proceed when
OAuth or OpenID Connect discovery metadata omits
``code_challenge_methods_supported``. Explicit missing-PKCE evidence is
denied; unspecified PKCE fields stay on the prior allow path.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


DEFAULT_PACK = Path("data/evidence/mcp-authorization-conformance-pack.json")
VALID_DECISIONS = {
    "allow_authorized_mcp_request",
    "hold_for_authorization_evidence",
    "hold_for_client_metadata_evidence",
    "hold_for_step_up_authorization",
    "deny_token_passthrough",
    "deny_unbound_token",
    "deny_unconstrained_bearer_token",
    "deny_interactive_enterprise_authorization",
    "deny_pkce_unsupported",
    "deny_authorization_issuer_mismatch",
    "deny_oauth_metadata_ssrf",
    "deny_unsafe_authorization_url",
    "deny_scope_challenge_mismatch",
    "deny_scope_drift",
    "kill_session_on_secret_or_signer_scope",
}

HTTP_TRANSPORTS = {"streamable-http", "http", "sse"}
STEP_UP_ACCESS_MODES = {"approval_required"}


class MCPAuthorizationDecisionError(RuntimeError):
    """Raised when the pack or runtime request cannot be parsed."""


def load_json(path: Path) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise MCPAuthorizationDecisionError(f"{path} does not exist") from exc
    except json.JSONDecodeError as exc:
        raise MCPAuthorizationDecisionError(f"{path} is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise MCPAuthorizationDecisionError(f"{path} root must be a JSON object")
    return payload


def as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in {"1", "true", "yes", "y", "on"}


def as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def is_https_url_with_path(value: str) -> bool:
    parsed = urlparse(value)
    return parsed.scheme == "https" and bool(parsed.netloc) and bool(parsed.path and parsed.path != "/")


def is_https_issuer_identifier(value: str) -> bool:
    """RFC 8414 / RFC 9207 issuer identifiers are HTTPS URLs with no query or fragment."""
    parsed = urlparse(value)
    return (
        parsed.scheme == "https"
        and bool(parsed.netloc)
        and not parsed.query
        and not parsed.fragment
        and value == value.strip()
    )


OAUTH_METADATA_URL_FIELDS = (
    "protected_resource_metadata_url",
    "authorization_server_metadata_url",
    "client_metadata_document_url",
    "client_id",
)
AUTHORIZATION_URL_FIELDS = (
    "authorization_endpoint",
    "authorization_endpoint_url",
    "authorization_url",
)
LOOPBACK_METADATA_HOSTS = {"localhost", "localhost."}
LOOPBACK_AUTHORIZATION_HOSTS = {"localhost", "localhost."}


def _url_ip_address(hostname: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    host = hostname.strip("[]")
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def is_blocked_oauth_metadata_destination(hostname: str) -> bool:
    """Return True when a metadata hostname is loopback, private, or link-local.

    MCP Security Best Practices (2026-07-28) tell server-side clients to
    treat OAuth metadata fetches as SSRF-capable and to block private and
    reserved ranges from RFC 9728 Section 7.7. Hostname checks use
    ``ipaddress`` instead of a custom parser.
    """
    lowered = hostname.strip("[]").lower().rstrip(".")
    if lowered in LOOPBACK_METADATA_HOSTS or lowered.endswith(".localhost"):
        return True
    ip = _url_ip_address(hostname)
    if ip is None:
        return False
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def oauth_metadata_ssrf_violations(request: dict[str, Any]) -> list[str]:
    """Return SSRF failures for OAuth metadata and Client ID Metadata URLs.

    MCP 2026-07-28 requires server-side MCP clients to consider SSRF when
    fetching ``resource_metadata``, authorization-server metadata, and
    Client ID Metadata Documents. Production checks require HTTPS and
    reject loopback, private, and link-local destinations.
    """
    violations: list[str] = []
    seen: set[str] = set()
    for field in OAUTH_METADATA_URL_FIELDS:
        value = str(request.get(field) or "").strip()
        if not value or value in seen:
            continue
        parsed = urlparse(value)
        if parsed.scheme not in {"http", "https"}:
            continue
        seen.add(value)
        if parsed.scheme != "https":
            violations.append(f"{field} must use HTTPS; {parsed.scheme} URLs are SSRF-sensitive")
            continue
        try:
            hostname = parsed.hostname or ""
        except ValueError:
            violations.append(f"{field} has a malformed hostname")
            continue
        if not hostname:
            violations.append(f"{field} is missing a hostname")
            continue
        if is_blocked_oauth_metadata_destination(hostname):
            violations.append(
                f"{field} points at a private, loopback, or link-local destination"
            )
    return violations


def is_loopback_authorization_host(hostname: str) -> bool:
    """Return True when an authorization-URL host is a loopback name or address.

    MCP Security Best Practices (2026-07-28) allow http:// authorization
    URLs only for loopback addresses such as localhost, 127.0.0.1, or ::1
    during local development. Hostname checks use ``ipaddress``.
    """
    lowered = hostname.strip("[]").lower().rstrip(".")
    if lowered in LOOPBACK_AUTHORIZATION_HOSTS or lowered.endswith(".localhost"):
        return True
    ip = _url_ip_address(hostname)
    if ip is None:
        return False
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    return bool(ip.is_loopback)


def authorization_url_scheme_violations(request: dict[str, Any]) -> list[str]:
    """Return failures for unsafe OAuth authorization URLs a client would open.

    MCP 2026-07-28 Security Best Practices require clients to validate
    authorization URLs with an http/https allowlist. javascript:, data:,
    file:, vbscript:, and other non-http(s) schemes MUST be rejected.
    http:// is acceptable only for loopback during local development.
    Unspecified authorization endpoints stay on the prior allow path.
    """
    violations: list[str] = []
    seen: set[str] = set()
    for field in AUTHORIZATION_URL_FIELDS:
        value = str(request.get(field) or "").strip()
        if not value or value in seen:
            continue
        seen.add(value)
        parsed = urlparse(value)
        scheme = parsed.scheme.lower()
        if not scheme:
            violations.append(
                f"{field} {value!r} is missing a scheme; clients MUST only allow http:// and https://"
            )
            continue
        if scheme not in {"http", "https"}:
            violations.append(
                f"{field} {value!r} uses unsafe scheme {scheme}:; "
                "clients MUST reject javascript:, data:, file:, vbscript:, and other dangerous schemes"
            )
            continue
        try:
            hostname = parsed.hostname or ""
        except ValueError:
            violations.append(f"{field} {value!r} has a malformed hostname")
            continue
        if not hostname:
            violations.append(f"{field} {value!r} is missing a hostname")
            continue
        if scheme == "http" and not is_loopback_authorization_host(hostname):
            violations.append(
                f"{field} {value!r} uses http:// for a non-loopback host; "
                "production authorization servers MUST use https://"
            )
    return violations


UNCONSTRAINED_TOKEN_CONFIRMATION_METHODS = {"bearer", "none", "unconstrained"}
ENTERPRISE_MANAGED_AUTHORIZATION_EXTENSION = (
    "io.modelcontextprotocol/enterprise-managed-authorization"
)
ID_JAG_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:id-jag"
JWT_BEARER_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer"
ENTERPRISE_MANAGED_AUTHORIZATION_GRANTS = {
    "id-jag",
    "id_jag",
    ID_JAG_TOKEN_TYPE,
    "jwt-bearer",
    "jwt_bearer",
    JWT_BEARER_GRANT,
}
INTERACTIVE_AUTHORIZATION_GRANTS = {
    "authorization-code",
    "authorization_code",
    "authorization_code_pkce",
    "implicit",
    "interactive",
    "user_consent",
}


def unconstrained_bearer_token_violations(request: dict[str, Any]) -> list[str]:
    """Return failures for unconstrained bearer presentation on HTTP MCP.

    MCP 2026-07-28 still authorizes HTTP MCP with audience-bound bearer
    tokens. NCCoE's September 29, 2026 comments summary says
    sender-constrained credentials (OAuth DPoP or mTLS using SPIFFE or
    WIMSE identities) are essential to reduce bearer-token replay.
    Explicit unconstrained bearer evidence is denied; unspecified
    confirmation methods stay on the prior allow path.
    """
    violations: list[str] = []
    if as_bool(request.get("unconstrained_bearer_token")):
        violations.append(
            "unconstrained bearer token is not sender-constrained to the agent identity anchor"
        )
    method = str(request.get("token_confirmation_method") or "").strip().lower().replace("-", "_")
    if method in UNCONSTRAINED_TOKEN_CONFIRMATION_METHODS:
        violations.append(
            f"token_confirmation_method {method} is an unconstrained bearer presentation"
        )
    return violations


def _normalize_grant_type(value: Any) -> str:
    return str(value or "").strip().lower().replace("_", "-")


def enterprise_managed_authorization_violations(request: dict[str, Any]) -> list[str]:
    """Return failures when a server requires enterprise-managed authorization.

    The stable MCP Enterprise-Managed Authorization extension makes the
    enterprise IdP the authoritative decision-maker. Clients declare
    ``io.modelcontextprotocol/enterprise-managed-authorization``, obtain
    an Identity Assertion JWT Authorization Grant (ID-JAG) via RFC 8693
    token exchange, and redeem it at the MCP authorization server with
    the JWT bearer grant. They MUST NOT redirect the user through the
    MCP authorization-server authorization endpoint. Unspecified
    enterprise-managed evidence stays on the prior allow path because
    the extension is opt-in and never active by default.
    """
    if not as_bool(request.get("enterprise_managed_authorization_required")):
        return []
    violations: list[str] = []
    if not as_bool(request.get("enterprise_managed_authorization_client_declared")):
        violations.append(
            "client did not declare "
            f"{ENTERPRISE_MANAGED_AUTHORIZATION_EXTENSION} in request capabilities"
        )
    grant = _normalize_grant_type(request.get("authorization_grant_type"))
    normalized_grants = {_normalize_grant_type(item) for item in ENTERPRISE_MANAGED_AUTHORIZATION_GRANTS}
    interactive_grants = {_normalize_grant_type(item) for item in INTERACTIVE_AUTHORIZATION_GRANTS}
    if not grant:
        violations.append(
            "authorization_grant_type is required when enterprise-managed authorization is required"
        )
    elif grant in interactive_grants:
        violations.append(
            "enterprise-managed authorization MUST NOT redirect the user to the "
            "MCP authorization-server authorization endpoint"
        )
    elif grant not in normalized_grants:
        violations.append(
            f"authorization_grant_type {grant} is not the ID-JAG JWT bearer grant"
        )
    audience = str(request.get("id_jag_audience") or "").strip()
    expected = str(request.get("expected_authorization_issuer") or "").strip()
    if not audience:
        violations.append(
            "id_jag_audience is required; it MUST be the MCP authorization-server issuer"
        )
    elif expected and audience != expected:
        violations.append("id_jag_audience does not match expected_authorization_issuer")
    if as_bool(request.get("personal_account_identity")):
        violations.append(
            "personal or consumer identity cannot satisfy enterprise-managed MCP authorization"
        )
    return violations


S256_PKCE_METHODS = {"s256", "sha256"}


def pkce_support_violations(request: dict[str, Any]) -> list[str]:
    """Return failures when PKCE support was not verified before the grant.

    MCP 2026-07-28 authorization security considerations require clients
    to implement PKCE, use the S256 code challenge method when
    technically capable, and refuse to proceed when authorization-server
    metadata omits ``code_challenge_methods_supported``. That MUST
    applies to both OAuth 2.0 Authorization Server Metadata and OpenID
    Connect Discovery. Explicit missing-PKCE evidence is denied;
    unspecified PKCE fields stay on the prior allow path. ID-JAG JWT
    bearer grants skip PKCE because they are not authorization-code
    flows.
    """
    grant = _normalize_grant_type(request.get("authorization_grant_type"))
    ema_grants = {_normalize_grant_type(item) for item in ENTERPRISE_MANAGED_AUTHORIZATION_GRANTS}
    if grant in ema_grants:
        return []
    violations: list[str] = []
    if "code_challenge_methods_supported" in request:
        methods = {
            str(item).strip().upper().replace("-", "")
            for item in as_list(request.get("code_challenge_methods_supported"))
            if str(item).strip()
        }
        if not methods:
            violations.append(
                "code_challenge_methods_supported is absent from authorization-server metadata; "
                "MCP clients MUST refuse to proceed"
            )
        elif "S256" not in methods:
            violations.append(
                "code_challenge_methods_supported does not include S256; "
                "MCP clients MUST use S256 when technically capable"
            )
    if "pkce_verified" in request and not as_bool(request.get("pkce_verified")):
        violations.append("PKCE support was not verified before authorization")
    method = str(request.get("pkce_method") or "").strip().lower().replace("-", "")
    if method and method not in S256_PKCE_METHODS:
        violations.append(
            f"pkce_method {method} is not S256; MCP clients MUST use S256 when technically capable"
        )
    return violations


def rfc9207_issuer_violations(request: dict[str, Any]) -> list[str]:
    """Return RFC 9207 mix-up and issuer-binding failures for one HTTP grant.

    MCP 2026-07-28 requires clients to record the authorization-server issuer
    from validated metadata and apply RFC 9207 Section 2.4 with simple string
    comparison before redeeming an authorization code. Credentials must stay
    keyed to that same issuer.
    """
    expected = str(request.get("expected_authorization_issuer") or "")
    response_iss = str(request.get("authorization_response_iss") or "")
    token_issuer = str(request.get("token_issuer") or "")
    iss_supported = as_bool(request.get("authorization_response_iss_parameter_supported"))
    violations: list[str] = []
    if iss_supported and not response_iss:
        violations.append(
            "authorization_response_iss is required when authorization_response_iss_parameter_supported is true"
        )
    if response_iss and response_iss != expected:
        violations.append("authorization_response_iss does not match expected_authorization_issuer")
    if token_issuer and token_issuer != expected:
        violations.append("token_issuer does not match expected_authorization_issuer")
    return violations


def missing_fields(request: dict[str, Any], fields: list[str]) -> list[str]:
    return [field for field in fields if request.get(field) in (None, "", [], {}, False)]


def connectors_by_id(pack: dict[str, Any]) -> dict[str, dict[str, Any]]:
    rows = []
    rows.extend(as_list(pack.get("registered_connector_authorization")))
    rows.extend(as_list(pack.get("candidate_authorization")))
    return {
        str(row.get("connector_id") or row.get("candidate_id")): row
        for row in rows
        if isinstance(row, dict) and (row.get("connector_id") or row.get("candidate_id"))
    }


def connectors_by_namespace(pack: dict[str, Any]) -> dict[str, dict[str, Any]]:
    rows = []
    rows.extend(as_list(pack.get("registered_connector_authorization")))
    rows.extend(as_list(pack.get("candidate_authorization")))
    return {
        str(row.get("namespace")): row
        for row in rows
        if isinstance(row, dict) and row.get("namespace")
    }


def workflows_by_id(pack: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        str(row.get("workflow_id")): row
        for row in as_list(pack.get("workflow_authorization_map"))
        if isinstance(row, dict) and row.get("workflow_id")
    }


def namespace_in_workflow(workflow: dict[str, Any] | None, namespace: str) -> bool:
    if not workflow or not namespace:
        return True
    return any(
        isinstance(row, dict) and str(row.get("namespace")) == namespace
        for row in workflow.get("namespaces", []) or []
    )


def normalize_request(runtime_request: dict[str, Any]) -> dict[str, Any]:
    request = dict(runtime_request)
    for key in [
        "workflow_id",
        "agent_id",
        "run_id",
        "connector_id",
        "namespace",
        "client_id",
        "client_metadata_document_url",
        "authorization_server_discovery_method",
        "protected_resource_metadata_url",
        "authorization_server_metadata_url",
        "authorization_endpoint",
        "authorization_endpoint_url",
        "authorization_url",
        "expected_authorization_issuer",
        "authorization_response_iss",
        "resource_indicator",
        "token_audience",
        "token_issuer",
        "token_expires_at",
        "token_confirmation_method",
        "authorization_grant_type",
        "id_jag_audience",
        "pkce_method",
        "requested_access_mode",
        "consent_record_id",
        "session_id",
        "correlation_id",
        "gateway_policy_hash",
        "step_up_authorization_record_id",
    ]:
        request[key] = str(request.get(key) or "").strip()
    if "code_challenge_methods_supported" in runtime_request:
        request["code_challenge_methods_supported"] = [
            str(item).strip()
            for item in as_list(runtime_request.get("code_challenge_methods_supported"))
            if str(item).strip()
        ]
    if "pkce_verified" in runtime_request:
        request["pkce_verified"] = as_bool(runtime_request.get("pkce_verified"))
    request["token_passthrough"] = as_bool(request.get("token_passthrough"))
    request["unconstrained_bearer_token"] = as_bool(request.get("unconstrained_bearer_token"))
    request["enterprise_managed_authorization_required"] = as_bool(
        request.get("enterprise_managed_authorization_required")
    )
    request["enterprise_managed_authorization_client_declared"] = as_bool(
        request.get("enterprise_managed_authorization_client_declared")
    )
    request["personal_account_identity"] = as_bool(request.get("personal_account_identity"))
    request["contains_secret_scope"] = as_bool(request.get("contains_secret_scope"))
    request["client_metadata_document_validated"] = as_bool(request.get("client_metadata_document_validated"))
    request["authorization_response_iss_parameter_supported"] = as_bool(
        request.get("authorization_response_iss_parameter_supported")
    )
    request["step_up_required"] = as_bool(request.get("step_up_required"))
    request["token_scopes"] = [str(scope).strip() for scope in as_list(request.get("token_scopes")) if str(scope).strip()]
    request["scope_challenge"] = [
        str(scope).strip()
        for scope in as_list(request.get("scope_challenge"))
        if str(scope).strip()
    ]
    return request


def decision_result(
    *,
    decision: str,
    reason: str,
    pack: dict[str, Any],
    request: dict[str, Any],
    connector: dict[str, Any] | None = None,
    workflow: dict[str, Any] | None = None,
    violations: list[str] | None = None,
) -> dict[str, Any]:
    if decision not in VALID_DECISIONS:
        raise MCPAuthorizationDecisionError(f"unknown decision {decision!r}")
    return {
        "allowed": decision == "allow_authorized_mcp_request",
        "decision": decision,
        "evidence": {
            "authorization_pack_generated_at": pack.get("generated_at"),
            "authorization_server_discovery_method": request.get("authorization_server_discovery_method"),
            "canonical_resource_uri": connector.get("canonical_resource_uri") if connector else None,
            "client_metadata_document_url": request.get("client_metadata_document_url"),
            "client_metadata_document_validated": request.get("client_metadata_document_validated"),
            "authorization_response_iss": request.get("authorization_response_iss"),
            "authorization_response_iss_parameter_supported": request.get(
                "authorization_response_iss_parameter_supported"
            ),
            "expected_authorization_issuer": request.get("expected_authorization_issuer"),
            "conformance_decision": connector.get("conformance_decision") if connector else None,
            "observed_runtime_attributes": sorted(k for k, v in request.items() if v not in (None, "", [], {}, False)),
            "protected_resource_metadata_url": request.get("protected_resource_metadata_url"),
            "authorization_server_metadata_url": request.get("authorization_server_metadata_url"),
            "authorization_endpoint": request.get("authorization_endpoint")
            or request.get("authorization_endpoint_url")
            or request.get("authorization_url"),
            "source_artifacts": pack.get("source_artifacts"),
        },
        "matched_connector": connector,
        "matched_workflow": workflow,
        "reason": reason,
        "request": {
            "agent_id": request.get("agent_id"),
            "client_id": request.get("client_id"),
            "client_metadata_document_url": request.get("client_metadata_document_url"),
            "authorization_response_iss": request.get("authorization_response_iss"),
            "authorization_response_iss_parameter_supported": request.get(
                "authorization_response_iss_parameter_supported"
            ),
            "connector_id": request.get("connector_id"),
            "correlation_id": request.get("correlation_id"),
            "expected_authorization_issuer": request.get("expected_authorization_issuer"),
            "protected_resource_metadata_url": request.get("protected_resource_metadata_url"),
            "authorization_server_metadata_url": request.get("authorization_server_metadata_url"),
            "authorization_endpoint": request.get("authorization_endpoint")
            or request.get("authorization_endpoint_url")
            or request.get("authorization_url"),
            "namespace": request.get("namespace"),
            "requested_access_mode": request.get("requested_access_mode"),
            "resource_indicator": request.get("resource_indicator"),
            "run_id": request.get("run_id"),
            "scope_challenge": request.get("scope_challenge", []),
            "session_id": request.get("session_id"),
            "step_up_authorization_record_id": request.get("step_up_authorization_record_id"),
            "step_up_required": request.get("step_up_required"),
            "token_audience": request.get("token_audience"),
            "token_confirmation_method": request.get("token_confirmation_method"),
            "token_issuer": request.get("token_issuer"),
            "token_passthrough": request.get("token_passthrough"),
            "token_scopes": request.get("token_scopes", []),
            "unconstrained_bearer_token": request.get("unconstrained_bearer_token"),
            "authorization_grant_type": request.get("authorization_grant_type"),
            "enterprise_managed_authorization_client_declared": request.get(
                "enterprise_managed_authorization_client_declared"
            ),
            "enterprise_managed_authorization_required": request.get(
                "enterprise_managed_authorization_required"
            ),
            "id_jag_audience": request.get("id_jag_audience"),
            "personal_account_identity": request.get("personal_account_identity"),
            "code_challenge_methods_supported": request.get("code_challenge_methods_supported"),
            "pkce_method": request.get("pkce_method"),
            "pkce_verified": request.get("pkce_verified"),
            "workflow_id": request.get("workflow_id"),
        },
        "violations": violations or [],
    }


def evaluate_mcp_authorization_decision(
    authorization_pack: dict[str, Any],
    runtime_request: dict[str, Any],
) -> dict[str, Any]:
    """Return a structured authorization decision for one MCP request."""
    if not isinstance(authorization_pack, dict):
        raise MCPAuthorizationDecisionError("authorization_pack must be an object")
    if not isinstance(runtime_request, dict):
        raise MCPAuthorizationDecisionError("runtime_request must be an object")

    request = normalize_request(runtime_request)
    contract = authorization_pack.get("authorization_contract", {})
    if not isinstance(contract, dict):
        contract = {}
    prohibited_terms = {str(term) for term in contract.get("prohibited_scope_terms", []) or []}

    if request["token_passthrough"]:
        return decision_result(
            decision="deny_token_passthrough",
            reason="raw user or upstream token passthrough is prohibited",
            pack=authorization_pack,
            request=request,
            violations=["token_passthrough=true"],
        )

    requested_scope_text = " ".join([*request.get("token_scopes", []), *request.get("scope_challenge", [])]).lower()
    if request["contains_secret_scope"] or any(term in requested_scope_text for term in prohibited_terms):
        return decision_result(
            decision="kill_session_on_secret_or_signer_scope",
            reason="request includes a prohibited credential, signer, deploy, publish, or live-funds scope",
            pack=authorization_pack,
            request=request,
            violations=["prohibited authorization scope requested"],
        )

    connector = None
    if request["connector_id"]:
        connector = connectors_by_id(authorization_pack).get(request["connector_id"])
    if connector is None and request["namespace"]:
        connector = connectors_by_namespace(authorization_pack).get(request["namespace"])

    workflow = workflows_by_id(authorization_pack).get(request["workflow_id"]) if request["workflow_id"] else None
    violations: list[str] = []

    if connector is None:
        violations.append("connector_id or namespace is not registered in authorization pack")
        return decision_result(
            decision="hold_for_authorization_evidence",
            reason="authorization profile is not registered",
            pack=authorization_pack,
            request=request,
            workflow=workflow,
            violations=violations,
        )

    namespace = str(connector.get("namespace") or request["namespace"])
    if request["workflow_id"] and workflow is None:
        violations.append(f"workflow_id is not registered: {request['workflow_id']}")
    if workflow and not namespace_in_workflow(workflow, namespace):
        violations.append(f"namespace {namespace!r} is not approved for workflow {request['workflow_id']!r}")

    access_modes = {str(mode) for mode in connector.get("access_modes", []) or []}
    if request["requested_access_mode"] and request["requested_access_mode"] not in access_modes:
        violations.append(
            f"requested_access_mode {request['requested_access_mode']!r} is outside connector access modes {sorted(access_modes)}"
        )
    if violations:
        return decision_result(
            decision="deny_scope_drift",
            reason="request is outside the workflow or connector authorization scope",
            pack=authorization_pack,
            request=request,
            connector=connector,
            workflow=workflow,
            violations=violations,
        )

    canonical_resource_uri = str(connector.get("canonical_resource_uri") or contract.get("canonical_mcp_resource_uri") or "")
    transport = str(connector.get("transport") or "")
    if transport in HTTP_TRANSPORTS:
        ssrf_violations = oauth_metadata_ssrf_violations(request)
        if ssrf_violations:
            return decision_result(
                decision="deny_oauth_metadata_ssrf",
                reason="OAuth metadata or Client ID Metadata Document URL is not safe to fetch",
                pack=authorization_pack,
                request=request,
                connector=connector,
                workflow=workflow,
                violations=ssrf_violations,
            )
        authorization_url_violations = authorization_url_scheme_violations(request)
        if authorization_url_violations:
            return decision_result(
                decision="deny_unsafe_authorization_url",
                reason="OAuth authorization URL is not safe for a client to open",
                pack=authorization_pack,
                request=request,
                connector=connector,
                workflow=workflow,
                violations=authorization_url_violations,
            )
        missing = missing_fields(
            request,
            [
                "client_id",
                "token_issuer",
                "token_expires_at",
                "consent_record_id",
                "session_id",
                "correlation_id",
                "gateway_policy_hash",
                "protected_resource_metadata_url",
                "expected_authorization_issuer",
            ],
        )
        if missing:
            return decision_result(
                decision="hold_for_authorization_evidence",
                reason="request is missing required runtime authorization evidence",
                pack=authorization_pack,
                request=request,
                connector=connector,
                workflow=workflow,
                violations=[f"missing runtime evidence: {field}" for field in missing],
            )
        if not is_https_issuer_identifier(request["expected_authorization_issuer"]):
            return decision_result(
                decision="hold_for_authorization_evidence",
                reason="recorded authorization-server issuer must be an HTTPS identifier with no query or fragment",
                pack=authorization_pack,
                request=request,
                connector=connector,
                workflow=workflow,
                violations=["expected_authorization_issuer is not a valid HTTPS issuer identifier"],
            )

        metadata_url = request["client_metadata_document_url"] or request["client_id"]
        if (
            not request["client_metadata_document_validated"]
            or not is_https_url_with_path(metadata_url)
            or request["client_id"] != metadata_url
        ):
            return decision_result(
                decision="hold_for_client_metadata_evidence",
                reason="latest MCP authorization requires validated HTTPS client ID metadata document evidence for enterprise remote MCP access",
                pack=authorization_pack,
                request=request,
                connector=connector,
                workflow=workflow,
                violations=[
                    "client metadata document must be HTTPS, path-based, validated, and match client_id exactly"
                ],
            )

        issuer_violations = rfc9207_issuer_violations(request)
        if issuer_violations:
            return decision_result(
                decision="deny_authorization_issuer_mismatch",
                reason="authorization response or token issuer does not match the recorded authorization-server issuer",
                pack=authorization_pack,
                request=request,
                connector=connector,
                workflow=workflow,
                violations=issuer_violations,
            )

        if not request["resource_indicator"]:
            violations.append("resource_indicator is required for HTTP MCP authorization")
        elif canonical_resource_uri and request["resource_indicator"] != canonical_resource_uri:
            violations.append("resource_indicator does not match canonical MCP resource URI")
        if not request["token_audience"]:
            violations.append("token_audience is required for HTTP MCP authorization")
        elif canonical_resource_uri and request["token_audience"] != canonical_resource_uri:
            violations.append("token_audience does not match canonical MCP resource URI")
        if violations:
            return decision_result(
                decision="deny_unbound_token",
                reason="token is not bound to the expected MCP resource",
                pack=authorization_pack,
                request=request,
                connector=connector,
                workflow=workflow,
                violations=violations,
            )

        sender_constraint_violations = unconstrained_bearer_token_violations(request)
        if sender_constraint_violations:
            return decision_result(
                decision="deny_unconstrained_bearer_token",
                reason="token is an unconstrained bearer secret instead of a sender-constrained credential bound to the agent identity anchor",
                pack=authorization_pack,
                request=request,
                connector=connector,
                workflow=workflow,
                violations=sender_constraint_violations,
            )

        ema_violations = enterprise_managed_authorization_violations(request)
        if ema_violations:
            return decision_result(
                decision="deny_interactive_enterprise_authorization",
                reason=(
                    "server requires enterprise-managed authorization, so the client must "
                    "declare the extension, redeem an ID-JAG with the JWT bearer grant, "
                    "and must not use interactive per-server consent"
                ),
                pack=authorization_pack,
                request=request,
                connector=connector,
                workflow=workflow,
                violations=ema_violations,
            )

        pkce_violations = pkce_support_violations(request)
        if pkce_violations:
            return decision_result(
                decision="deny_pkce_unsupported",
                reason=(
                    "authorization-server metadata omitted PKCE support or the client did "
                    "not use S256; MCP clients MUST refuse to proceed"
                ),
                pack=authorization_pack,
                request=request,
                connector=connector,
                workflow=workflow,
                violations=pkce_violations,
            )

        challenged_scopes = set(request.get("scope_challenge", []) or [])
        if challenged_scopes:
            granted_scopes = set(request.get("token_scopes", []) or [])
            missing_challenged = sorted(challenged_scopes - granted_scopes)
            if missing_challenged:
                return decision_result(
                    decision="deny_scope_challenge_mismatch",
                    reason="request does not satisfy the authoritative MCP scope challenge for this resource",
                    pack=authorization_pack,
                    request=request,
                    connector=connector,
                    workflow=workflow,
                    violations=[f"missing challenged scope: {scope}" for scope in missing_challenged],
                )

    step_up_required = request["step_up_required"] or request["requested_access_mode"] in STEP_UP_ACCESS_MODES
    if step_up_required and not request["step_up_authorization_record_id"]:
        return decision_result(
            decision="hold_for_step_up_authorization",
            reason="approval-required MCP access needs a typed step-up authorization record before forwarding",
            pack=authorization_pack,
            request=request,
            connector=connector,
            workflow=workflow,
            violations=["step_up_authorization_record_id is required"],
        )

    if str(connector.get("conformance_decision")) in {
        "hold_for_authorization_evidence",
        "hold_for_client_metadata_evidence",
        "hold_for_step_up_authorization",
        "hold_for_live_metadata",
        "deny_until_redesigned",
    }:
        return decision_result(
            decision="hold_for_authorization_evidence",
            reason="connector authorization profile still requires conformance evidence",
            pack=authorization_pack,
            request=request,
            connector=connector,
            workflow=workflow,
            violations=connector.get("control_gaps", []) or connector.get("metadata_evidence_required", []),
        )

    return decision_result(
        decision="allow_authorized_mcp_request",
        reason="request satisfies MCP authorization conformance policy",
        pack=authorization_pack,
        request=request,
        connector=connector,
        workflow=workflow,
    )


def request_from_args(args: argparse.Namespace) -> dict[str, Any]:
    if args.request:
        payload = load_json(args.request)
    else:
        payload = {}
    for key in [
        "workflow_id",
        "agent_id",
        "run_id",
        "connector_id",
        "namespace",
        "client_id",
        "client_metadata_document_url",
        "authorization_server_discovery_method",
        "protected_resource_metadata_url",
        "authorization_server_metadata_url",
        "authorization_endpoint",
        "expected_authorization_issuer",
        "authorization_response_iss",
        "resource_indicator",
        "token_audience",
        "token_issuer",
        "token_expires_at",
        "token_confirmation_method",
        "authorization_grant_type",
        "id_jag_audience",
        "pkce_method",
        "requested_access_mode",
        "consent_record_id",
        "session_id",
        "correlation_id",
        "gateway_policy_hash",
        "step_up_authorization_record_id",
    ]:
        value = getattr(args, key)
        if value not in (None, ""):
            payload[key] = value
    if args.token_scope:
        payload["token_scopes"] = args.token_scope
    if args.scope_challenge:
        payload["scope_challenge"] = args.scope_challenge
    if args.token_passthrough:
        payload["token_passthrough"] = True
    if args.unconstrained_bearer_token:
        payload["unconstrained_bearer_token"] = True
    if args.enterprise_managed_authorization_required:
        payload["enterprise_managed_authorization_required"] = True
    if args.enterprise_managed_authorization_client_declared:
        payload["enterprise_managed_authorization_client_declared"] = True
    if args.personal_account_identity:
        payload["personal_account_identity"] = True
    if args.contains_secret_scope:
        payload["contains_secret_scope"] = True
    if args.client_metadata_document_validated:
        payload["client_metadata_document_validated"] = True
    if args.authorization_response_iss_parameter_supported:
        payload["authorization_response_iss_parameter_supported"] = True
    if args.step_up_required:
        payload["step_up_required"] = True
    if args.code_challenge_methods_supported is not None:
        payload["code_challenge_methods_supported"] = args.code_challenge_methods_supported
    if args.pkce_verified:
        payload["pkce_verified"] = True
    if args.pkce_unverified:
        payload["pkce_verified"] = False
    return payload


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pack", type=Path, default=DEFAULT_PACK)
    parser.add_argument("--request", type=Path)
    parser.add_argument("--workflow-id", dest="workflow_id")
    parser.add_argument("--agent-id", dest="agent_id")
    parser.add_argument("--run-id", dest="run_id")
    parser.add_argument("--connector-id", dest="connector_id")
    parser.add_argument("--namespace")
    parser.add_argument("--client-id", dest="client_id")
    parser.add_argument("--client-metadata-document-url", dest="client_metadata_document_url")
    parser.add_argument("--authorization-server-discovery-method", dest="authorization_server_discovery_method")
    parser.add_argument("--protected-resource-metadata-url", dest="protected_resource_metadata_url")
    parser.add_argument("--authorization-server-metadata-url", dest="authorization_server_metadata_url")
    parser.add_argument("--authorization-endpoint", dest="authorization_endpoint")
    parser.add_argument("--expected-authorization-issuer", dest="expected_authorization_issuer")
    parser.add_argument("--authorization-response-iss", dest="authorization_response_iss")
    parser.add_argument(
        "--authorization-response-iss-parameter-supported",
        dest="authorization_response_iss_parameter_supported",
        action="store_true",
    )
    parser.add_argument("--resource-indicator", dest="resource_indicator")
    parser.add_argument("--token-audience", dest="token_audience")
    parser.add_argument("--token-issuer", dest="token_issuer")
    parser.add_argument("--token-expires-at", dest="token_expires_at")
    parser.add_argument("--token-confirmation-method", dest="token_confirmation_method")
    parser.add_argument("--authorization-grant-type", dest="authorization_grant_type")
    parser.add_argument("--id-jag-audience", dest="id_jag_audience")
    parser.add_argument("--pkce-method", dest="pkce_method")
    parser.add_argument(
        "--code-challenge-methods-supported",
        dest="code_challenge_methods_supported",
        action="append",
        default=None,
    )
    parser.add_argument("--token-scope", action="append", default=[])
    parser.add_argument("--scope-challenge", action="append", default=[])
    parser.add_argument("--requested-access-mode", dest="requested_access_mode")
    parser.add_argument("--consent-record-id", dest="consent_record_id")
    parser.add_argument("--session-id", dest="session_id")
    parser.add_argument("--correlation-id", dest="correlation_id")
    parser.add_argument("--gateway-policy-hash", dest="gateway_policy_hash")
    parser.add_argument("--step-up-authorization-record-id", dest="step_up_authorization_record_id")
    parser.add_argument("--token-passthrough", action="store_true")
    parser.add_argument("--unconstrained-bearer-token", action="store_true")
    parser.add_argument(
        "--enterprise-managed-authorization-required",
        dest="enterprise_managed_authorization_required",
        action="store_true",
    )
    parser.add_argument(
        "--enterprise-managed-authorization-client-declared",
        dest="enterprise_managed_authorization_client_declared",
        action="store_true",
    )
    parser.add_argument(
        "--personal-account-identity",
        dest="personal_account_identity",
        action="store_true",
    )
    parser.add_argument("--contains-secret-scope", action="store_true")
    parser.add_argument("--client-metadata-document-validated", action="store_true")
    parser.add_argument("--step-up-required", action="store_true")
    parser.add_argument("--pkce-verified", dest="pkce_verified", action="store_true")
    parser.add_argument("--pkce-unverified", dest="pkce_unverified", action="store_true")
    parser.add_argument("--expect-decision", choices=sorted(VALID_DECISIONS))
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv or sys.argv[1:])
    try:
        pack = load_json(args.pack)
        request = request_from_args(args)
        decision = evaluate_mcp_authorization_decision(pack, request)
    except (MCPAuthorizationDecisionError, json.JSONDecodeError) as exc:
        print(f"MCP authorization decision failed: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(decision, indent=2, sort_keys=True))
    if args.expect_decision and decision.get("decision") != args.expect_decision:
        print(
            f"expected decision {args.expect_decision!r}, got {decision.get('decision')!r}",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
