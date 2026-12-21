from __future__ import annotations

import json
import unittest
from pathlib import Path

from scripts.evaluate_mcp_authorization_decision import (
    authorization_url_scheme_violations,
    enterprise_managed_authorization_violations,
    evaluate_mcp_authorization_decision,
    is_blocked_oauth_metadata_destination,
    is_loopback_authorization_host,
    oauth_metadata_ssrf_violations,
    pkce_support_violations,
    rfc9207_issuer_violations,
    unconstrained_bearer_token_violations,
)


REPO_ROOT = Path(__file__).resolve().parents[1]
PACK_PATH = REPO_ROOT / "data" / "evidence" / "mcp-authorization-conformance-pack.json"


def _http_request(**overrides: object) -> dict[str, object]:
    request: dict[str, object] = {
        "workflow_id": "vulnerable-dependency-remediation",
        "connector_id": "repository-contents",
        "namespace": "repo.contents",
        "agent_id": "sr-agent::vulnerable-dependency-remediation::codex",
        "run_id": "ci-allow",
        "client_id": "https://agent.security-recipes.ai/client-metadata/codex.json",
        "client_metadata_document_url": "https://agent.security-recipes.ai/client-metadata/codex.json",
        "client_metadata_document_validated": True,
        "authorization_server_discovery_method": "www_authenticate",
        "protected_resource_metadata_url": "https://mcp.security-recipes.ai/.well-known/oauth-protected-resource",
        "requested_access_mode": "write_branch",
        "resource_indicator": "https://mcp.security-recipes.ai/mcp",
        "token_audience": "https://mcp.security-recipes.ai/mcp",
        "token_issuer": "https://auth.security-recipes.ai",
        "expected_authorization_issuer": "https://auth.security-recipes.ai",
        "authorization_response_iss": "https://auth.security-recipes.ai",
        "authorization_response_iss_parameter_supported": True,
        "token_expires_at": "2099-01-01T00:15:00Z",
        "token_scopes": ["repo.contents:write_branch"],
        "scope_challenge": ["repo.contents:write_branch"],
        "consent_record_id": "consent-ci",
        "session_id": "session-ci",
        "correlation_id": "corr-ci",
        "gateway_policy_hash": "sha256:ci-policy",
    }
    request.update(overrides)
    return request


class RFC9207IssuerValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pack = json.loads(PACK_PATH.read_text(encoding="utf-8"))

    def test_matching_iss_allows_authorized_request(self) -> None:
        result = evaluate_mcp_authorization_decision(self.pack, _http_request())
        self.assertEqual(result["decision"], "allow_authorized_mcp_request")
        self.assertTrue(result["allowed"])

    def test_mismatched_iss_is_denied_with_simple_string_comparison(self) -> None:
        result = evaluate_mcp_authorization_decision(
            self.pack,
            _http_request(authorization_response_iss="https://attacker.example/as"),
        )
        self.assertEqual(result["decision"], "deny_authorization_issuer_mismatch")
        self.assertFalse(result["allowed"])
        self.assertIn(
            "authorization_response_iss does not match expected_authorization_issuer",
            result["violations"],
        )

    def test_trailing_slash_is_not_normalized(self) -> None:
        result = evaluate_mcp_authorization_decision(
            self.pack,
            _http_request(authorization_response_iss="https://auth.security-recipes.ai/"),
        )
        self.assertEqual(result["decision"], "deny_authorization_issuer_mismatch")

    def test_supported_metadata_without_iss_is_rejected(self) -> None:
        result = evaluate_mcp_authorization_decision(
            self.pack,
            _http_request(authorization_response_iss=""),
        )
        self.assertEqual(result["decision"], "deny_authorization_issuer_mismatch")
        self.assertTrue(
            any("authorization_response_iss is required" in item for item in result["violations"])
        )

    def test_unsupported_metadata_without_iss_may_proceed(self) -> None:
        result = evaluate_mcp_authorization_decision(
            self.pack,
            _http_request(
                authorization_response_iss="",
                authorization_response_iss_parameter_supported=False,
            ),
        )
        self.assertEqual(result["decision"], "allow_authorized_mcp_request")

    def test_unsupported_metadata_with_present_iss_still_compares(self) -> None:
        result = evaluate_mcp_authorization_decision(
            self.pack,
            _http_request(
                authorization_response_iss="https://attacker.example/as",
                authorization_response_iss_parameter_supported=False,
            ),
        )
        self.assertEqual(result["decision"], "deny_authorization_issuer_mismatch")

    def test_token_issuer_must_match_recorded_authorization_server(self) -> None:
        result = evaluate_mcp_authorization_decision(
            self.pack,
            _http_request(token_issuer="https://other-as.example"),
        )
        self.assertEqual(result["decision"], "deny_authorization_issuer_mismatch")
        self.assertIn(
            "token_issuer does not match expected_authorization_issuer",
            result["violations"],
        )

    def test_missing_recorded_issuer_holds_for_evidence(self) -> None:
        result = evaluate_mcp_authorization_decision(
            self.pack,
            _http_request(expected_authorization_issuer=""),
        )
        self.assertEqual(result["decision"], "hold_for_authorization_evidence")

    def test_helper_encodes_rfc9207_table(self) -> None:
        expected = "https://auth.example"
        self.assertEqual(
            rfc9207_issuer_violations(
                {
                    "expected_authorization_issuer": expected,
                    "authorization_response_iss": expected,
                    "authorization_response_iss_parameter_supported": True,
                    "token_issuer": expected,
                }
            ),
            [],
        )
        self.assertTrue(
            rfc9207_issuer_violations(
                {
                    "expected_authorization_issuer": expected,
                    "authorization_response_iss": "",
                    "authorization_response_iss_parameter_supported": True,
                    "token_issuer": expected,
                }
            )
        )
        self.assertEqual(
            rfc9207_issuer_violations(
                {
                    "expected_authorization_issuer": expected,
                    "authorization_response_iss": "",
                    "authorization_response_iss_parameter_supported": False,
                    "token_issuer": expected,
                }
            ),
            [],
        )


class OAuthMetadataSSRFTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pack = json.loads(PACK_PATH.read_text(encoding="utf-8"))

    def test_https_public_metadata_allows_authorized_request(self) -> None:
        result = evaluate_mcp_authorization_decision(self.pack, _http_request())
        self.assertEqual(result["decision"], "allow_authorized_mcp_request")
        self.assertTrue(result["allowed"])

    def test_link_local_metadata_url_is_denied(self) -> None:
        result = evaluate_mcp_authorization_decision(
            self.pack,
            _http_request(
                protected_resource_metadata_url="http://169.254.169.254/latest/meta-data/"
            ),
        )
        self.assertEqual(result["decision"], "deny_oauth_metadata_ssrf")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("protected_resource_metadata_url" in item for item in result["violations"])
        )

    def test_https_does_not_excuse_link_local_destination(self) -> None:
        result = evaluate_mcp_authorization_decision(
            self.pack,
            _http_request(
                protected_resource_metadata_url="https://169.254.169.254/.well-known/oauth-protected-resource"
            ),
        )
        self.assertEqual(result["decision"], "deny_oauth_metadata_ssrf")

    def test_private_ipv4_metadata_url_is_denied(self) -> None:
        result = evaluate_mcp_authorization_decision(
            self.pack,
            _http_request(
                authorization_server_metadata_url="https://10.0.0.12/.well-known/oauth-authorization-server"
            ),
        )
        self.assertEqual(result["decision"], "deny_oauth_metadata_ssrf")
        self.assertTrue(
            any("authorization_server_metadata_url" in item for item in result["violations"])
        )

    def test_loopback_client_metadata_url_is_denied(self) -> None:
        result = evaluate_mcp_authorization_decision(
            self.pack,
            _http_request(
                client_id="https://localhost/client-metadata/codex.json",
                client_metadata_document_url="https://localhost/client-metadata/codex.json",
            ),
        )
        self.assertEqual(result["decision"], "deny_oauth_metadata_ssrf")

    def test_ipv4_mapped_ipv6_link_local_is_denied(self) -> None:
        result = evaluate_mcp_authorization_decision(
            self.pack,
            _http_request(
                protected_resource_metadata_url="https://[::ffff:169.254.169.254]/.well-known/oauth-protected-resource"
            ),
        )
        self.assertEqual(result["decision"], "deny_oauth_metadata_ssrf")

    def test_helper_blocks_rfc9728_ranges_and_localhost(self) -> None:
        self.assertTrue(is_blocked_oauth_metadata_destination("169.254.169.254"))
        self.assertTrue(is_blocked_oauth_metadata_destination("10.1.2.3"))
        self.assertTrue(is_blocked_oauth_metadata_destination("192.168.0.8"))
        self.assertTrue(is_blocked_oauth_metadata_destination("127.0.0.1"))
        self.assertTrue(is_blocked_oauth_metadata_destination("localhost"))
        self.assertTrue(is_blocked_oauth_metadata_destination("::1"))
        self.assertTrue(is_blocked_oauth_metadata_destination("::ffff:169.254.169.254"))
        self.assertFalse(is_blocked_oauth_metadata_destination("mcp.security-recipes.ai"))

    def test_helper_requires_https_for_metadata_urls(self) -> None:
        violations = oauth_metadata_ssrf_violations(
            {
                "protected_resource_metadata_url": "http://as.example/.well-known/oauth-protected-resource"
            }
        )
        self.assertTrue(any("must use HTTPS" in item for item in violations))


class OAuthAuthorizationURLSchemeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pack = json.loads(PACK_PATH.read_text(encoding="utf-8"))

    def test_unspecified_authorization_endpoint_stays_on_prior_allow_path(self) -> None:
        result = evaluate_mcp_authorization_decision(self.pack, _http_request())
        self.assertEqual(result["decision"], "allow_authorized_mcp_request")
        self.assertTrue(result["allowed"])

    def test_https_authorization_endpoint_allows_authorized_request(self) -> None:
        result = evaluate_mcp_authorization_decision(
            self.pack,
            _http_request(
                authorization_endpoint="https://auth.security-recipes.ai/authorize"
            ),
        )
        self.assertEqual(result["decision"], "allow_authorized_mcp_request")
        self.assertTrue(result["allowed"])

    def test_javascript_authorization_endpoint_is_denied(self) -> None:
        result = evaluate_mcp_authorization_decision(
            self.pack,
            _http_request(authorization_endpoint="javascript:alert(1)"),
        )
        self.assertEqual(result["decision"], "deny_unsafe_authorization_url")
        self.assertFalse(result["allowed"])
        self.assertTrue(any("javascript" in item for item in result["violations"]))

    def test_data_file_and_vbscript_schemes_are_denied(self) -> None:
        for url in (
            "data:text/html,alert(1)",
            "file:///etc/passwd",
            "vbscript:msgbox(1)",
        ):
            with self.subTest(url=url):
                result = evaluate_mcp_authorization_decision(
                    self.pack,
                    _http_request(authorization_endpoint=url),
                )
                self.assertEqual(result["decision"], "deny_unsafe_authorization_url")
                self.assertFalse(result["allowed"])

    def test_non_loopback_http_authorization_endpoint_is_denied(self) -> None:
        result = evaluate_mcp_authorization_decision(
            self.pack,
            _http_request(authorization_endpoint="http://attacker.example/authorize"),
        )
        self.assertEqual(result["decision"], "deny_unsafe_authorization_url")
        self.assertTrue(any("non-loopback" in item for item in result["violations"]))

    def test_loopback_http_authorization_endpoint_is_allowed_for_local_development(self) -> None:
        result = evaluate_mcp_authorization_decision(
            self.pack,
            _http_request(authorization_endpoint="http://127.0.0.1:8080/authorize"),
        )
        self.assertEqual(result["decision"], "allow_authorized_mcp_request")
        self.assertTrue(result["allowed"])

    def test_helper_accepts_loopback_hosts_and_rejects_others(self) -> None:
        self.assertTrue(is_loopback_authorization_host("localhost"))
        self.assertTrue(is_loopback_authorization_host("127.0.0.1"))
        self.assertTrue(is_loopback_authorization_host("::1"))
        self.assertFalse(is_loopback_authorization_host("attacker.example"))
        self.assertFalse(is_loopback_authorization_host("169.254.169.254"))
        self.assertEqual(
            authorization_url_scheme_violations({}),
            [],
        )
        self.assertTrue(
            authorization_url_scheme_violations(
                {"authorization_endpoint": "javascript:alert(1)"}
            )
        )


class SenderConstrainedTokenTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pack = json.loads(PACK_PATH.read_text(encoding="utf-8"))

    def test_unspecified_confirmation_method_stays_on_prior_allow_path(self) -> None:
        result = evaluate_mcp_authorization_decision(self.pack, _http_request())
        self.assertEqual(result["decision"], "allow_authorized_mcp_request")
        self.assertTrue(result["allowed"])

    def test_dpop_confirmation_allows_authorized_request(self) -> None:
        result = evaluate_mcp_authorization_decision(
            self.pack,
            _http_request(token_confirmation_method="dpop"),
        )
        self.assertEqual(result["decision"], "allow_authorized_mcp_request")
        self.assertTrue(result["allowed"])

    def test_unconstrained_bearer_flag_is_denied(self) -> None:
        result = evaluate_mcp_authorization_decision(
            self.pack,
            _http_request(unconstrained_bearer_token=True),
        )
        self.assertEqual(result["decision"], "deny_unconstrained_bearer_token")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("sender-constrained" in item for item in result["violations"])
        )

    def test_bearer_confirmation_method_is_denied(self) -> None:
        result = evaluate_mcp_authorization_decision(
            self.pack,
            _http_request(token_confirmation_method="bearer"),
        )
        self.assertEqual(result["decision"], "deny_unconstrained_bearer_token")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("unconstrained bearer presentation" in item for item in result["violations"])
        )

    def test_none_and_unconstrained_confirmation_methods_are_denied(self) -> None:
        for method in ("none", "unconstrained"):
            with self.subTest(method=method):
                result = evaluate_mcp_authorization_decision(
                    self.pack,
                    _http_request(token_confirmation_method=method),
                )
                self.assertEqual(result["decision"], "deny_unconstrained_bearer_token")
                self.assertFalse(result["allowed"])

    def test_helper_denies_explicit_unconstrained_evidence_only(self) -> None:
        self.assertEqual(unconstrained_bearer_token_violations({}), [])
        self.assertEqual(
            unconstrained_bearer_token_violations({"token_confirmation_method": "dpop"}),
            [],
        )
        self.assertTrue(
            unconstrained_bearer_token_violations({"unconstrained_bearer_token": True})
        )
        self.assertTrue(
            unconstrained_bearer_token_violations({"token_confirmation_method": "bearer"})
        )


class EnterpriseManagedAuthorizationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pack = json.loads(PACK_PATH.read_text(encoding="utf-8"))

    def test_unspecified_enterprise_managed_evidence_stays_on_prior_allow_path(self) -> None:
        result = evaluate_mcp_authorization_decision(self.pack, _http_request())
        self.assertEqual(result["decision"], "allow_authorized_mcp_request")
        self.assertTrue(result["allowed"])

    def test_id_jag_jwt_bearer_grant_allows_authorized_request(self) -> None:
        result = evaluate_mcp_authorization_decision(
            self.pack,
            _http_request(
                enterprise_managed_authorization_required=True,
                enterprise_managed_authorization_client_declared=True,
                authorization_grant_type="urn:ietf:params:oauth:grant-type:jwt-bearer",
                id_jag_audience="https://auth.security-recipes.ai",
            ),
        )
        self.assertEqual(result["decision"], "allow_authorized_mcp_request")
        self.assertTrue(result["allowed"])

    def test_interactive_authorization_code_grant_is_denied(self) -> None:
        result = evaluate_mcp_authorization_decision(
            self.pack,
            _http_request(
                enterprise_managed_authorization_required=True,
                enterprise_managed_authorization_client_declared=True,
                authorization_grant_type="authorization_code",
                id_jag_audience="https://auth.security-recipes.ai",
            ),
        )
        self.assertEqual(result["decision"], "deny_interactive_enterprise_authorization")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("MUST NOT redirect" in item for item in result["violations"])
        )

    def test_undeclared_client_capability_is_denied(self) -> None:
        result = evaluate_mcp_authorization_decision(
            self.pack,
            _http_request(
                enterprise_managed_authorization_required=True,
                authorization_grant_type="urn:ietf:params:oauth:grant-type:jwt-bearer",
                id_jag_audience="https://auth.security-recipes.ai",
            ),
        )
        self.assertEqual(result["decision"], "deny_interactive_enterprise_authorization")
        self.assertTrue(
            any(
                "io.modelcontextprotocol/enterprise-managed-authorization" in item
                for item in result["violations"]
            )
        )

    def test_id_jag_audience_must_match_authorization_server_issuer(self) -> None:
        result = evaluate_mcp_authorization_decision(
            self.pack,
            _http_request(
                enterprise_managed_authorization_required=True,
                enterprise_managed_authorization_client_declared=True,
                authorization_grant_type="jwt-bearer",
                id_jag_audience="https://other-as.example",
            ),
        )
        self.assertEqual(result["decision"], "deny_interactive_enterprise_authorization")
        self.assertIn(
            "id_jag_audience does not match expected_authorization_issuer",
            result["violations"],
        )

    def test_personal_account_identity_is_denied(self) -> None:
        result = evaluate_mcp_authorization_decision(
            self.pack,
            _http_request(
                enterprise_managed_authorization_required=True,
                enterprise_managed_authorization_client_declared=True,
                authorization_grant_type="urn:ietf:params:oauth:grant-type:jwt-bearer",
                id_jag_audience="https://auth.security-recipes.ai",
                personal_account_identity=True,
            ),
        )
        self.assertEqual(result["decision"], "deny_interactive_enterprise_authorization")
        self.assertTrue(
            any("personal or consumer identity" in item for item in result["violations"])
        )

    def test_helper_denies_explicit_enterprise_managed_failures_only(self) -> None:
        self.assertEqual(enterprise_managed_authorization_violations({}), [])
        self.assertEqual(
            enterprise_managed_authorization_violations(
                {
                    "enterprise_managed_authorization_required": True,
                    "enterprise_managed_authorization_client_declared": True,
                    "authorization_grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                    "id_jag_audience": "https://auth.example",
                    "expected_authorization_issuer": "https://auth.example",
                }
            ),
            [],
        )
        self.assertTrue(
            enterprise_managed_authorization_violations(
                {
                    "enterprise_managed_authorization_required": True,
                    "authorization_grant_type": "authorization_code",
                }
            )
        )


class PKCESupportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pack = json.loads(PACK_PATH.read_text(encoding="utf-8"))

    def test_unspecified_pkce_evidence_stays_on_prior_allow_path(self) -> None:
        result = evaluate_mcp_authorization_decision(self.pack, _http_request())
        self.assertEqual(result["decision"], "allow_authorized_mcp_request")
        self.assertTrue(result["allowed"])

    def test_s256_metadata_allows_authorized_request(self) -> None:
        result = evaluate_mcp_authorization_decision(
            self.pack,
            _http_request(
                code_challenge_methods_supported=["S256"],
                pkce_method="S256",
                pkce_verified=True,
            ),
        )
        self.assertEqual(result["decision"], "allow_authorized_mcp_request")
        self.assertTrue(result["allowed"])

    def test_missing_code_challenge_methods_supported_is_denied(self) -> None:
        result = evaluate_mcp_authorization_decision(
            self.pack,
            _http_request(code_challenge_methods_supported=[]),
        )
        self.assertEqual(result["decision"], "deny_pkce_unsupported")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("code_challenge_methods_supported is absent" in item for item in result["violations"])
        )

    def test_plain_pkce_method_is_denied(self) -> None:
        result = evaluate_mcp_authorization_decision(
            self.pack,
            _http_request(
                code_challenge_methods_supported=["S256", "plain"],
                pkce_method="plain",
            ),
        )
        self.assertEqual(result["decision"], "deny_pkce_unsupported")
        self.assertFalse(result["allowed"])
        self.assertTrue(any("S256" in item for item in result["violations"]))

    def test_unverified_pkce_is_denied(self) -> None:
        result = evaluate_mcp_authorization_decision(
            self.pack,
            _http_request(pkce_verified=False),
        )
        self.assertEqual(result["decision"], "deny_pkce_unsupported")
        self.assertTrue(
            any("not verified before authorization" in item for item in result["violations"])
        )

    def test_jwt_bearer_grant_skips_pkce(self) -> None:
        result = evaluate_mcp_authorization_decision(
            self.pack,
            _http_request(
                authorization_grant_type="urn:ietf:params:oauth:grant-type:jwt-bearer",
                code_challenge_methods_supported=[],
            ),
        )
        self.assertEqual(result["decision"], "allow_authorized_mcp_request")
        self.assertTrue(result["allowed"])

    def test_helper_denies_explicit_pkce_failures_only(self) -> None:
        self.assertEqual(pkce_support_violations({}), [])
        self.assertEqual(
            pkce_support_violations(
                {
                    "code_challenge_methods_supported": ["S256"],
                    "pkce_method": "S256",
                    "pkce_verified": True,
                }
            ),
            [],
        )
        self.assertTrue(
            pkce_support_violations({"code_challenge_methods_supported": []})
        )
        self.assertTrue(pkce_support_violations({"pkce_method": "plain"}))
        self.assertTrue(pkce_support_violations({"pkce_verified": False}))
        self.assertEqual(
            pkce_support_violations(
                {
                    "authorization_grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                    "code_challenge_methods_supported": [],
                }
            ),
            [],
        )


if __name__ == "__main__":
    unittest.main()
