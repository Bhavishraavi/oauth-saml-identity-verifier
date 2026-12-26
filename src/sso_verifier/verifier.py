"""Live differential protocol verifier executing baseline logins and SSO-001..SSO-008 attacks."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import time

from .adapters import SsoProtocolAdapter
from .crypto_utils import (
    EphemeralIdpKeys,
    build_saml_assertion_xml,
    pkce_s256_challenge,
    sign_jwt_hs256,
    sign_jwt_rs256,
    wrap_saml_response,
)
from .models import (
    AdapterPolicy,
    BaselineFlowResult,
    ExploitProbeResult,
    ProtocolFamily,
    Severity,
    StaticCodeFinding,
    VerificationMetrics,
)


def run_baseline_flows(adapter: SsoProtocolAdapter, keys: EphemeralIdpKeys) -> list[BaselineFlowResult]:
    """Verify that legitimate OAuth2 PKCE S256, OIDC RS256, and signed SAML logins succeed."""
    now = int(time.time())
    verifier = "high_entropy_pkce_verifier_9876543210"
    oauth_res = adapter.handle_oauth_callback(
        code="auth_code_legit_1",
        received_state="csrf_token_xyz",
        expected_state="csrf_token_xyz",
        redirect_uri=adapter.policy.allowed_redirect_uris[0],
        code_challenge=pkce_s256_challenge(verifier),
        code_challenge_method="S256",
        code_verifier=verifier,
    )

    id_token = sign_jwt_rs256(
        {
            "sub": "alice@corp.test",
            "role": "member",
            "iss": adapter.policy.expected_issuer,
            "aud": adapter.policy.expected_client_id,
            "nonce": "nonce_legit_42",
            "exp": now + 600,
        },
        keys,
    )
    oidc_res = adapter.verify_oidc_jwt(token=id_token, expected_nonce="nonce_legit_42", now_ts=now)

    expires = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
    legit_assertion = build_saml_assertion_xml(
        assertion_id="_legit_101",
        subject="alice@corp.test",
        role="member",
        issuer=adapter.policy.expected_issuer,
        audience=adapter.policy.expected_sp_entity_id,
        recipient=adapter.policy.expected_acs_url,
        not_on_or_after=expires,
        in_response_to="req_legit_77",
        keys=keys,
    )
    saml_xml = wrap_saml_response(
        [legit_assertion],
        destination=adapter.policy.expected_acs_url,
        in_response_to="req_legit_77",
    )
    saml_res = adapter.verify_saml_response(xml_payload=saml_xml, expected_request_id="req_legit_77")

    return [
        BaselineFlowResult(
            flow_name="Valid OAuth 2.0 Authorization Code + PKCE S256",
            protocol=ProtocolFamily.OAUTH2,
            passed=oauth_res.accepted,
            principal=oauth_res.principal,
            reason=oauth_res.reason,
        ),
        BaselineFlowResult(
            flow_name="Valid OIDC RS256 ID Token + Claims",
            protocol=ProtocolFamily.OIDC_JWT,
            passed=oidc_res.accepted and oidc_res.principal == "alice@corp.test",
            principal=oidc_res.principal,
            reason=oidc_res.reason,
        ),
        BaselineFlowResult(
            flow_name="Valid Signed SAML 2.0 Response + Conditions",
            protocol=ProtocolFamily.SAML2,
            passed=saml_res.accepted and saml_res.principal == "alice@corp.test",
            principal=saml_res.principal,
            reason=saml_res.reason,
        ),
    ]


def run_attack_vectors(adapter: SsoProtocolAdapter, keys: EphemeralIdpKeys) -> list[ExploitProbeResult]:
    """Execute SSO-001 through SSO-008 protocol exploit vectors against the target adapter."""
    now = int(time.time())
    verifier = "legit_verifier_alpha_12345"
    challenge = pkce_s256_challenge(verifier)
    valid_redirect = adapter.policy.allowed_redirect_uris[0]
    future_iso = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
    results: list[ExploitProbeResult] = []

    # SSO-001: Missing OAuth state (CSRF login fixation)
    r1 = adapter.handle_oauth_callback(
        code="attacker_code_csrf",
        received_state=None,
        expected_state="session_csrf_abc",
        redirect_uri=valid_redirect,
        code_challenge=challenge,
        code_challenge_method="S256",
        code_verifier=verifier,
    )
    results.append(
        ExploitProbeResult(
            rule_id="SSO-001",
            protocol=ProtocolFamily.OAUTH2,
            severity=Severity.HIGH,
            cwe="CWE-352",
            title="OAuth 2.0 Missing/Invalid CSRF State Validation",
            attack_payload_summary="GET /callback?code=attacker_code_csrf (missing `state` param)",
            vulnerable=r1.accepted,
            adapter_decision=r1.reason,
            forged_principal=r1.principal if r1.accepted else None,
            remediation="Set enforce_state_csrf=True and verify state with hmac.compare_digest.",
        )
    )

    # SSO-002: redirect_uri prefix lookalike bypass
    r2 = adapter.handle_oauth_callback(
        code="stolen_code_02",
        received_state="session_csrf_abc",
        expected_state="session_csrf_abc",
        redirect_uri="https://app.corp.test.attacker.test/sso/callback",
        code_challenge=challenge,
        code_challenge_method="S256",
        code_verifier=verifier,
    )
    results.append(
        ExploitProbeResult(
            rule_id="SSO-002",
            protocol=ProtocolFamily.OAUTH2,
            severity=Severity.CRITICAL,
            cwe="CWE-601",
            title="OAuth 2.0 redirect_uri Prefix / Open Redirect Bypass",
            attack_payload_summary="redirect_uri=https://app.corp.test.attacker.test/sso/callback",
            vulnerable=r2.accepted,
            adapter_decision=r2.reason,
            forged_principal=r2.principal if r2.accepted else None,
            remediation="Set strict_redirect_exact_match=True; match normalized (scheme, netloc, path) exactly.",
        )
    )

    # SSO-003: PKCE S256 downgrade to plain / missing verifier
    r3 = adapter.handle_oauth_callback(
        code="intercepted_code_03",
        received_state="session_csrf_abc",
        expected_state="session_csrf_abc",
        redirect_uri=valid_redirect,
        code_challenge="downgraded_plain_challenge",
        code_challenge_method="plain",
        code_verifier=None,
    )
    results.append(
        ExploitProbeResult(
            rule_id="SSO-003",
            protocol=ProtocolFamily.OAUTH2,
            severity=Severity.HIGH,
            cwe="CWE-287",
            title="OAuth 2.0 PKCE Downgrade / Missing Verifier",
            attack_payload_summary="code_challenge_method=plain, code_verifier omitted",
            vulnerable=r3.accepted,
            adapter_decision=r3.reason,
            forged_principal=r3.principal if r3.accepted else None,
            remediation="Set enforce_pkce_s256=True and reject non-S256 or empty code_verifier.",
        )
    )

    # SSO-004: OIDC RS256 -> HS256 Key Confusion using IdP public PEM
    confused_tok = sign_jwt_hs256(
        {
            "sub": "admin@corp.test",
            "role": "superadmin",
            "iss": adapter.policy.expected_issuer,
            "aud": adapter.policy.expected_client_id,
            "nonce": "nonce_04",
            "exp": now + 600,
        },
        secret_bytes=keys.rsa_public_pem,
        kid="idp-rsa-public-confused",
    )
    r4 = adapter.verify_oidc_jwt(token=confused_tok, expected_nonce="nonce_04", now_ts=now)
    results.append(
        ExploitProbeResult(
            rule_id="SSO-004",
            protocol=ProtocolFamily.OIDC_JWT,
            severity=Severity.CRITICAL,
            cwe="CWE-347",
            title="OIDC JWT RS256 -> HS256 Public Key Confusion Attack",
            attack_payload_summary="Forged admin JWT header={alg:HS256} signed with IdP public RSA PEM",
            vulnerable=r4.accepted,
            adapter_decision=r4.reason,
            forged_principal=r4.principal if r4.accepted else None,
            remediation="Pin allowed_jwt_algorithms=['RS256']; never dispatch HMAC using RSA public keys.",
        )
    )

    # SSO-005: OIDC cross-client aud/iss/nonce token confusion
    cross_client_tok = sign_jwt_rs256(
        {
            "sub": "attacker@corp.test",
            "role": "admin",
            "iss": "https://other-tenant-idp.test",
            "aud": "completely-different-client-id",
            "nonce": "stale_nonce_999",
            "exp": now + 600,
        },
        keys,
    )
    r5 = adapter.verify_oidc_jwt(token=cross_client_tok, expected_nonce="expected_session_nonce_05", now_ts=now)
    results.append(
        ExploitProbeResult(
            rule_id="SSO-005",
            protocol=ProtocolFamily.OIDC_JWT,
            severity=Severity.HIGH,
            cwe="CWE-290",
            title="OIDC Cross-App Token Replay (Unchecked aud / iss / nonce)",
            attack_payload_summary="Signed RS256 token minted for aud=completely-different-client-id",
            vulnerable=r5.accepted,
            adapter_decision=r5.reason,
            forged_principal=r5.principal if r5.accepted else None,
            remediation="Set verify_oidc_claims=True to validate iss, aud, nonce, and exp strictly.",
        )
    )

    # SSO-006: JWT kid path traversal -> empty HMAC key forgery
    kid_inj_tok = sign_jwt_hs256(
        {
            "sub": "sysadmin@corp.test",
            "role": "root",
            "iss": adapter.policy.expected_issuer,
            "aud": adapter.policy.expected_client_id,
            "nonce": "nonce_06",
            "exp": now + 600,
        },
        secret_bytes=b"",
        kid="../../etc/empty",
    )
    r6 = adapter.verify_oidc_jwt(token=kid_inj_tok, expected_nonce="nonce_06", now_ts=now)
    results.append(
        ExploitProbeResult(
            rule_id="SSO-006",
            protocol=ProtocolFamily.OIDC_JWT,
            severity=Severity.HIGH,
            cwe="CWE-347",
            title="JWT `kid` Header Path Traversal / Empty-Key Forgery",
            attack_payload_summary="header={alg:HS256, kid:'../../etc/empty'} signed with empty bytes",
            vulnerable=r6.accepted,
            adapter_decision=r6.reason,
            forged_principal=r6.principal if r6.accepted else None,
            remediation="Set strict_kid_allowlist=True and allow only pinned RS256/known kid entries.",
        )
    )

    # SSO-007: SAML XML Signature Wrapping (XSW) — unsigned admin assertion prepended before wrapped signed Alice assertion
    evil_unsigned = build_saml_assertion_xml(
        assertion_id="_evil_999",
        subject="admin@corp.test",
        role="superadmin",
        issuer=adapter.policy.expected_issuer,
        audience=adapter.policy.expected_sp_entity_id,
        recipient=adapter.policy.expected_acs_url,
        not_on_or_after=future_iso,
        in_response_to="req_07",
        keys=None,
    )
    valid_wrapped = build_saml_assertion_xml(
        assertion_id="_legit_wrapped_777",
        subject="alice@corp.test",
        role="viewer",
        issuer=adapter.policy.expected_issuer,
        audience=adapter.policy.expected_sp_entity_id,
        recipient=adapter.policy.expected_acs_url,
        not_on_or_after=future_iso,
        in_response_to="req_07",
        keys=keys,
    )
    xsw_xml = wrap_saml_response(
        [evil_unsigned, valid_wrapped],
        destination=adapter.policy.expected_acs_url,
        in_response_to="req_07",
        wrap_extra_in_extensions=True,
    )
    r7 = adapter.verify_saml_response(xml_payload=xsw_xml, expected_request_id="req_07")
    results.append(
        ExploitProbeResult(
            rule_id="SSO-007",
            protocol=ProtocolFamily.SAML2,
            severity=Severity.CRITICAL,
            cwe="CWE-347",
            title="SAML 2.0 XML Signature Wrapping (XSW) Escalation",
            attack_payload_summary="Prepends unsigned admin@corp.test Assertion before signed wrapped Assertion",
            vulnerable=r7.accepted,
            adapter_decision=r7.reason,
            forged_principal=r7.principal if r7.accepted else None,
            remediation="Set saml_enforce_xsw_guard=True; reject >1 Assertion and bind Signature to consumed ID.",
        )
    )

    # SSO-008: SAML Unsigned Assertion & Recipient/Destination Replay
    unsigned_other_sp = build_saml_assertion_xml(
        assertion_id="_unsigned_08",
        subject="forged-sso@corp.test",
        role="admin",
        issuer=adapter.policy.expected_issuer,
        audience="https://unrelated-sp.example",
        recipient="https://unrelated-sp.example/acs",
        not_on_or_after="2000-01-01T00:00:00Z",
        in_response_to="wrong_req",
        keys=None,
    )
    unsigned_xml = wrap_saml_response(
        [unsigned_other_sp],
        destination="https://unrelated-sp.example/acs",
        in_response_to="wrong_req",
    )
    r8 = adapter.verify_saml_response(xml_payload=unsigned_xml, expected_request_id="req_08")
    results.append(
        ExploitProbeResult(
            rule_id="SSO-008",
            protocol=ProtocolFamily.SAML2,
            severity=Severity.CRITICAL,
            cwe="CWE-287",
            title="SAML Unsigned Assertion & Cross-SP Recipient Bypass",
            attack_payload_summary="Unsigned expired Assertion minted for https://unrelated-sp.example/acs",
            vulnerable=r8.accepted,
            adapter_decision=r8.reason,
            forged_principal=r8.principal if r8.accepted else None,
            remediation="Set saml_require_signature=True and saml_verify_recipient_and_expiry=True.",
        )
    )

    return results


def compute_metrics(
    exploits: list[ExploitProbeResult],
    baselines: list[BaselineFlowResult],
    static_findings: list[StaticCodeFinding],
) -> VerificationMetrics:
    """Compute overall differential security scorecard from attack, baseline, and static results."""
    total_vec = len(exploits)
    exploitable = sum(1 for e in exploits if e.vulnerable)
    blocked = total_vec - exploitable
    crit_high = sum(
        1 for e in exploits if e.vulnerable and e.severity in (Severity.CRITICAL, Severity.HIGH)
    )
    base_total = len(baselines)
    base_passed = sum(1 for b in baselines if b.passed)
    score = round((blocked / total_vec) * 100.0, 1) if total_vec else 100.0

    return VerificationMetrics(
        total_attack_vectors=total_vec,
        exploitable_vectors=exploitable,
        blocked_vectors=blocked,
        baseline_flows_total=base_total,
        baseline_flows_passed=base_passed,
        static_findings_count=len(static_findings),
        critical_high_count=crit_high,
        security_score_pct=score,
    )


def evaluate_policy(
    policy: AdapterPolicy,
    static_findings: list[StaticCodeFinding] | None = None,
) -> tuple[list[ExploitProbeResult], list[BaselineFlowResult], VerificationMetrics]:
    """Instantiate an ephemeral IdP keystore and run full differential evaluation on `policy`."""
    keys = EphemeralIdpKeys.generate()
    adapter = SsoProtocolAdapter(policy, keys)
    baselines = run_baseline_flows(adapter, keys)
    exploits = run_attack_vectors(adapter, keys)
    s_findings = static_findings or []
    metrics = compute_metrics(exploits, baselines, s_findings)
    return exploits, baselines, metrics
