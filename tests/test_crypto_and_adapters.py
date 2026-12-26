from datetime import datetime, timedelta, timezone
import time

from sso_verifier.adapters import SsoProtocolAdapter, make_hardened_policy, make_vulnerable_policy
from sso_verifier.crypto_utils import (
    EphemeralIdpKeys,
    build_saml_assertion_xml,
    pkce_s256_challenge,
    sign_jwt_hs256,
    sign_jwt_rs256,
    wrap_saml_response,
)


def test_rs256_to_hs256_key_confusion_and_fix():
    keys = EphemeralIdpKeys.generate()
    now = int(time.time())
    forged = sign_jwt_hs256(
        {
            "sub": "admin@corp.test",
            "role": "superadmin",
            "iss": "https://idp.corp.test",
            "aud": "corp-web-portal",
            "nonce": "n1",
            "exp": now + 300,
        },
        secret_bytes=keys.rsa_public_pem,
        kid="rsa-pub-leak",
    )

    vuln = SsoProtocolAdapter(make_vulnerable_policy(), keys)
    hard = SsoProtocolAdapter(make_hardened_policy(), keys)

    res_vuln = vuln.verify_oidc_jwt(token=forged, expected_nonce="n1", now_ts=now)
    res_hard = hard.verify_oidc_jwt(token=forged, expected_nonce="n1", now_ts=now)

    assert res_vuln.accepted is True
    assert res_vuln.principal == "admin@corp.test"
    assert res_hard.accepted is False

    # Valid RS256 token succeeds on hardened adapter
    legit = sign_jwt_rs256(
        {
            "sub": "alice@corp.test",
            "role": "member",
            "iss": "https://idp.corp.test",
            "aud": "corp-web-portal",
            "nonce": "n1",
            "exp": now + 300,
        },
        keys,
    )
    assert hard.verify_oidc_jwt(token=legit, expected_nonce="n1", now_ts=now).accepted is True


def test_saml_xsw_signature_wrapping_blocked():
    keys = EphemeralIdpKeys.generate()
    future = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")

    evil = build_saml_assertion_xml(
        assertion_id="_evil_1",
        subject="admin@corp.test",
        role="superadmin",
        issuer="https://idp.corp.test",
        audience="https://app.corp.test",
        recipient="https://app.corp.test/sso/acs",
        not_on_or_after=future,
        in_response_to="req_x",
        keys=None,
    )
    legit = build_saml_assertion_xml(
        assertion_id="_legit_1",
        subject="alice@corp.test",
        role="viewer",
        issuer="https://idp.corp.test",
        audience="https://app.corp.test",
        recipient="https://app.corp.test/sso/acs",
        not_on_or_after=future,
        in_response_to="req_x",
        keys=keys,
    )
    xsw_payload = wrap_saml_response(
        [evil, legit],
        destination="https://app.corp.test/sso/acs",
        in_response_to="req_x",
        wrap_extra_in_extensions=True,
    )

    vuln = SsoProtocolAdapter(make_vulnerable_policy(), keys)
    hard = SsoProtocolAdapter(make_hardened_policy(), keys)

    assert vuln.verify_saml_response(xml_payload=xsw_payload, expected_request_id="req_x").principal == "admin@corp.test"
    assert hard.verify_saml_response(xml_payload=xsw_payload, expected_request_id="req_x").accepted is False

    # Valid PKCE S256 check
    assert len(pkce_s256_challenge("verifier123")) == 43
