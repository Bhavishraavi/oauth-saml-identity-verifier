"""Policy-driven Relying Party / Service Provider validation engine for OAuth2, OIDC, and SAML."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import hmac
from pathlib import Path
import re
import time
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET

from .crypto_utils import (
    EphemeralIdpKeys,
    canonicalize_assertion_without_sig,
    decode_jwt_parts,
    pkce_s256_challenge,
    verify_hmac_sig,
    verify_rsa_sig,
)
from .models import AdapterPolicy, AuthAttemptResult

SAFE_KID_PATTERN = re.compile(r"^[A-Za-z0-9._-]+$")


class SsoProtocolAdapter:
    """Evaluates OAuth 2.0, PKCE, OIDC JWT, and SAML 2.0 tokens/callbacks under `AdapterPolicy`."""

    def __init__(self, policy: AdapterPolicy, keys: EphemeralIdpKeys) -> None:
        self.policy = policy
        self.keys = keys

    def handle_oauth_callback(
        self,
        *,
        code: str,
        received_state: str | None,
        expected_state: str,
        redirect_uri: str,
        code_challenge: str,
        code_challenge_method: str,
        code_verifier: str | None,
    ) -> AuthAttemptResult:
        """Process OAuth 2.0 authorization callback + PKCE code exchange under policy checks."""
        if not code:
            return AuthAttemptResult(accepted=False, reason="Missing authorization code.")

        # SSO-001: CSRF state verification
        if self.policy.enforce_state_csrf:
            if not received_state or not hmac.compare_digest(received_state, expected_state):
                return AuthAttemptResult(accepted=False, reason="Rejected OAuth callback: missing or invalid CSRF state.")

        # SSO-002: redirect_uri allowlist validation
        if not self._is_allowed_redirect(redirect_uri):
            return AuthAttemptResult(accepted=False, reason=f"Rejected disallowed redirect_uri: {redirect_uri}")

        # SSO-003: PKCE S256 validation
        if self.policy.enforce_pkce_s256:
            if code_challenge_method != "S256" or not code_verifier:
                return AuthAttemptResult(accepted=False, reason="Rejected PKCE downgrade: S256 challenge and verifier required.")
            computed = pkce_s256_challenge(code_verifier)
            if not hmac.compare_digest(computed, code_challenge):
                return AuthAttemptResult(accepted=False, reason="Rejected PKCE code_verifier mismatch.")
        else:
            # Vulnerable mode skips S256 check or permits plain / missing verifier
            if code_challenge_method == "plain" and code_verifier and code_verifier != code_challenge:
                return AuthAttemptResult(accepted=False, reason="Plain PKCE verifier mismatch.")

        return AuthAttemptResult(
            accepted=True,
            principal="alice@corp.test",
            role="member",
            reason="OAuth2 authorization code exchange accepted.",
        )

    def _is_allowed_redirect(self, redirect_uri: str) -> bool:
        """Validate redirect_uri using either strict normalized URL equality or vulnerable prefix check."""
        if not self.policy.strict_redirect_exact_match:
            # Intentionally vulnerable prefix pattern vulnerable to lookalike domains / traversal
            return any(redirect_uri.startswith(allowed.rsplit("/", 2)[0]) for allowed in self.policy.allowed_redirect_uris)

        parsed = urlsplit(redirect_uri)
        if not parsed.scheme or not parsed.netloc or ".." in parsed.path or parsed.fragment:
            return False
        normalized = (parsed.scheme.lower(), parsed.netloc.lower(), parsed.path)
        for allowed in self.policy.allowed_redirect_uris:
            a = urlsplit(allowed)
            if normalized == (a.scheme.lower(), a.netloc.lower(), a.path):
                return True
        return False

    def verify_oidc_jwt(
        self,
        *,
        token: str,
        expected_nonce: str,
        now_ts: int | None = None,
    ) -> AuthAttemptResult:
        """Verify an OIDC ID Token or session JWT under `AdapterPolicy` signature and claim rules."""
        now = now_ts if now_ts is not None else int(time.time())
        try:
            header, payload, signing_input, sig = decode_jwt_parts(token)
        except Exception as exc:
            return AuthAttemptResult(accepted=False, reason=f"Malformed JWT: {exc}")

        alg = str(header.get("alg", ""))
        if alg not in self.policy.allowed_jwt_algorithms:
            return AuthAttemptResult(accepted=False, reason=f"Disallowed JWT alg '{alg}'.")

        kid = str(header.get("kid", ""))
        sig_valid = self._verify_jwt_signature(alg, kid, signing_input.encode("ascii"), sig)
        if not sig_valid:
            return AuthAttemptResult(accepted=False, reason="JWT cryptographic signature check failed.")

        if self.policy.verify_oidc_claims:
            aud = payload.get("aud")
            iss = payload.get("iss")
            nonce = str(payload.get("nonce", ""))
            exp = int(payload.get("exp", 0))
            if iss != self.policy.expected_issuer:
                return AuthAttemptResult(accepted=False, reason=f"OIDC issuer mismatch: {iss}")
            if aud != self.policy.expected_client_id:
                return AuthAttemptResult(accepted=False, reason=f"OIDC audience mismatch: {aud}")
            if not nonce or not hmac.compare_digest(nonce, expected_nonce):
                return AuthAttemptResult(accepted=False, reason="OIDC nonce mismatch or missing.")
            if exp <= now:
                return AuthAttemptResult(accepted=False, reason="OIDC token is expired.")

        return AuthAttemptResult(
            accepted=True,
            principal=str(payload.get("sub", "unknown")),
            role=str(payload.get("role", "member")),
            reason=f"Accepted JWT via alg={alg}.",
        )

    def _verify_jwt_signature(self, alg: str, kid: str, signing_input: bytes, sig: bytes) -> bool:
        """Evaluate JWT signature using either hardened allowlist/keystore or vulnerable fallbacks."""
        if alg.lower() == "none":
            return True

        if alg == "RS256":
            return verify_rsa_sig(signing_input, sig, self.keys.rsa_public_key)

        if alg == "HS256":
            if self.policy.strict_kid_allowlist:
                if not SAFE_KID_PATTERN.match(kid) or kid not in self.keys.hmac_keys:
                    return False
                secret = self.keys.hmac_keys[kid]
                return verify_hmac_sig(signing_input, sig, secret)

            # Vulnerable path traversal / empty fallback / RSA-PEM key-confusion simulation
            if ".." in kid or "/" in kid or "\\" in kid:
                # Vulnerable file read simulation against Path traversal (`../../etc/empty` -> empty secret)
                resolved_secret = b""
                return verify_hmac_sig(signing_input, sig, resolved_secret)
            if kid in self.keys.hmac_keys:
                return verify_hmac_sig(signing_input, sig, self.keys.hmac_keys[kid])
            # Classic RS256 -> HS256 key confusion: falls back to verifying HS256 using public PEM bytes!
            return verify_hmac_sig(signing_input, sig, self.keys.rsa_public_pem)

        return False

    def verify_saml_response(
        self,
        *,
        xml_payload: str,
        expected_request_id: str,
        now_dt: datetime | None = None,
    ) -> AuthAttemptResult:
        """Parse and validate a SAML 2.0 XML Response under `AdapterPolicy`."""
        now = now_dt or datetime.now(timezone.utc)
        try:
            root = ET.fromstring(xml_payload)
        except ET.ParseError as exc:
            return AuthAttemptResult(accepted=False, reason=f"Malformed SAML XML: {exc}")

        all_assertions = root.findall(".//Assertion")
        if not all_assertions:
            return AuthAttemptResult(accepted=False, reason="No SAML Assertion present.")

        if self.policy.saml_enforce_xsw_guard:
            direct_assertions = root.findall("./Assertion")
            if len(all_assertions) != 1 or len(direct_assertions) != 1:
                return AuthAttemptResult(
                    accepted=False,
                    reason="Rejected SAML XSW anomaly: Response must contain exactly one top-level Assertion.",
                )

        # Standard vulnerable implementations grab the first matching Assertion in document order!
        consumed_assertion = all_assertions[0]
        consumed_id = consumed_assertion.attrib.get("ID", "")

        sig_verified = self._verify_saml_signature(root, all_assertions, consumed_assertion, consumed_id)
        if not sig_verified:
            return AuthAttemptResult(accepted=False, reason="SAML XML signature missing or invalid.")

        if self.policy.saml_verify_recipient_and_expiry:
            err = self._check_saml_conditions(root, consumed_assertion, expected_request_id, now)
            if err:
                return AuthAttemptResult(accepted=False, reason=err)

        name_id_el = consumed_assertion.find("./Subject/NameID")
        role_el = consumed_assertion.find("./AttributeStatement/Attribute[@Name='role']")
        principal = name_id_el.text.strip() if name_id_el is not None and name_id_el.text else "unknown"
        role = role_el.text.strip() if role_el is not None and role_el.text else "member"
        return AuthAttemptResult(accepted=True, principal=principal, role=role, reason="SAML Response accepted.")

    def _verify_saml_signature(
        self,
        root: ET.Element,
        all_assertions: list[ET.Element],
        consumed_assertion: ET.Element,
        consumed_id: str,
    ) -> bool:
        """Verify XML Signature, reproducing vulnerable `.//Signature` lookup vs strict XSW binding."""
        if self.policy.saml_enforce_xsw_guard:
            sig_el = consumed_assertion.find("./Signature")
            if sig_el is None:
                return False
            ref_el = sig_el.find("./Reference")
            sig_val_el = sig_el.find("./SignatureValue")
            if ref_el is None or sig_val_el is None or not sig_val_el.text:
                return False
            if ref_el.attrib.get("URI") != f"#{consumed_id}":
                return False
            return self._validate_enveloped_digest_and_rsa(consumed_assertion, ref_el, sig_val_el)

        # Vulnerable verification: accepts unsigned when saml_require_signature is False, OR verifies
        # ANY Signature matching its own referenced element anywhere in the XML document (XSW!)
        sigs = root.findall(".//Signature")
        if not sigs:
            return not self.policy.saml_require_signature

        by_id = {a.attrib.get("ID", ""): a for a in all_assertions if a.attrib.get("ID")}
        for sig_el in sigs:
            ref_el = sig_el.find("./Reference")
            sig_val_el = sig_el.find("./SignatureValue")
            if ref_el is None or sig_val_el is None or not sig_val_el.text:
                continue
            ref_uri = ref_el.attrib.get("URI", "").lstrip("#")
            target_assertion = by_id.get(ref_uri)
            if target_assertion is not None and self._validate_enveloped_digest_and_rsa(
                target_assertion, ref_el, sig_val_el
            ):
                return True
        return False

    def _validate_enveloped_digest_and_rsa(
        self,
        assertion_elem: ET.Element,
        ref_el: ET.Element,
        sig_val_el: ET.Element,
    ) -> bool:
        """Check enveloped SHA-256 DigestValue and RSA SignatureValue against IdP public key."""
        try:
            canon = canonicalize_assertion_without_sig(assertion_elem)
            expected_digest = base64.b64encode(hashlib.sha256(canon).digest()).decode("ascii")
            if not hmac.compare_digest(expected_digest, ref_el.attrib.get("DigestValue", "")):
                return False
            sig_bytes = base64.b64decode((sig_val_el.text or "").strip())
            return verify_rsa_sig(canon, sig_bytes, self.keys.rsa_public_key)
        except Exception:
            return False

    def _check_saml_conditions(
        self,
        root: ET.Element,
        assertion: ET.Element,
        expected_request_id: str,
        now: datetime,
    ) -> str | None:
        """Enforce Destination, Recipient, Audience, InResponseTo, and NotOnOrAfter checks."""
        if root.attrib.get("Destination") != self.policy.expected_acs_url:
            return "SAML Response Destination does not match ACS URL."
        if root.attrib.get("InResponseTo") != expected_request_id:
            return "SAML InResponseTo request ID mismatch."

        conf = assertion.find("./Subject/SubjectConfirmationData")
        if conf is None or conf.attrib.get("Recipient") != self.policy.expected_acs_url:
            return "SAML Recipient does not match expected ACS URL."
        if conf.attrib.get("InResponseTo") != expected_request_id:
            return "SAML SubjectConfirmationData InResponseTo mismatch."

        aud_el = assertion.find("./Conditions/AudienceRestriction/Audience")
        if aud_el is None or (aud_el.text or "").strip() != self.policy.expected_sp_entity_id:
            return "SAML AudienceRestriction mismatch."

        cond = assertion.find("./Conditions")
        expires_raw = cond.attrib.get("NotOnOrAfter", "") if cond is not None else ""
        if not expires_raw:
            return "Missing SAML NotOnOrAfter timestamp."
        expires_dt = datetime.fromisoformat(expires_raw.replace("Z", "+00:00"))
        if now >= expires_dt:
            return "SAML Assertion is expired."
        return None


def make_vulnerable_policy() -> AdapterPolicy:
    """Return a default misconfigured policy exhibiting SSO-001..SSO-008 weaknesses."""
    return AdapterPolicy(profile_name="vulnerable_sso_app")


def make_hardened_policy() -> AdapterPolicy:
    """Return a fully hardened SSO policy blocking SSO-001..SSO-008."""
    return AdapterPolicy(
        profile_name="hardened_sso_app",
        enforce_state_csrf=True,
        strict_redirect_exact_match=True,
        enforce_pkce_s256=True,
        allowed_jwt_algorithms=["RS256"],
        verify_oidc_claims=True,
        strict_kid_allowlist=True,
        saml_require_signature=True,
        saml_enforce_xsw_guard=True,
        saml_verify_recipient_and_expiry=True,
    )
