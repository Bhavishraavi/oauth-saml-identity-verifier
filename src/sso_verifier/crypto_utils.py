"""Ephemeral cryptographic primitives for JWT (RS256/HS256), PKCE S256, and SAML XML-DSig."""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import hmac
import json
import secrets
import xml.etree.ElementTree as ET

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def b64url_encode(raw: bytes) -> str:
    """Encode bytes as unpadded URL-safe base64 string."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(val: str) -> bytes:
    """Decode unpadded URL-safe base64 string cleanly."""
    pad = "=" * (-len(val) % 4)
    return base64.urlsafe_b64decode(val + pad)


def pkce_s256_challenge(verifier: str) -> str:
    """Compute RFC 7636 S256 code_challenge from raw verifier string."""
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return b64url_encode(digest)


@dataclass
class EphemeralIdpKeys:
    """Runtime-generated test RSA keypair & HMAC registry (zero static private keys on disk)."""

    rsa_private_key: rsa.RSAPrivateKey
    rsa_public_key: rsa.RSAPublicKey
    rsa_public_pem: bytes
    hmac_keys: dict[str, bytes]

    @classmethod
    def generate(cls) -> EphemeralIdpKeys:
        """Create a fresh RSA-2048 IdP keypair and kid-keyed HMAC keystore in memory."""
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub = priv.public_key()
        pub_pem = pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return cls(
            rsa_private_key=priv,
            rsa_public_key=pub,
            rsa_public_pem=pub_pem,
            hmac_keys={
                "idp-hs-2026": hashlib.sha256(
                    f"ephemeral-hmac-{secrets.token_hex(12)}".encode("utf-8")
                ).digest()
            },
        )


def sign_jwt_rs256(payload: dict, keys: EphemeralIdpKeys, kid: str = "idp-rsa-2026") -> str:
    """Sign a compact JWT using RSASSA-PKCS1-v1_5 SHA-256."""
    header = {"alg": "RS256", "typ": "JWT", "kid": kid}
    signing_input = f"{b64url_encode(json.dumps(header).encode())}.{b64url_encode(json.dumps(payload).encode())}"
    sig = keys.rsa_private_key.sign(
        signing_input.encode("ascii"),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    return f"{signing_input}.{b64url_encode(sig)}"


def sign_jwt_hs256(payload: dict, secret_bytes: bytes, kid: str = "idp-hs-2026") -> str:
    """Sign a compact JWT using HMAC-SHA256."""
    header = {"alg": "HS256", "typ": "JWT", "kid": kid}
    signing_input = f"{b64url_encode(json.dumps(header).encode())}.{b64url_encode(json.dumps(payload).encode())}"
    sig = hmac.new(secret_bytes, signing_input.encode("ascii"), hashlib.sha256).digest()
    return f"{signing_input}.{b64url_encode(sig)}"


def sign_jwt_none(payload: dict, kid: str = "idp-rsa-2026") -> str:
    """Create an unsigned `alg: none` JWT for negative protocol testing."""
    header = {"alg": "none", "typ": "JWT", "kid": kid}
    return f"{b64url_encode(json.dumps(header).encode())}.{b64url_encode(json.dumps(payload).encode())}."


def decode_jwt_parts(token: str) -> tuple[dict, dict, str, bytes]:
    """Split compact JWT into (header, payload, signing_input, signature_bytes)."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Malformed compact JWT")
    header = json.loads(b64url_decode(parts[0]))
    payload = json.loads(b64url_decode(parts[1]))
    signing_input = f"{parts[0]}.{parts[1]}"
    signature = b64url_decode(parts[2]) if parts[2] else b""
    return header, payload, signing_input, signature


def verify_rsa_sig(signing_input: bytes, signature: bytes, public_key: rsa.RSAPublicKey) -> bool:
    """Verify RSASSA-PKCS1-v1_5 SHA-256 signature."""
    try:
        public_key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
        return True
    except InvalidSignature:
        return False


def verify_hmac_sig(signing_input: bytes, signature: bytes, secret_bytes: bytes) -> bool:
    """Constant-time HMAC-SHA256 signature verification."""
    expected = hmac.new(secret_bytes, signing_input, hashlib.sha256).digest()
    return hmac.compare_digest(expected, signature)


def canonicalize_assertion_without_sig(assertion_elem: ET.Element) -> bytes:
    """Compute canonical XML bytes for a SAML Assertion excluding its enveloped Signature element."""
    clone = ET.fromstring(ET.tostring(assertion_elem, encoding="unicode"))
    for sig_child in list(clone.findall("Signature")):
        clone.remove(sig_child)
    return ET.canonicalize(ET.tostring(clone, encoding="unicode")).encode("utf-8")


def build_saml_assertion_xml(
    *,
    assertion_id: str,
    subject: str,
    role: str,
    issuer: str,
    audience: str,
    recipient: str,
    not_on_or_after: str,
    in_response_to: str,
    keys: EphemeralIdpKeys | None = None,
) -> ET.Element:
    """Construct an Assertion XML element, optionally enveloped with an RSA SHA-256 Signature."""
    assertion = ET.Element("Assertion", {"ID": assertion_id})
    ET.SubElement(assertion, "Issuer").text = issuer
    subj_el = ET.SubElement(assertion, "Subject")
    ET.SubElement(subj_el, "NameID").text = subject
    ET.SubElement(
        subj_el,
        "SubjectConfirmationData",
        {"Recipient": recipient, "InResponseTo": in_response_to},
    )
    cond = ET.SubElement(assertion, "Conditions", {"NotOnOrAfter": not_on_or_after})
    aud_rest = ET.SubElement(cond, "AudienceRestriction")
    ET.SubElement(aud_rest, "Audience").text = audience
    attrs = ET.SubElement(assertion, "AttributeStatement")
    ET.SubElement(attrs, "Attribute", {"Name": "role"}).text = role

    if keys is not None:
        canon = canonicalize_assertion_without_sig(assertion)
        digest_b64 = base64.b64encode(hashlib.sha256(canon).digest()).decode("ascii")
        sig_bytes = keys.rsa_private_key.sign(canon, padding.PKCS1v15(), hashes.SHA256())
        sig_el = ET.SubElement(assertion, "Signature")
        ET.SubElement(
            sig_el,
            "Reference",
            {"URI": f"#{assertion_id}", "DigestValue": digest_b64},
        )
        ET.SubElement(sig_el, "SignatureValue").text = base64.b64encode(sig_bytes).decode("ascii")

    return assertion


def wrap_saml_response(
    assertions: list[ET.Element],
    *,
    destination: str,
    in_response_to: str,
    wrap_extra_in_extensions: bool = False,
) -> str:
    """Serialize a SAML Response XML envelope containing one or more Assertions."""
    resp = ET.Element(
        "Response",
        {"Destination": destination, "InResponseTo": in_response_to},
    )
    for idx, assertion in enumerate(assertions):
        if wrap_extra_in_extensions and idx > 0:
            ext = ET.SubElement(resp, "Extensions")
            ext.append(assertion)
        else:
            resp.append(assertion)
    return ET.tostring(resp, encoding="unicode")
