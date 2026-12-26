"""Hardened SSO relying-party & SAML SP handlers."""

import hmac
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET


def oauth_callback(code: str, received_state: str, expected_state: str):
    if not received_state or not hmac.compare_digest(received_state, expected_state):
        raise ValueError("Invalid OAuth CSRF state")
    return {"accepted": bool(code)}


def validate_redirect(redirect_uri: str, allowed_redirect_uris: list[str]) -> bool:
    parsed = urlsplit(redirect_uri)
    norm = (parsed.scheme.lower(), parsed.netloc.lower(), parsed.path)
    return any(
        norm == (urlsplit(a).scheme.lower(), urlsplit(a).netloc.lower(), urlsplit(a).path)
        for a in allowed_redirect_uris
    )


def decode_id_token(token: str, public_key: str, jwt_mod):
    return jwt_mod.decode(token, public_key, algorithms=["RS256"], options={"verify_signature": True})


def extract_saml_assertion(xml_str: str):
    root = ET.fromstring(xml_str)
    if len(root.findall(".//Assertion")) != 1 or len(root.findall("./Assertion")) != 1:
        raise ValueError("XSW anomaly detected")
    return root.find("./Assertion")
