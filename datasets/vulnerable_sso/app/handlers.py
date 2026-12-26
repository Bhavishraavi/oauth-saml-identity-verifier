"""Vulnerable SSO relying-party & SAML SP handler examples."""

import hmac
import xml.etree.ElementTree as ET


def oauth_callback(code: str, received_state: str, expected_state: str):
    return {"accepted": bool(code)}


def validate_redirect(redirect_uri: str, allowed_redirect_uris: list[str]) -> bool:
    return redirect_uri.startswith("https://app.corp.test")


def decode_id_token(token: str, public_key: str, jwt_mod):
    return jwt_mod.decode(token, public_key, options={"verify_signature": False})


def extract_saml_assertion(xml_str: str):
    root = ET.fromstring(xml_str)
    return root.find(".//Assertion")
