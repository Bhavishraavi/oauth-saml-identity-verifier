# OAuth 2.0, OIDC & SAML Identity Security Verifier

A differential protocol attack harness, Python AST handler auditor, and automated remediation verifier for federated authentication (**OAuth 2.0 + PKCE**, **OpenID Connect / JWT**, and **SAML 2.0**). It replays **8 cryptographic & protocol exploit vectors** (`RS256 -> HS256` public-key confusion, `kid` path traversal, SAML XML Signature Wrapping, CSRF `state` bypass, PKCE downgrade, open `redirect_uri`, cross-app `aud`/`iss` replay, unsigned assertions) alongside **3 legitimate login baselines**, generates unified policy & source code patches, and exports **SARIF v2.1.0**.

## Architecture

![OAuth 2.0, OIDC & SAML Identity Security Verifier Architecture](docs/architecture.svg)

## Protocol Security Coverage (`SSO-001` to `SSO-008`)

| Rule ID | Protocol | Severity | CWE | Attack Vector Tested | Automated Hardening Fix |
| --- | --- | --- | --- | --- | --- |
| `SSO-001` | `OAUTH2` | High | `CWE-352` | OAuth callback omits CSRF `state` parameter | Enforces constant-time `hmac.compare_digest` validation |
| `SSO-002` | `OAUTH2` | Critical | `CWE-601` | `redirect_uri=https://app.corp.test.attacker.test/sso/callback` prefix match | Replaces `.startswith` with exact normalized `(scheme, netloc, path)` matching |
| `SSO-003` | `OAUTH2` | High | `CWE-287` | PKCE downgraded to `code_challenge_method=plain` with missing verifier | Requires `S256` + verified SHA-256 `code_verifier` digest |
| `SSO-004` | `OIDC_JWT` | Critical | `CWE-347` | Forged admin JWT with `alg=HS256` signed using IdP RSA public PEM (`RS256 -> HS256`) | Pins `allowed_jwt_algorithms: ["RS256"]` and `verify_signature=True` |
| `SSO-005` | `OIDC_JWT` | High | `CWE-290` | Cross-application token minted for `aud=completely-different-client-id` | Enforces strict `iss`, `aud`, constant-time `nonce`, and `exp` claims |
| `SSO-006` | `OIDC_JWT` | High | `CWE-347` | JWT `kid='../../etc/empty'` path traversal forcing empty HMAC key forgery | Enforces strict `kid` allowlist and fails closed on unknown keys |
| `SSO-007` | `SAML2` | Critical | `CWE-347` | **XML Signature Wrapping (XSW)**: unsigned `admin` Assertion prepended before wrapped signed Assertion | Enforces single top-level root `<Assertion>` bound to `<Signature Reference URI>` |
| `SSO-008` | `SAML2` | Critical | `CWE-287` | Unsigned expired SAML Assertion issued for foreign SP `Recipient` / `Audience` | Requires valid RSA XML-DSig signature plus `Destination`, `Recipient`, `InResponseTo`, and `NotOnOrAfter` |

## Key Capabilities

- **Ephemeral Cryptographic Primitives (`crypto_utils.py`, `adapters.py`):** Generates runtime RSA-2048 IdP keypairs and HMAC keystores with zero static private keys on disk; executes real RSASSA-PKCS1-v1_5 JWT signing, enveloped SHA-256 SAML XML-DSig signatures, PKCE `S256`, and normalized URL checks.
- **Static AST + Policy Inspection (`static_auditor.py`):** Audits `sso_policy.json` flags and Python Relying Party / SP handlers (`redirect_uri.startswith`, `verify_signature: False`, unsafe `.find(".//Assertion")`, unguarded callbacks) with file/line citations.
- **Differential Fix Proof (`patcher.py`):** Generates unified diffs hardening both `sso_policy.json` and Python source handlers, re-runs all 8 exploits + 3 legitimate SSO login flows, and proves `8 -> 0` bypasses while logins remain `3/3` green.
- **SARIF v2.1.0 & Workbench UI (`sarif.py`, `api.py`, `static/index.html`):** Exports confirmed bypasses in SARIF v2.1.0 and provides an interactive FastAPI workbench with live policy toggles.

## Quickstart

```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -e ".[dev]"
```

### CLI Commands

```bash
# Audit vulnerable RP/SP target and export SARIF v2.1.0
sso-audit scan --repo datasets/vulnerable_sso --max-exploitable 99 --sarif-out reports/output/vuln.sarif

# Verify hardened SSO target passes CI gate (0 bypasses, 3/3 logins passing)
sso-audit scan --repo datasets/hardened_sso --max-exploitable 0

# Auto-patch policy & Python handlers and verify bypasses drop 8 -> 0
sso-audit fix --repo datasets/vulnerable_sso --out reports/output/patches.json
```

### Launch the Web Workbench UI

```bash
sso-audit serve --host 127.0.0.1 --port 8006
```

Open `http://127.0.0.1:8006` to inspect live OAuth2/OIDC/SAML attack results, verify auto-patch diffs, and toggle federation controls in real time.

### Run Automated Tests

```bash
pytest -v
```
