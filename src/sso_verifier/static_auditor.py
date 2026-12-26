"""Static AST & policy configuration auditor for OAuth2, OIDC/JWT, and SAML Python code."""

from __future__ import annotations

import ast
import json
from pathlib import Path

from .adapters import make_vulnerable_policy
from .models import AdapterPolicy, Severity, StaticCodeFinding


def _find_line_matching(lines: list[str], needle: str) -> int:
    """Return 1-based line number of first matching substring, defaulting to 1."""
    for idx, line in enumerate(lines, start=1):
        if needle in line:
            return idx
    return 1


def _audit_policy_flags(policy: AdapterPolicy, rel_policy_file: str, raw_lines: list[str]) -> list[StaticCodeFinding]:
    """Inspect JSON AdapterPolicy properties for insecure authentication settings."""
    findings: list[StaticCodeFinding] = []
    checks = [
        (
            not policy.enforce_state_csrf,
            "SSO-001",
            Severity.HIGH,
            "CWE-352",
            "enforce_state_csrf",
            "OAuth callback CSRF state check disabled (`enforce_state_csrf: false`).",
            "Enable `enforce_state_csrf: true` in SSO policy.",
        ),
        (
            not policy.strict_redirect_exact_match,
            "SSO-002",
            Severity.CRITICAL,
            "CWE-601",
            "strict_redirect_exact_match",
            "OAuth redirect_uri uses loose prefix matching instead of exact URL allowlist.",
            "Enable `strict_redirect_exact_match: true`.",
        ),
        (
            not policy.enforce_pkce_s256,
            "SSO-003",
            Severity.HIGH,
            "CWE-287",
            "enforce_pkce_s256",
            "PKCE S256 challenge enforcement is disabled, permitting plain downgrade or omission.",
            "Enable `enforce_pkce_s256: true`.",
        ),
        (
            "none" in [a.lower() for a in policy.allowed_jwt_algorithms]
            or ("RS256" in policy.allowed_jwt_algorithms and "HS256" in policy.allowed_jwt_algorithms),
            "SSO-004",
            Severity.CRITICAL,
            "CWE-347",
            "allowed_jwt_algorithms",
            f"Mixed/insecure JWT algorithm allowlist {policy.allowed_jwt_algorithms} enables RS256->HS256 or alg:none bypass.",
            "Restrict `allowed_jwt_algorithms` to `[\"RS256\"]`.",
        ),
        (
            not policy.verify_oidc_claims,
            "SSO-005",
            Severity.HIGH,
            "CWE-290",
            "verify_oidc_claims",
            "OIDC `aud`, `iss`, `nonce`, and `exp` claim verification disabled.",
            "Enable `verify_oidc_claims: true`.",
        ),
        (
            not policy.strict_kid_allowlist,
            "SSO-006",
            Severity.HIGH,
            "CWE-347",
            "strict_kid_allowlist",
            "JWT `kid` header lacks strict allowlist check against path traversal or empty key fallback.",
            "Enable `strict_kid_allowlist: true`.",
        ),
        (
            not policy.saml_enforce_xsw_guard,
            "SSO-007",
            Severity.CRITICAL,
            "CWE-347",
            "saml_enforce_xsw_guard",
            "SAML XML Signature Wrapping guard disabled; multiple/wrapped assertions not rejected.",
            "Enable `saml_enforce_xsw_guard: true`.",
        ),
        (
            not policy.saml_require_signature or not policy.saml_verify_recipient_and_expiry,
            "SSO-008",
            Severity.CRITICAL,
            "CWE-287",
            "saml_require_signature",
            "SAML unsigned assertions or mismatched Recipient/NotOnOrAfter assertions allowed.",
            "Enable `saml_require_signature: true` and `saml_verify_recipient_and_expiry: true`.",
        ),
    ]

    for triggered, rule_id, sev, cwe, key, msg, fix in checks:
        if triggered:
            findings.append(
                StaticCodeFinding(
                    rule_id=rule_id,
                    severity=sev,
                    cwe=cwe,
                    file=rel_policy_file,
                    line=_find_line_matching(raw_lines, key),
                    symbol=key,
                    message=msg,
                    remediation=fix,
                )
            )
    return findings


def audit_python_source(text: str, rel_file: str) -> list[StaticCodeFinding]:
    """Scan Python SSO handler code with AST pattern inspection for OAuth/OIDC/SAML flaws."""
    findings: list[StaticCodeFinding] = []
    tree = ast.parse(text, filename=rel_file)
    lines = text.splitlines()

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            src = ast.unparse(node)
            line_no = getattr(node, "lineno", 1)

            # SSO-002: redirect_uri.startswith(...) open redirect pattern
            if isinstance(node.func, ast.Attribute) and node.func.attr == "startswith":
                target = ast.unparse(node.func.value)
                if "redirect" in target.lower():
                    findings.append(
                        StaticCodeFinding(
                            rule_id="SSO-002",
                            severity=Severity.CRITICAL,
                            cwe="CWE-601",
                            file=rel_file,
                            line=line_no,
                            symbol=f"{target}.startswith",
                            message="Open-redirect prone `.startswith()` check on OAuth `redirect_uri`.",
                            remediation="Normalize via `urllib.parse.urlsplit` and compare exact `(scheme, netloc, path)` tuple.",
                        )
                    )

            # SSO-004: jwt.decode(..., verify_signature=False or algorithms=['RS256', 'HS256'])
            if "decode(" in src and ("verify_signature" in src and "False" in src):
                findings.append(
                    StaticCodeFinding(
                        rule_id="SSO-004",
                        severity=Severity.CRITICAL,
                        cwe="CWE-347",
                        file=rel_file,
                        line=line_no,
                        symbol="jwt.decode",
                        message="JWT signature verification explicitly disabled (`verify_signature: False`).",
                        remediation="Pin `algorithms=['RS256']` with `verify_signature=True`.",
                    )
                )

            # SSO-007: XML .find('.//Assertion') or .findall('.//Signature') XSW anti-pattern
            if isinstance(node.func, ast.Attribute) and node.func.attr in ("find", "findall"):
                if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    xpath = node.args[0].value
                    if xpath == ".//Assertion" and "len(root.findall" not in text:
                        findings.append(
                            StaticCodeFinding(
                                rule_id="SSO-007",
                                severity=Severity.CRITICAL,
                                cwe="CWE-347",
                                file=rel_file,
                                line=line_no,
                                symbol=f"{ast.unparse(node.func)}('{xpath}')",
                                message="SAML handler reads first `.//Assertion` anywhere in document without XSW single-child assertion validation.",
                                remediation="Verify `len(root.findall('.//Assertion')) == 1` directly under root and bind `<Signature Reference URI>` to consumed assertion ID.",
                            )
                        )

        # SSO-001: unguarded `state == expected` or missing compare_digest in callback
        if isinstance(node, ast.FunctionDef) and "callback" in node.name.lower():
            fn_src = "\n".join(lines[node.lineno - 1 : (node.end_lineno or node.lineno)])
            if "state" not in fn_src or ("compare_digest" not in fn_src and "enforce_state" not in fn_src):
                findings.append(
                    StaticCodeFinding(
                        rule_id="SSO-001",
                        severity=Severity.HIGH,
                        cwe="CWE-352",
                        file=rel_file,
                        line=node.lineno,
                        symbol=node.name,
                        message=f"OAuth callback handler `{node.name}` lacks constant-time CSRF `state` validation.",
                        remediation="Validate non-empty `state` with `hmac.compare_digest(received, expected)`.",
                    )
                )

    return findings


def load_repo_policy_and_static_findings(repo_dir: Path) -> tuple[AdapterPolicy, list[StaticCodeFinding]]:
    """Load `sso_policy.json` (if present) and audit Python SSO handlers inside `repo_dir`."""
    findings: list[StaticCodeFinding] = []
    policy_path = repo_dir / "sso_policy.json"

    if policy_path.exists():
        raw_text = policy_path.read_text(encoding="utf-8")
        policy = AdapterPolicy(**json.loads(raw_text))
        findings.extend(_audit_policy_flags(policy, "sso_policy.json", raw_text.splitlines()))
    else:
        policy = make_vulnerable_policy()

    seen_keys = {(f.rule_id, f.file) for f in findings}
    for py_file in sorted(repo_dir.rglob("*.py")):
        rel_path = py_file.relative_to(repo_dir).as_posix()
        if any(p in rel_path.split("/") for p in (".venv", "__pycache__", ".git", "tests")):
            continue
        src = py_file.read_text(encoding="utf-8")
        for sf in audit_python_source(src, rel_path):
            if (sf.rule_id, sf.file) not in seen_keys:
                findings.append(sf)
                seen_keys.add((sf.rule_id, sf.file))

    return policy, findings
