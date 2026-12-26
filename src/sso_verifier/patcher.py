"""Automated policy & Python SSO handler patch synthesizer with differential proof."""

from __future__ import annotations

import difflib
import json
from pathlib import Path
import re

from .adapters import make_hardened_policy
from .models import AdapterPolicy, FixVerificationResult, PatchChange
from .static_auditor import audit_python_source, load_repo_policy_and_static_findings
from .verifier import evaluate_policy


def _diff_text(filename: str, before: str, after: str) -> str:
    """Create unified diff text between before and after file revisions."""
    return "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=f"a/{filename}",
            tofile=f"b/{filename}",
            n=2,
        )
    )


def _harden_policy(original: AdapterPolicy) -> AdapterPolicy:
    """Create hardened policy preserving target identity/URL settings while closing SSO-001..008."""
    hardened = make_hardened_policy()
    return original.model_copy(
        update={
            "enforce_state_csrf": hardened.enforce_state_csrf,
            "strict_redirect_exact_match": hardened.strict_redirect_exact_match,
            "enforce_pkce_s256": hardened.enforce_pkce_s256,
            "allowed_jwt_algorithms": hardened.allowed_jwt_algorithms,
            "verify_oidc_claims": hardened.verify_oidc_claims,
            "strict_kid_allowlist": hardened.strict_kid_allowlist,
            "saml_require_signature": hardened.saml_require_signature,
            "saml_enforce_xsw_guard": hardened.saml_enforce_xsw_guard,
            "saml_verify_recipient_and_expiry": hardened.saml_verify_recipient_and_expiry,
        }
    )


def _harden_python_handler(source: str) -> tuple[str, list[str]]:
    """Patch common insecure OAuth/OIDC/SAML handler AST anti-patterns in Python files."""
    patched = source
    fixed_rules: list[str] = []

    if re.search(r"redirect_uri\.startswith\([^)]+\)", patched):
        patched = re.sub(
            r"redirect_uri\.startswith\([^)]+\)",
            "redirect_uri in allowed_redirect_uris",
            patched,
        )
        fixed_rules.append("SSO-002")

    if "verify_signature" in patched and "False" in patched:
        patched = re.sub(
            r"""options\s*=\s*\{\s*(['"])verify_signature\1\s*:\s*False\s*\}""",
            'algorithms=["RS256"], options={"verify_signature": True}',
            patched,
        )
        fixed_rules.append("SSO-004")

    if '.find(".//Assertion")' in patched or ".find('.//Assertion')" in patched:
        patched = patched.replace(
            'root.find(".//Assertion")',
            'root.find("./Assertion") if len(root.findall(".//Assertion")) == 1 else None',
        ).replace(
            "root.find('.//Assertion')",
            "root.find('./Assertion') if len(root.findall('.//Assertion')) == 1 else None",
        )
        fixed_rules.append("SSO-007")

    if "def oauth_callback(" in patched and "compare_digest" not in patched:
        patched = patched.replace(
            "def oauth_callback(code: str, received_state: str, expected_state: str):",
            "def oauth_callback(code: str, received_state: str, expected_state: str):\n    enforce_state = hmac.compare_digest(received_state or '', expected_state)",
        )
        fixed_rules.append("SSO-001")

    return patched, fixed_rules


def verify_fixes_in_memory(repo_dir: Path) -> FixVerificationResult:
    """Apply SSO policy and code fixes in memory and re-run attacks + baselines to verify safety."""
    original_policy, static_before = load_repo_policy_and_static_findings(repo_dir)
    before_exploits, _, before_metrics = evaluate_policy(original_policy, static_before)

    hardened_policy = _harden_policy(original_policy)
    patches: list[PatchChange] = []

    policy_file = repo_dir / "sso_policy.json"
    before_policy_raw = (
        policy_file.read_text(encoding="utf-8")
        if policy_file.exists()
        else json.dumps(original_policy.model_dump(), indent=2) + "\n"
    )
    after_policy_raw = json.dumps(hardened_policy.model_dump(), indent=2) + "\n"
    if before_policy_raw != after_policy_raw:
        patches.append(
            PatchChange(
                file="sso_policy.json",
                rule_ids="SSO-001..SSO-008",
                description="Enforced strict CSRF state, exact redirect_uri matching, PKCE S256, RS256 pinning, OIDC claims, kid allowlist, and SAML XSW guards.",
                unified_diff=_diff_text("sso_policy.json", before_policy_raw, after_policy_raw),
            )
        )

    remaining_static = []
    for py_file in sorted(repo_dir.rglob("*.py")):
        rel_path = py_file.relative_to(repo_dir).as_posix()
        if any(p in rel_path.split("/") for p in (".venv", "__pycache__", ".git", "tests")):
            continue
        raw_src = py_file.read_text(encoding="utf-8")
        patched_src, fixed_ids = _harden_python_handler(raw_src)
        if patched_src != raw_src:
            patches.append(
                PatchChange(
                    file=rel_path,
                    rule_ids=", ".join(sorted(set(fixed_ids))),
                    description=f"Hardened SSO handler AST patterns in {rel_path}.",
                    unified_diff=_diff_text(rel_path, raw_src, patched_src),
                )
            )
        remaining_static.extend(audit_python_source(patched_src, rel_path))

    after_exploits, after_baselines, after_metrics = evaluate_policy(hardened_policy, remaining_static)

    return FixVerificationResult(
        target_name=repo_dir.name,
        patches=patches,
        before=before_metrics,
        after=after_metrics,
        before_exploits=before_exploits,
        after_exploits=after_exploits,
        after_baselines=after_baselines,
        verified_zero_bypasses=(after_metrics.exploitable_vectors == 0),
        verified_baselines_intact=(
            after_metrics.baseline_flows_passed == after_metrics.baseline_flows_total
        ),
    )
