"""Pydantic models for SSO security policies, protocol probes, AST findings, and patches."""

from __future__ import annotations

from enum import Enum
from pydantic import BaseModel, Field


class Severity(str, Enum):
    """Severity rating for protocol and code vulnerabilities."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class ProtocolFamily(str, Enum):
    """Authentication/federation protocol families verified by the harness."""

    OAUTH2 = "OAUTH2"
    OIDC_JWT = "OIDC_JWT"
    SAML2 = "SAML2"


class AdapterPolicy(BaseModel):
    """Security policy flags governing Relying Party & Service Provider validation."""

    profile_name: str = "custom"
    # OAuth 2.0 & PKCE
    enforce_state_csrf: bool = False
    strict_redirect_exact_match: bool = False
    allowed_redirect_uris: list[str] = Field(
        default_factory=lambda: ["https://app.corp.test/sso/callback"]
    )
    enforce_pkce_s256: bool = False
    # OIDC & JWT
    allowed_jwt_algorithms: list[str] = Field(default_factory=lambda: ["RS256", "HS256", "none"])
    verify_oidc_claims: bool = False
    strict_kid_allowlist: bool = False
    expected_client_id: str = "corp-web-portal"
    expected_issuer: str = "https://idp.corp.test"
    # SAML 2.0
    saml_require_signature: bool = False
    saml_enforce_xsw_guard: bool = False
    saml_verify_recipient_and_expiry: bool = False
    expected_sp_entity_id: str = "https://app.corp.test"
    expected_acs_url: str = "https://app.corp.test/sso/acs"


class AuthAttemptResult(BaseModel):
    """Outcome of one legitimate SSO baseline request or exploit probe against an adapter."""

    accepted: bool
    principal: str | None = None
    role: str | None = None
    reason: str


class ExploitProbeResult(BaseModel):
    """Recorded execution trace of one SSO security vector."""

    rule_id: str
    protocol: ProtocolFamily
    severity: Severity
    cwe: str
    title: str
    attack_payload_summary: str
    vulnerable: bool
    adapter_decision: str
    forged_principal: str | None = None
    remediation: str


class BaselineFlowResult(BaseModel):
    """Sanity verification of legitimate OAuth2 PKCE, OIDC, and SAML authentication."""

    flow_name: str
    protocol: ProtocolFamily
    passed: bool
    principal: str | None = None
    reason: str


class StaticCodeFinding(BaseModel):
    """AST-detected insecure SSO handler or policy flag in repository source."""

    rule_id: str
    severity: Severity
    cwe: str
    file: str
    line: int
    symbol: str
    message: str
    remediation: str


class VerificationMetrics(BaseModel):
    """Summary scorecard combining live attack bypasses, baseline flows, and static findings."""

    total_attack_vectors: int
    exploitable_vectors: int
    blocked_vectors: int
    baseline_flows_total: int
    baseline_flows_passed: int
    static_findings_count: int
    critical_high_count: int
    security_score_pct: float


class AuditReport(BaseModel):
    """Full evaluation report combining static AST audit and differential protocol replay."""

    target_name: str
    policy: AdapterPolicy
    metrics: VerificationMetrics
    exploit_results: list[ExploitProbeResult]
    baseline_results: list[BaselineFlowResult]
    static_findings: list[StaticCodeFinding]
    ci_gate_passed: bool
    max_exploitable_threshold: int = 0


class PatchChange(BaseModel):
    """Generated policy and source remediation diff."""

    file: str
    rule_ids: str
    description: str
    unified_diff: str


class FixVerificationResult(BaseModel):
    """Before/after comparison proving fixes eliminate SSO bypasses while keeping logins green."""

    target_name: str
    patches: list[PatchChange]
    before: VerificationMetrics
    after: VerificationMetrics
    before_exploits: list[ExploitProbeResult]
    after_exploits: list[ExploitProbeResult]
    after_baselines: list[BaselineFlowResult]
    verified_zero_bypasses: bool
    verified_baselines_intact: bool
