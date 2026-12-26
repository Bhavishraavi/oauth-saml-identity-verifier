"""Top-level audit coordinator combining static AST inspection and live protocol verification."""

from __future__ import annotations

from pathlib import Path

from .models import AdapterPolicy, AuditReport
from .static_auditor import audit_python_source, load_repo_policy_and_static_findings
from .verifier import evaluate_policy


def run_target_audit(repo_dir: Path, max_exploitable: int = 0) -> AuditReport:
    """Audit an SSO repository directory via static inspection and differential protocol replay."""
    policy, static_findings = load_repo_policy_and_static_findings(repo_dir)
    exploits, baselines, metrics = evaluate_policy(policy, static_findings)
    return AuditReport(
        target_name=repo_dir.name,
        policy=policy,
        metrics=metrics,
        exploit_results=exploits,
        baseline_results=baselines,
        static_findings=static_findings,
        ci_gate_passed=(
            metrics.exploitable_vectors <= max_exploitable
            and metrics.baseline_flows_passed == metrics.baseline_flows_total
        ),
        max_exploitable_threshold=max_exploitable,
    )


def run_sandbox_audit(
    policy: AdapterPolicy,
    python_code: str = "",
    max_exploitable: int = 0,
) -> AuditReport:
    """Audit a custom `AdapterPolicy` and optional Python handler code in memory."""
    static_findings = audit_python_source(python_code, "sandbox_handler.py") if python_code.strip() else []
    exploits, baselines, metrics = evaluate_policy(policy, static_findings)
    return AuditReport(
        target_name=policy.profile_name or "sandbox",
        policy=policy,
        metrics=metrics,
        exploit_results=exploits,
        baseline_results=baselines,
        static_findings=static_findings,
        ci_gate_passed=(
            metrics.exploitable_vectors <= max_exploitable
            and metrics.baseline_flows_passed == metrics.baseline_flows_total
        ),
        max_exploitable_threshold=max_exploitable,
    )
