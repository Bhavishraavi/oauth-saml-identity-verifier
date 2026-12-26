from pathlib import Path

from sso_verifier.sarif import generate_sarif
from sso_verifier.scanner import run_target_audit

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_vulnerable_sso_hits_all_eight_exploits_and_baselines():
    report = run_target_audit(PROJECT_ROOT / "datasets" / "vulnerable_sso", max_exploitable=0)

    assert report.ci_gate_passed is False
    assert report.metrics.total_attack_vectors == 8
    assert report.metrics.exploitable_vectors == 8
    assert report.metrics.blocked_vectors == 0
    assert report.metrics.baseline_flows_passed == 3
    assert report.metrics.baseline_flows_total == 3
    assert report.metrics.security_score_pct == 0.0
    assert report.metrics.static_findings_count >= 8

    sarif = generate_sarif(report)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 8


def test_hardened_sso_blocks_all_exploits_and_preserves_logins():
    report = run_target_audit(PROJECT_ROOT / "datasets" / "hardened_sso", max_exploitable=0)

    assert report.ci_gate_passed is True
    assert report.metrics.exploitable_vectors == 0
    assert report.metrics.blocked_vectors == 8
    assert report.metrics.baseline_flows_passed == 3
    assert report.metrics.static_findings_count == 0
    assert report.metrics.security_score_pct == 100.0
