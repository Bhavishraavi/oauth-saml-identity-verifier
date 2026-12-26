"""SARIF v2.1.0 exporter for confirmed SSO protocol bypasses and AST findings."""

from __future__ import annotations

from .models import AuditReport, Severity

SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}


def generate_sarif(report: AuditReport) -> dict:
    """Export exploitable live SSO vectors and static handler findings as SARIF v2.1.0."""
    rules_map: dict[str, dict] = {}
    results: list[dict] = []

    static_by_rule = {f.rule_id: f for f in report.static_findings}

    for probe in report.exploit_results:
        if not probe.vulnerable:
            continue
        if probe.rule_id not in rules_map:
            rules_map[probe.rule_id] = {
                "id": probe.rule_id,
                "name": probe.title,
                "shortDescription": {"text": probe.title},
                "fullDescription": {"text": probe.remediation},
                "properties": {
                    "cwe": probe.cwe,
                    "protocol": probe.protocol.value,
                    "severity": probe.severity.value,
                },
            }

        linked_static = static_by_rule.get(probe.rule_id)
        uri = linked_static.file if linked_static else "sso_policy.json"
        line = linked_static.line if linked_static else 1

        results.append(
            {
                "ruleId": probe.rule_id,
                "level": SARIF_LEVEL.get(probe.severity, "warning"),
                "message": {
                    "text": (
                        f"[{probe.protocol.value}/{probe.severity.value}] {probe.title} — "
                        f"Exploit succeeded ({probe.attack_payload_summary}); forged={probe.forged_principal}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": max(1, line)},
                        }
                    }
                ],
                "properties": {
                    "forged_principal": probe.forged_principal,
                    "adapter_decision": probe.adapter_decision,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "oauth-saml-identity-verifier",
                        "version": "0.1.0",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
