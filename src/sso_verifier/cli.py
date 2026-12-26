"""CLI entrypoint (`sso-audit`) for differential SSO verification, fixing, and web UI."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .patcher import verify_fixes_in_memory
from .sarif import generate_sarif
from .scanner import run_target_audit


def _write_json(path_str: str, payload: dict) -> None:
    """Write formatted JSON output, creating parent folders cleanly."""
    out = Path(path_str)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _cmd_scan(args: argparse.Namespace) -> int:
    """Audit an SSO target directory via live protocol replay and AST handler checks."""
    repo = Path(args.repo).resolve()
    report = run_target_audit(repo, max_exploitable=args.max_exploitable)
    m = report.metrics
    gate = "PASS" if report.ci_gate_passed else "FAIL"

    print(
        f"Target={report.target_name} | Attacks={m.total_attack_vectors} | "
        f"Exploitable={m.exploitable_vectors} | Blocked={m.blocked_vectors} | "
        f"Baselines={m.baseline_flows_passed}/{m.baseline_flows_total} | "
        f"StaticFindings={m.static_findings_count} | Score={m.security_score_pct}% | CI={gate}"
    )

    for probe in report.exploit_results:
        if probe.vulnerable:
            print(
                f"  [BYPASS/{probe.severity.value}] {probe.rule_id} ({probe.protocol.value}): "
                f"{probe.title} -> forged={probe.forged_principal}"
            )

    if args.sarif_out:
        _write_json(args.sarif_out, generate_sarif(report))

    return 0 if report.ci_gate_passed else 2


def _cmd_fix(args: argparse.Namespace) -> int:
    """Apply SSO policy & handler fixes in memory and prove bypasses drop with baselines intact."""
    repo = Path(args.repo).resolve()
    res = verify_fixes_in_memory(repo)
    print(
        f"Exploitable {res.before.exploitable_vectors} -> {res.after.exploitable_vectors} | "
        f"Crit/High {res.before.critical_high_count} -> {res.after.critical_high_count} | "
        f"Static {res.before.static_findings_count} -> {res.after.static_findings_count} | "
        f"Baselines={res.after.baseline_flows_passed}/{res.after.baseline_flows_total} | "
        f"Patches={len(res.patches)} | VerifiedZero={res.verified_zero_bypasses}"
    )
    if args.out:
        _write_json(args.out, res.model_dump())
    return 0 if (res.verified_zero_bypasses and res.verified_baselines_intact) else 1


def _cmd_serve(args: argparse.Namespace) -> int:
    """Start the FastAPI Federation Security Workbench UI."""
    import uvicorn

    uvicorn.run("sso_verifier.api:app", host=args.host, port=args.port, reload=False)
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Configure subcommands and flags for `sso-audit`."""
    parser = argparse.ArgumentParser(
        prog="sso-audit",
        description="Differential OAuth 2.0, OIDC, JWT, and SAML 2.0 Security Verifier",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Run SSO exploit suite, baseline logins, and AST handler audit")
    scan_p.add_argument("--repo", required=True, help="Target SSO repository directory")
    scan_p.add_argument("--max-exploitable", type=int, default=0, help="CI gate max exploitable bypasses")
    scan_p.add_argument("--sarif-out", default=None, help="Optional SARIF v2.1.0 output path")
    scan_p.set_defaults(func=_cmd_scan)

    fix_p = sub.add_parser("fix", help="Synthesize policy/handler fixes and prove N -> 0 bypasses")
    fix_p.add_argument("--repo", required=True, help="Target SSO repository directory")
    fix_p.add_argument("--out", default=None, help="Write unified diffs and before/after JSON")
    fix_p.set_defaults(func=_cmd_fix)

    serve_p = sub.add_parser("serve", help="Launch interactive FastAPI Federation Workbench UI")
    serve_p.add_argument("--host", default="127.0.0.1")
    serve_p.add_argument("--port", type=int, default=8006)
    serve_p.set_defaults(func=_cmd_serve)

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI main function."""
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
