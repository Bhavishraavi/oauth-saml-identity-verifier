"""FastAPI Workbench API exposing SSO differential verification, auto-patching, SARIF, and sandbox."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from .models import AdapterPolicy
from .patcher import verify_fixes_in_memory
from .sarif import generate_sarif
from .scanner import run_sandbox_audit, run_target_audit

PROJECT_ROOT = Path(__file__).resolve().parents[2]
STATIC_INDEX = Path(__file__).resolve().parent / "static" / "index.html"

DEMO_TARGETS: dict[str, Path] = {
    "vulnerable_sso": PROJECT_ROOT / "datasets" / "vulnerable_sso",
    "hardened_sso": PROJECT_ROOT / "datasets" / "hardened_sso",
}


class SandboxPolicyRequest(BaseModel):
    """Custom SSO policy toggles + optional Python handler code submitted by the UI sandbox."""

    policy: AdapterPolicy
    python_code: str = ""


app = FastAPI(
    title="OAuth 2.0 / OIDC / SAML Identity Verifier Workbench",
    version="0.1.0",
)


def _resolve_target(target: str) -> Path:
    """Validate and resolve a named dataset folder without permitting path traversal."""
    if target not in DEMO_TARGETS:
        raise HTTPException(status_code=404, detail=f"Unknown target '{target}'.")
    path = DEMO_TARGETS[target]
    if not path.exists():
        raise HTTPException(status_code=404, detail=f"Target directory missing: {target}")
    return path


@app.get("/", response_class=HTMLResponse)
def home() -> HTMLResponse:
    """Serve the interactive Federation Security Workbench UI."""
    return HTMLResponse(STATIC_INDEX.read_text(encoding="utf-8"))


@app.get("/api/targets")
def list_targets() -> dict:
    """Return built-in vulnerable and hardened SSO dataset targets."""
    return {
        "targets": [
            {
                "id": "vulnerable_sso",
                "label": "Vulnerable RP / SAML SP (8 Exploits Succeed)",
            },
            {
                "id": "hardened_sso",
                "label": "Hardened RP / SAML SP (0 Exploits · 3/3 Logins Green)",
            },
        ]
    }


@app.get("/api/scan")
def api_scan(
    target: str = Query("vulnerable_sso"),
    max_exploitable: int = Query(0, ge=0),
) -> dict:
    """Execute live differential protocol probes and AST checks on target."""
    return run_target_audit(_resolve_target(target), max_exploitable=max_exploitable).model_dump()


@app.get("/api/fix")
def api_fix(target: str = Query("vulnerable_sso")) -> dict:
    """Run in-memory SSO remediation and verify bypasses drop to 0 while logins pass."""
    return verify_fixes_in_memory(_resolve_target(target)).model_dump()


@app.get("/api/sarif")
def api_sarif(target: str = Query("vulnerable_sso")) -> dict:
    """Export confirmed SSO bypasses in SARIF v2.1.0 format."""
    report = run_target_audit(_resolve_target(target))
    return generate_sarif(report)


@app.post("/api/sandbox")
def api_sandbox(payload: SandboxPolicyRequest) -> dict:
    """Evaluate custom SSO policy flags and optional Python handler code live."""
    try:
        report = run_sandbox_audit(payload.policy, python_code=payload.python_code)
    except SyntaxError as exc:
        raise HTTPException(status_code=400, detail=f"Python syntax error: {exc.msg} (line {exc.lineno})") from exc
    return report.model_dump()
