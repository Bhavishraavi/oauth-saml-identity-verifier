from fastapi.testclient import TestClient

from sso_verifier.api import app

client = TestClient(app)


def test_workbench_targets_scan_fix_sarif_and_sandbox():
    home = client.get("/")
    assert home.status_code == 200
    assert "Identity Verifier Workbench" in home.text

    targets = client.get("/api/targets")
    assert targets.status_code == 200
    assert [t["id"] for t in targets.json()["targets"]] == ["vulnerable_sso", "hardened_sso"]

    scan = client.get("/api/scan", params={"target": "vulnerable_sso"})
    assert scan.status_code == 200
    assert scan.json()["metrics"]["exploitable_vectors"] == 8

    fix_res = client.get("/api/fix", params={"target": "vulnerable_sso"})
    assert fix_res.status_code == 200
    assert fix_res.json()["after"]["exploitable_vectors"] == 0
    assert fix_res.json()["verified_baselines_intact"] is True

    sarif = client.get("/api/sarif", params={"target": "vulnerable_sso"})
    assert sarif.status_code == 200
    assert len(sarif.json()["runs"][0]["results"]) == 8

    sandbox = client.post(
        "/api/sandbox",
        json={
            "policy": {
                "profile_name": "partial",
                "enforce_state_csrf": True,
                "strict_redirect_exact_match": True,
                "enforce_pkce_s256": True,
                "allowed_jwt_algorithms": ["RS256"],
                "verify_oidc_claims": False,
                "strict_kid_allowlist": True,
                "saml_require_signature": True,
                "saml_enforce_xsw_guard": True,
                "saml_verify_recipient_and_expiry": True,
            },
            "python_code": "def validate(redirect_uri):\n    return redirect_uri.startswith('https://app.test')\n",
        },
    )
    assert sandbox.status_code == 200
    data = sandbox.json()
    assert data["metrics"]["exploitable_vectors"] == 1
    assert data["metrics"]["static_findings_count"] == 1

    assert client.get("/api/scan", params={"target": "../bad"}).status_code == 404
    assert (
        client.post(
            "/api/sandbox",
            json={"policy": {}, "python_code": "def broken(:"},
        ).status_code
        == 400
    )
