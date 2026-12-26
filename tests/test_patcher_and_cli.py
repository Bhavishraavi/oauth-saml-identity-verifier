from pathlib import Path

from sso_verifier.cli import main as cli_main
from sso_verifier.patcher import verify_fixes_in_memory

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_auto_patch_eliminates_all_bypasses_and_static_findings():
    res = verify_fixes_in_memory(PROJECT_ROOT / "datasets" / "vulnerable_sso")

    assert res.before.exploitable_vectors == 8
    assert res.after.exploitable_vectors == 0
    assert res.after.critical_high_count == 0
    assert res.after.static_findings_count == 0
    assert res.verified_zero_bypasses is True
    assert res.verified_baselines_intact is True
    assert len(res.patches) == 2
    assert {p.file for p in res.patches} == {"sso_policy.json", "app/handlers.py"}


def test_cli_scan_and_fix(tmp_path: Path):
    hard_dir = PROJECT_ROOT / "datasets" / "hardened_sso"
    vuln_dir = PROJECT_ROOT / "datasets" / "vulnerable_sso"
    sarif_out = tmp_path / "vuln.sarif"
    patches_out = tmp_path / "patches.json"

    assert cli_main(["scan", "--repo", str(hard_dir), "--max-exploitable", "0"]) == 0
    assert cli_main(["scan", "--repo", str(vuln_dir), "--max-exploitable", "0", "--sarif-out", str(sarif_out)]) == 2
    assert sarif_out.exists()

    assert cli_main(["fix", "--repo", str(vuln_dir), "--out", str(patches_out)]) == 0
    assert patches_out.exists()
