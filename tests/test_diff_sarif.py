"""Two-export diff, SARIF output, and verdict line."""

import json
from pathlib import Path

from kube_rbac_blast.cli import main

FIXTURES = Path(__file__).parent / "fixtures"
EXAMPLE = str(FIXTURES / "example" / "bundle.json")


def _bundle(path, *, with_secrets=False, pod_sa="quiet"):
    items = [
        {"kind": "ServiceAccount", "metadata": {"name": "quiet", "namespace": "prod"}},
        {"kind": "ServiceAccount", "metadata": {"name": "app", "namespace": "prod"}},
        {
            "kind": "Role",
            "metadata": {"name": "reader", "namespace": "prod"},
            "rules": [
                {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}
            ],
        },
        {
            "kind": "RoleBinding",
            "metadata": {"name": "read-config", "namespace": "prod"},
            "roleRef": {"kind": "Role", "name": "reader"},
            "subjects": [
                {"kind": "ServiceAccount", "name": "quiet", "namespace": "prod"}
            ],
        },
        {
            "kind": "Pod",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": {"serviceAccountName": pod_sa},
        },
    ]
    if with_secrets:
        items.append(
            {
                "kind": "Role",
                "metadata": {"name": "secret-reader", "namespace": "prod"},
                "rules": [
                    {
                        "apiGroups": [""],
                        "resources": ["secrets"],
                        "verbs": ["get", "list", "watch"],
                    }
                ],
            }
        )
        items.append(
            {
                "kind": "RoleBinding",
                "metadata": {"name": "read-secrets", "namespace": "prod"},
                "roleRef": {"kind": "Role", "name": "secret-reader"},
                "subjects": [
                    {"kind": "ServiceAccount", "name": "app", "namespace": "prod"}
                ],
            }
        )
    path.write_text(json.dumps({"kind": "List", "items": items}), encoding="utf-8")
    return str(path)


def test_diff_reports_gained_secrets_grant_and_new_pod(tmp_path, capsys):
    old = _bundle(tmp_path / "old.json", pod_sa="quiet")
    new = _bundle(tmp_path / "new.json", with_secrets=True, pod_sa="app")
    code = main([old, "--diff", new])
    out = capsys.readouterr().out
    assert code == 1
    assert out.splitlines()[0].startswith("Verdict:")
    assert "GAINED GRANTS (1)" in out
    assert "prod/app" in out
    assert "secrets" in out
    assert "NEW FINDINGS" in out
    assert "SECRETS_READ" in out
    assert "Next step:" in out
    assert "PODS NEWLY ON A DANGEROUS SERVICE ACCOUNT (1)" in out
    assert "prod/web -> prod/app" in out
    assert "BINDINGS ADDED (1)" in out
    assert "+ RoleBinding/prod/read-secrets" in out
    assert "BINDINGS REMOVED (0)" in out


def test_diff_identical_exports_are_clean(tmp_path, capsys):
    old = _bundle(tmp_path / "old.json")
    same = _bundle(tmp_path / "same.json")
    code = main([old, "--diff", same])
    out = capsys.readouterr().out
    assert code == 0
    assert out.splitlines()[0].startswith("Verdict: clean")
    assert "GAINED GRANTS (0)" in out


def test_diff_removal_is_lost_not_attention(tmp_path, capsys):
    old = _bundle(tmp_path / "old.json", with_secrets=True)
    new = _bundle(tmp_path / "new.json")
    code = main([old, "--diff", new, "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["mode"] == "diff"
    assert len(payload["diff"]["gained_grants"]) == 0
    assert len(payload["diff"]["lost_grants"]) == 1
    assert payload["diff"]["removed_bindings"] == ["RoleBinding/prod/read-secrets"]
    assert payload["diff"]["new_findings"] == []
    assert any(
        f["code"] == "SECRETS_READ" for f in payload["diff"]["resolved_findings"]
    )


def test_diff_missing_new_input_and_bad_combinations(tmp_path, capsys):
    old = _bundle(tmp_path / "old.json")
    assert main([old, "--diff", str(tmp_path / "missing.json")]) == 2
    capsys.readouterr()
    assert main([old, "--diff", old, "--sa", "prod/app"]) == 2
    assert "--diff cannot be combined" in capsys.readouterr().err
    assert main(["-", "--diff", "-"]) == 2
    assert "only one side of a diff" in capsys.readouterr().err


def test_sarif_output_shape_and_levels(capsys):
    code = main([EXAMPLE, "--sarif"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 1
    assert payload["version"] == "2.1.0"
    run = payload["runs"][0]
    assert run["tool"]["driver"]["name"] == "kube-rbac-blast"
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert "CLUSTER_ADMIN_EQUIVALENT" in rule_ids
    assert "POD_WITH_PRIVILEGED_SA" in rule_ids
    result = next(
        r for r in run["results"] if r["ruleId"] == "CLUSTER_ADMIN_EQUIVALENT"
    )
    assert result["level"] == "error"
    assert result["properties"]["severity"] == "CRITICAL"
    assert result["properties"]["subject"] == "prod/giant"
    assert result["properties"]["evidence"]
    assert result["properties"]["fix"]
    assert result["partialFingerprints"]["kubeRbacBlast/v1"]


def test_sarif_clean_export_and_json_conflict(tmp_path, capsys):
    clean = _bundle(tmp_path / "clean.json")
    assert main([clean, "--sarif"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["runs"][0]["results"] == []
    assert main([clean, "--sarif", "--json"]) == 2
    assert "--sarif cannot be combined" in capsys.readouterr().err


def test_sarif_diff_reports_only_new_findings(tmp_path, capsys):
    old = _bundle(tmp_path / "old.json")
    new = _bundle(tmp_path / "new.json", with_secrets=True)
    code = main([old, "--diff", new, "--sarif"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 1
    codes = {r["ruleId"] for r in payload["runs"][0]["results"]}
    assert "SECRETS_READ" in codes


def test_verdict_line_first_in_full_report(capsys):
    assert main([EXAMPLE]) == 1
    out = capsys.readouterr().out
    assert out.splitlines()[0].startswith("Verdict: 2 findings need your attention")
    assert "Next step:" in out
