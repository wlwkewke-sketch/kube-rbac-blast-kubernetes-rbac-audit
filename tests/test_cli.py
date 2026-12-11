"""CLI tests: modes, exit codes, banner placement, JSON cleanliness."""

import io
import json
from pathlib import Path

import pytest

from kube_rbac_blast import __version__
from kube_rbac_blast.cli import main

FIXTURES = Path(__file__).parent / "fixtures"
EXAMPLE = str(FIXTURES / "example" / "bundle.json")
CLUSTER_A = str(FIXTURES / "cluster-a")


def _clean_bundle(tmp_path):
    items = [
        {
            "kind": "Role",
            "metadata": {"name": "reader", "namespace": "prod"},
            "rules": [
                {
                    "apiGroups": [""],
                    "resources": ["configmaps"],
                    "verbs": ["get"],
                    "resourceNames": ["app-config"],
                }
            ],
        },
        {
            "kind": "RoleBinding",
            "metadata": {"name": "b", "namespace": "prod"},
            "roleRef": {"kind": "Role", "name": "reader"},
            "subjects": [{"kind": "ServiceAccount", "name": "quiet", "namespace": "prod"}],
        },
        {"kind": "ServiceAccount", "metadata": {"name": "quiet", "namespace": "prod"}},
    ]
    path = tmp_path / "clean.json"
    path.write_text(json.dumps({"kind": "List", "items": items}), encoding="utf-8")
    return str(path)


def test_version_and_help(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert __version__ in capsys.readouterr().out

    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    for flag in ("--sa", "--principal", "--verb", "--resource", "--json", "--permissions"):
        assert flag in out


def test_example_report_table_and_exit_code(capsys):
    code = main([EXAMPLE])
    captured = capsys.readouterr()
    assert code == 1
    assert "[CRITICAL] CLUSTER_ADMIN_EQUIVALENT" in captured.out
    assert "prod/giant" in captured.out
    assert "prod/sidecar" in captured.out
    # Offline file parser: no authorized-use banner on either stream.
    assert "Authorized use only" not in captured.err
    assert "Authorized use only" not in captured.out


def test_example_json_is_clean_and_complete(capsys):
    code = main([EXAMPLE, "--json"])
    captured = capsys.readouterr()
    assert code == 1
    payload = json.loads(captured.out)
    assert payload["version"] == __version__
    severities = [f["severity"] for f in payload["findings"]]
    assert severities == ["CRITICAL", "CRITICAL"]
    giant = next(p for p in payload["principals"] if p["display"] == "prod/giant")
    assert giant["pods"] == ["prod/web"]
    assert giant["max_severity"] == "CRITICAL"
    sidecar = next(p for p in payload["principals"] if p["display"] == "prod/sidecar")
    assert sidecar["capabilities"] == []


def test_clean_export_exits_zero(capsys, tmp_path):
    code = main([_clean_bundle(tmp_path)])
    captured = capsys.readouterr()
    assert code == 0
    assert "FINDINGS (0)" in captured.out


def test_missing_input_is_usage_error(capsys):
    assert main(["does-not-exist.json"]) == 2
    assert "not found" in capsys.readouterr().err


def test_malformed_only_input_is_refused(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{oops", encoding="utf-8")
    assert main([str(bad)]) == 2
    assert "no Kubernetes objects" in capsys.readouterr().err


def test_deep_dive_sa(capsys):
    code = main([CLUSTER_A, "--sa", "prod/app"])
    captured = capsys.readouterr()
    assert code == 1
    assert "PRINCIPAL prod/app" in captured.out
    assert "ClusterRole/secret-reader" in captured.out
    assert "namespace:prod" in captured.out
    assert "[HIGH] SECRETS_READ" in captured.out


def test_deep_dive_unknown_sa_is_usage_error(capsys):
    assert main([CLUSTER_A, "--sa", "prod/ghost"]) == 2
    assert "not found" in capsys.readouterr().err


def test_deep_dive_json(capsys):
    code = main([CLUSTER_A, "--sa", "prod/app", "--json"])
    captured = capsys.readouterr()
    assert code == 1
    payload = json.loads(captured.out)
    detail = payload["principal"]
    assert detail["principal"] == "serviceaccount:prod/app"
    scopes = {g["scope"] for g in detail["grants"]}
    assert scopes == {"namespace:prod"}
    assert {p["pod"] for p in detail["pods"]} == {"prod/app-1", "prod/debug"}


def test_can_i_namespace_scoped_clusterrole(capsys):
    code = main(
        [
            CLUSTER_A,
            "--principal",
            "prod/app",
            "--verb",
            "get",
            "--resource",
            "secrets",
            "--namespace",
            "prod",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert captured.out.startswith("YES prod/app can get secrets")


def test_can_i_denied_in_other_namespace(capsys):
    code = main(
        [
            CLUSTER_A,
            "--principal",
            "prod/app",
            "--verb",
            "get",
            "--resource",
            "secrets",
            "--namespace",
            "staging",
        ]
    )
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out.startswith("NO prod/app cannot get secrets")


def test_can_i_resource_names(capsys):
    base = [
        CLUSTER_A,
        "--principal",
        "prod/default",
        "--verb",
        "get",
        "--resource",
        "secrets",
        "--namespace",
        "prod",
    ]
    assert main([*base, "--name", "app-token"]) == 0
    capsys.readouterr()
    assert main([*base, "--name", "other-token"]) == 1
    captured = capsys.readouterr()
    assert captured.out.startswith("NO prod/default cannot get secrets")


def test_can_i_cluster_scope_via_group_binding(capsys):
    code = main(
        [
            CLUSTER_A,
            "--principal",
            "staging/viewer",
            "--verb",
            "get",
            "--resource",
            "secrets",
            "--cluster",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert captured.out.startswith("YES staging/viewer can get secrets")


def test_can_i_requires_scope_and_json_shape(capsys):
    assert (
        main([CLUSTER_A, "--principal", "prod/app", "--verb", "get", "--resource", "secrets"]) == 2
    )
    capsys.readouterr()
    code = main(
        [
            CLUSTER_A,
            "--principal",
            "prod/app",
            "--verb",
            "get",
            "--resource",
            "secrets",
            "--namespace",
            "prod",
            "--json",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["query"]["allowed"] is True
    assert payload["matches"]


def test_min_severity_filters_and_exit_code(capsys):
    code = main([CLUSTER_A, "--min-severity", "CRITICAL"])
    captured = capsys.readouterr()
    assert code == 1
    assert "[HIGH]" not in captured.out
    assert "[CRITICAL]" in captured.out


def test_stdin_input(monkeypatch, capsys):
    text = Path(EXAMPLE).read_text(encoding="utf-8")
    monkeypatch.setattr("sys.stdin", io.StringIO(text))
    code = main(["-"])
    captured = capsys.readouterr()
    assert code == 1
    assert "CLUSTER_ADMIN_EQUIVALENT" in captured.out


def test_permissions_flag_prints_grants(capsys):
    code = main([EXAMPLE, "--permissions"])
    captured = capsys.readouterr()
    assert code == 1
    assert "EFFECTIVE PERMISSIONS" in captured.out
    assert "resources=[*]" in captured.out
