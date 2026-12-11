"""Regression tests for defects found by independent testing."""

import io
import json
import sys

from kube_rbac_blast.cli import main

RBAC = "rbac.authorization.k8s.io/v1"


def _write(tmp_path, items, name="export.json"):
    path = tmp_path / name
    path.write_text(
        json.dumps({"apiVersion": "v1", "kind": "List", "items": items}),
        encoding="utf-8",
    )
    return str(path)


def _secrets_export(verbs, names=None):
    rule = {"apiGroups": [""], "resources": ["secrets"], "verbs": verbs}
    if names is not None:
        rule["resourceNames"] = names
    return [
        {
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {"name": "app", "namespace": "prod"},
        },
        {
            "apiVersion": RBAC,
            "kind": "Role",
            "metadata": {"name": "sr", "namespace": "prod"},
            "rules": [rule],
        },
        {
            "apiVersion": RBAC,
            "kind": "RoleBinding",
            "metadata": {"name": "b", "namespace": "prod"},
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Role",
                "name": "sr",
            },
            "subjects": [
                {"apiGroup": "", "kind": "ServiceAccount", "name": "app", "namespace": "prod"}
            ],
        },
    ]


def test_secrets_deletecollection_is_a_write(tmp_path, capsys):
    path = _write(tmp_path, _secrets_export(["deletecollection"]))
    code = main([path])
    out = capsys.readouterr().out
    assert code == 1
    assert "[HIGH] SECRETS_WRITE" in out


def test_secrets_deletecollection_named_stays_high(tmp_path, capsys):
    # resourceNames does not limit deletecollection, so naming one Secret
    # does not make a collection delete a named-only write.
    path = _write(tmp_path, _secrets_export(["deletecollection"], names=["only-this"]))
    code = main([path])
    out = capsys.readouterr().out
    assert code == 1
    assert "[HIGH] SECRETS_WRITE" in out


def test_secrets_named_delete_stays_medium(tmp_path, capsys):
    path = _write(tmp_path, _secrets_export(["delete"], names=["only-this"]))
    code = main([path])
    out = capsys.readouterr().out
    assert code == 1
    assert "[MEDIUM] SECRETS_WRITE" in out


def test_namespace_and_cluster_together_are_a_usage_error(tmp_path, capsys):
    path = _write(tmp_path, _secrets_export(["get"]))
    code = main(
        [
            path,
            "--principal",
            "prod/app",
            "--verb",
            "get",
            "--resource",
            "secrets",
            "--namespace",
            "prod",
            "--cluster",
        ]
    )
    captured = capsys.readouterr()
    assert code == 2
    assert "either --namespace or --cluster" in captured.err


def test_newline_in_name_cannot_forge_report_lines(tmp_path, capsys):
    items = _secrets_export(["get", "list", "watch"])
    evil = "evil\nFAKE FINDING LINE"
    items[0]["metadata"]["name"] = evil
    items[2]["subjects"][0]["name"] = evil
    path = _write(tmp_path, items)
    code = main([path])
    out = capsys.readouterr().out
    assert code == 1
    assert "prod/evil?FAKE FINDING LINE" in out
    assert "\nFAKE FINDING LINE" not in out


def test_unicode_name_on_cp1252_stdout(tmp_path, monkeypatch):
    items = _secrets_export(["get", "list", "watch"])
    items[0]["metadata"]["name"] = "café-☃"
    items[2]["subjects"][0]["name"] = "café-☃"
    path = _write(tmp_path, items)
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="cp1252")
    monkeypatch.setattr(sys, "stdout", stream)
    code = main([path])
    stream.flush()
    text = raw.getvalue().decode("utf-8")
    assert code == 1
    assert "café-☃" in text
