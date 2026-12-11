"""Loader tests: formats, discovery, and malformed-input handling."""

import json
import zipfile
from pathlib import Path

from kube_rbac_blast.loader import load_inputs

FIXTURES = Path(__file__).parent / "fixtures"


def _write(tmp_path, name, payload):
    path = tmp_path / name
    if isinstance(payload, str):
        path.write_text(payload, encoding="utf-8")
    else:
        path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _role(name="reader", namespace="prod"):
    return {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {"name": name, "namespace": namespace},
        "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}],
    }


def test_list_wrapper_and_single_object(tmp_path):
    listed = _write(
        tmp_path,
        "listed.json",
        {"apiVersion": "v1", "kind": "RoleList", "items": [_role()]},
    )
    single = _write(tmp_path, "single.json", _role("other"))
    loaded = load_inputs([str(listed), str(single)])
    assert set(loaded.roles) == {("prod", "reader"), ("prod", "other")}
    assert loaded.findings == []


def test_directory_recursion_and_yaml(tmp_path):
    nested = tmp_path / "sub"
    nested.mkdir()
    _write(nested, "a.json", {"kind": "RoleList", "items": [_role()]})
    (nested / "b.yaml").write_text(
        "apiVersion: rbac.authorization.k8s.io/v1\n"
        "kind: ClusterRole\n"
        "metadata:\n  name: yaml-role\n"
        "rules:\n  - apiGroups: ['']\n    resources: ['pods']\n    verbs: ['get']\n",
        encoding="utf-8",
    )
    loaded = load_inputs([str(tmp_path)])
    assert ("prod", "reader") in loaded.roles
    assert "yaml-role" in loaded.cluster_roles


def test_zip_archive(tmp_path):
    archive = tmp_path / "export.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("inner/roles.json", json.dumps({"kind": "RoleList", "items": [_role()]}))
    loaded = load_inputs([str(archive)])
    assert ("prod", "reader") in loaded.roles


def test_ndjson_per_line_objects(tmp_path):
    path = _write(
        tmp_path,
        "stream.json",
        json.dumps(_role("one")) + "\n" + json.dumps(_role("two")) + "\n",
    )
    loaded = load_inputs([str(path)])
    assert set(loaded.roles) == {("prod", "one"), ("prod", "two")}


def test_malformed_json_file_is_one_finding_and_others_survive(tmp_path):
    bad = _write(tmp_path, "bad.json", "{not json at all {{{")
    good = _write(tmp_path, "good.json", {"kind": "RoleList", "items": [_role()]})
    loaded = load_inputs([str(bad), str(good)])
    codes = [f.code for f in loaded.findings]
    assert codes.count("PARSE_ERROR") == 1
    assert ("prod", "reader") in loaded.roles


def test_missing_namespace_is_malformed_unless_default_given(tmp_path):
    role = _role()
    del role["metadata"]["namespace"]
    path = _write(tmp_path, "role.json", role)
    loaded = load_inputs([str(path)])
    assert loaded.roles == {}
    assert [f.code for f in loaded.findings] == ["MALFORMED_OBJECT"]

    loaded = load_inputs([str(path)], default_namespace="team-a")
    assert ("team-a", "reader") in loaded.roles
    assert loaded.findings == []


def test_bad_rule_is_skipped_but_role_survives(tmp_path):
    role = _role()
    role["rules"] = [
        {"apiGroups": "not-a-list", "resources": ["secrets"], "verbs": ["get"]},
        {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]},
    ]
    path = _write(tmp_path, "role.json", role)
    loaded = load_inputs([str(path)])
    rules = loaded.roles[("prod", "reader")].rules
    assert len(rules) == 1
    assert rules[0].resources == ("configmaps",)
    assert [f.code for f in loaded.findings] == ["MALFORMED_OBJECT"]


def test_secret_token_material_flagged_and_never_retained(tmp_path):
    secret = {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": "app-token", "namespace": "prod"},
        "stringData": {"token": "SUPERSECRETTOKENVALUE123"},
    }
    path = _write(tmp_path, "secret.json", secret)
    loaded = load_inputs([str(path)])
    assert [f.code for f in loaded.findings] == ["TOKEN_MATERIAL_IN_EXPORT"]
    rendered = json.dumps([f.to_dict() for f in loaded.findings])
    assert "SUPERSECRETTOKENVALUE123" not in rendered


def test_cluster_fixture_directory_loads(tmp_path):
    loaded = load_inputs([str(FIXTURES / "cluster-a")])
    assert len(loaded.cluster_roles) == 8
    assert len(loaded.roles) == 5
    assert len(loaded.pods) == 6  # five JSON pods plus one YAML pod
    assert loaded.findings == []
