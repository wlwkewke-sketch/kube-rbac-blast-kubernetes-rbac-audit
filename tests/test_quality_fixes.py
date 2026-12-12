"""Regression tests for the quality review findings Q1, Q2 and Q3."""

import json
import zipfile

from kube_rbac_blast.analysis import analyze
from kube_rbac_blast.loader import load_inputs
from kube_rbac_blast.resolver import resolve


def _cr(name, rules):
    return {"kind": "ClusterRole", "metadata": {"name": name}, "rules": rules}


def _admin():
    return _cr("cluster-admin", [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}])


def _sa(name, namespace="prod"):
    return {"kind": "ServiceAccount", "metadata": {"name": name, "namespace": namespace}}


def _subj_sa(name, namespace="prod"):
    return {"kind": "ServiceAccount", "name": name, "namespace": namespace}


def _crb(name, role_name, subjects):
    return {
        "kind": "ClusterRoleBinding",
        "metadata": {"name": name},
        "roleRef": {"kind": "ClusterRole", "name": role_name},
        "subjects": subjects,
    }


def _rb(name, role_kind, role_name, subjects, namespace="prod"):
    return {
        "kind": "RoleBinding",
        "metadata": {"name": name, "namespace": namespace},
        "roleRef": {"kind": role_kind, "name": role_name},
        "subjects": subjects,
    }


def _role(name, rules, namespace="prod"):
    return {
        "kind": "Role",
        "metadata": {"name": name, "namespace": namespace},
        "rules": rules,
    }


def _analyze_items(tmp_path, items):
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps({"kind": "List", "items": items}), encoding="utf-8")
    loaded = load_inputs([str(path)])
    resolution = resolve(loaded)
    return analyze(loaded, resolution)


def _paths(analysis, subject):
    return [
        f for f in analysis.findings if f.code == "ESCALATION_PATH" and f.subject == subject
    ]


def _exec_items(verb, resource="pods/exec"):
    rule = {"apiGroups": [""], "resources": [resource], "verbs": [verb]}
    pod = {
        "kind": "Pod",
        "metadata": {"name": "privpod", "namespace": "prod"},
        "spec": {"serviceAccountName": "root"},
    }
    return [
        _admin(),
        _cr("exec-role", [rule]),
        _crb("adm", "cluster-admin", [_subj_sa("root")]),
        _rb("b", "ClusterRole", "exec-role", [_subj_sa("app")]),
        _sa("root"),
        _sa("app"),
        pod,
    ]


def test_exec_get_grants_escalation_path(tmp_path):
    # exec/attach over WebSocket is a GET, so get must reach the pod's
    # service account in path analysis just as it does in the direct check.
    for resource in ("pods/exec", "pods/attach"):
        analysis = _analyze_items(tmp_path, _exec_items("get", resource))
        paths = _paths(analysis, "prod/app")
        assert paths and paths[0].severity == "CRITICAL", resource
        assert "cluster-admin" in paths[0].message


def test_exec_get_named_pod_outside_names_does_not_path(tmp_path):
    rule = {
        "apiGroups": [""],
        "resources": ["pods/exec"],
        "verbs": ["get"],
        "resourceNames": ["lowpod"],
    }
    pod_low = {
        "kind": "Pod",
        "metadata": {"name": "lowpod", "namespace": "prod"},
        "spec": {"serviceAccountName": "app"},
    }
    pod_priv = {
        "kind": "Pod",
        "metadata": {"name": "privpod", "namespace": "prod"},
        "spec": {"serviceAccountName": "root"},
    }
    items = [
        _admin(),
        _cr("exec-role", [rule]),
        _crb("adm", "cluster-admin", [_subj_sa("root")]),
        _rb("b", "ClusterRole", "exec-role", [_subj_sa("app")]),
        _sa("root"),
        _sa("app"),
        pod_low,
        pod_priv,
    ]
    analysis = _analyze_items(tmp_path, items)
    assert _paths(analysis, "prod/app") == []


def _bind_fp_items():
    return [
        _role(
            "bind-roles",
            [
                {
                    "apiGroups": ["rbac.authorization.k8s.io"],
                    "resources": ["roles"],
                    "verbs": ["bind"],
                    "resourceNames": ["cluster-admin"],
                }
            ],
        ),
        _role(
            "rb-write",
            [
                {
                    "apiGroups": ["rbac.authorization.k8s.io"],
                    "resources": ["rolebindings"],
                    "verbs": ["create"],
                }
            ],
        ),
        _cr(
            "minter",
            [{"apiGroups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"]}],
        ),
        _rb("b1", "Role", "bind-roles", [_subj_sa("app")]),
        _rb("b2", "Role", "rb-write", [_subj_sa("app")]),
        _rb("b3", "ClusterRole", "minter", [_subj_sa("low")]),
        _sa("app"),
        _sa("low"),
    ]


def test_bind_on_roles_named_cluster_admin_gives_no_clusterrole_path(tmp_path):
    # bind is checked against the referenced role's resource: binding
    # ClusterRole/cluster-admin takes bind on clusterroles, and a roles
    # bind naming cluster-admin does not cover it.
    analysis = _analyze_items(tmp_path, _bind_fp_items())
    assert _paths(analysis, "prod/low") == []
    assert _paths(analysis, "prod/app") == []
    hits = [
        f
        for f in analysis.findings
        if f.code == "RBAC_WRITE" and f.subject == "prod/app"
    ]
    # A roles bind naming cluster-admin can still bind a Role of that
    # name beyond the holder's permissions: HIGH, with no ClusterRole claim.
    assert hits and hits[0].severity == "HIGH"
    assert "cluster-admin" not in hits[0].message
    # The direct bind+write finding itself stays: bind on roles plus
    # RoleBinding write can still bind Role objects.
    bind_hits = [
        f
        for f in analysis.findings
        if f.code == "RBAC_BIND" and f.subject == "prod/app"
    ]
    assert bind_hits and bind_hits[0].severity == "HIGH"


def _bind_fn_items(include_unrestricted):
    items = [
        _cr(
            "bind-low",
            [
                {
                    "apiGroups": ["rbac.authorization.k8s.io"],
                    "resources": ["clusterroles"],
                    "verbs": ["bind"],
                    "resourceNames": ["low-role"],
                }
            ],
        ),
        _cr(
            "crb-write-cr",
            [
                {
                    "apiGroups": ["rbac.authorization.k8s.io"],
                    "resources": ["clusterrolebindings"],
                    "verbs": ["create"],
                }
            ],
        ),
        _cr(
            "minter",
            [{"apiGroups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"]}],
        ),
        _crb("w", "crb-write-cr", [_subj_sa("app")]),
        _crb("b1", "bind-low", [_subj_sa("app")]),
        _rb("mint", "ClusterRole", "minter", [_subj_sa("low")]),
        _sa("app"),
        _sa("low"),
    ]
    if include_unrestricted:
        items.insert(
            1,
            _cr(
                "bind-all",
                [
                    {
                        "apiGroups": ["rbac.authorization.k8s.io"],
                        "resources": ["clusterroles"],
                        "verbs": ["bind"],
                    }
                ],
            ),
        )
        items.append(_crb("b2", "bind-all", [_subj_sa("app")]))
    return items


def test_second_unrestricted_bind_grant_allows_cluster_admin_path(tmp_path):
    # The named-only bind grant is bound first; the unrestricted grant
    # bound second must still count, so low reaches cluster-admin via app.
    analysis = _analyze_items(tmp_path, _bind_fn_items(True))
    paths = _paths(analysis, "prod/low")
    assert paths and paths[0].severity == "CRITICAL"
    assert "cluster-admin" in paths[0].message

    write_hits = [
        f
        for f in analysis.findings
        if f.code == "RBAC_WRITE" and f.subject == "prod/app"
    ]
    assert write_hits and write_hits[0].severity == "CRITICAL"


def test_named_only_bind_grant_gives_no_cluster_admin_claim(tmp_path):
    analysis = _analyze_items(tmp_path, _bind_fn_items(False))
    assert _paths(analysis, "prod/low") == []
    write_hits = [
        f
        for f in analysis.findings
        if f.code == "RBAC_WRITE" and f.subject == "prod/app"
    ]
    assert write_hits and write_hits[0].severity == "HIGH"
    assert "grant itself cluster-admin" not in write_hits[0].message


def _role_obj():
    return {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {"name": "reader", "namespace": "prod"},
        "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}],
    }


def test_utf16le_export_parses_like_utf8(tmp_path):
    payload = json.dumps({"kind": "RoleList", "items": [_role_obj()]})
    for encoding in ("utf-16", "utf-32"):
        path = tmp_path / f"export-{encoding}.json"
        path.write_bytes(payload.encode(encoding))
        loaded = load_inputs([str(path)])
        assert loaded.findings == [], encoding
        assert ("prod", "reader") in loaded.roles, encoding

    # Big-endian UTF-16 with an explicit BOM, as some Windows tools write.
    path = tmp_path / "export-utf16be.json"
    path.write_bytes(b"\xfe\xff" + payload.encode("utf-16-be"))
    loaded = load_inputs([str(path)])
    assert loaded.findings == []
    assert ("prod", "reader") in loaded.roles


def _ns_write_items(bind_rule):
    items = [
        _role(
            "rb-write",
            [
                {
                    "apiGroups": ["rbac.authorization.k8s.io"],
                    "resources": ["rolebindings"],
                    "verbs": ["create"],
                }
            ],
        ),
        _rb("b2", "Role", "rb-write", [_subj_sa("app")]),
        _sa("app"),
    ]
    if bind_rule is not None:
        # A clusterroles bind reaches a namespace through a ClusterRole
        # bound by a RoleBinding, not through a Role. The resolver drops
        # an explicit clusterroles resource from a namespace grant, so
        # the "*" form (kept as-is) is the reachable shape here.
        if bind_rule["resources"] in (["clusterroles"], ["*"]):
            items.insert(0, _cr("bind-role", [bind_rule]))
            items.append(_rb("b1", "ClusterRole", "bind-role", [_subj_sa("app")]))
        else:
            items.insert(0, _role("bind-role", [bind_rule]))
            items.append(_rb("b1", "Role", "bind-role", [_subj_sa("app")]))
    return items


def _bind_rule(resource, names=None):
    rule = {
        "apiGroups": ["rbac.authorization.k8s.io"],
        "resources": [resource],
        "verbs": ["bind"],
    }
    if names is not None:
        rule["resourceNames"] = names
    return rule


def _rbac_write_hit(analysis, subject="prod/app"):
    hits = [
        f
        for f in analysis.findings
        if f.code == "RBAC_WRITE" and f.subject == subject
    ]
    assert hits, f"expected RBAC_WRITE for {subject}"
    return hits[0]


def test_namespace_bind_roles_unrestricted_is_high_without_clusterrole_claim(tmp_path):
    analysis = _analyze_items(tmp_path, _ns_write_items(_bind_rule("roles")))
    hit = _rbac_write_hit(analysis)
    assert hit.severity == "HIGH"
    assert "bind on Roles" in hit.message
    assert "any Role in namespace prod" in hit.message
    assert "beyond the permissions it already holds" in hit.message
    assert "cluster-admin" not in hit.message
    assert "ClusterRole" not in hit.message


def test_namespace_bind_cluster_admin_is_high_with_clusterrole_claim(tmp_path):
    analysis = _analyze_items(
        tmp_path, _ns_write_items(_bind_rule("*", ["cluster-admin"]))
    )
    hit = _rbac_write_hit(analysis)
    assert hit.severity == "HIGH"
    assert "ClusterRole" in hit.message
    assert "cluster-admin" in hit.message


def test_namespace_bind_named_other_is_high_and_no_bind_is_medium(tmp_path):
    analysis = _analyze_items(tmp_path, _ns_write_items(_bind_rule("*", ["low-role"])))
    hit = _rbac_write_hit(analysis)
    assert hit.severity == "HIGH"
    assert "named roles" in hit.message
    assert "cluster-admin" not in hit.message

    analysis = _analyze_items(tmp_path, _ns_write_items(None))
    hit = _rbac_write_hit(analysis)
    assert hit.severity == "MEDIUM"
    assert "cluster-admin" not in hit.message


def _cluster_write_items(write_resource, bind_rule):
    items = [
        _cr(
            "writer",
            [
                {
                    "apiGroups": ["rbac.authorization.k8s.io"],
                    "resources": [write_resource],
                    "verbs": ["create"],
                }
            ],
        ),
        _crb("w", "writer", [_subj_sa("app")]),
        _sa("app"),
    ]
    if bind_rule is not None:
        items.insert(0, _cr("bind-role", [bind_rule]))
        items.append(_crb("b1", "bind-role", [_subj_sa("app")]))
    return items


def test_cluster_binding_write_critical_only_with_bind_cluster_admin(tmp_path):
    # ClusterRoleBinding write plus a roles-only bind stays HIGH.
    analysis = _analyze_items(
        tmp_path, _cluster_write_items("clusterrolebindings", _bind_rule("roles"))
    )
    hit = _rbac_write_hit(analysis)
    assert hit.severity == "HIGH"
    assert "grant itself cluster-admin" not in hit.message

    # Naming cluster-admin on clusterroles is enough for CRITICAL.
    analysis = _analyze_items(
        tmp_path,
        _cluster_write_items(
            "clusterrolebindings", _bind_rule("clusterroles", ["cluster-admin"])
        ),
    )
    hit = _rbac_write_hit(analysis)
    assert hit.severity == "CRITICAL"


def test_cluster_rolebinding_write_critical_only_with_bind_cluster_admin(tmp_path):
    analysis = _analyze_items(
        tmp_path, _cluster_write_items("rolebindings", _bind_rule("roles"))
    )
    hit = _rbac_write_hit(analysis)
    assert hit.severity == "HIGH"
    assert "bind cluster-admin's rules to itself in each one" not in hit.message

    analysis = _analyze_items(
        tmp_path,
        _cluster_write_items("rolebindings", _bind_rule("clusterroles")),
    )
    hit = _rbac_write_hit(analysis)
    assert hit.severity == "CRITICAL"


def test_utf16_export_inside_directory_and_zip(tmp_path):
    payload = json.dumps({"kind": "RoleList", "items": [_role_obj()]})
    folder = tmp_path / "exports"
    folder.mkdir()
    (folder / "roles.json").write_bytes(payload.encode("utf-16"))
    loaded = load_inputs([str(folder)])
    assert ("prod", "reader") in loaded.roles

    archive = tmp_path / "exports.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("roles.json", payload.encode("utf-16"))
    loaded = load_inputs([str(archive)])
    assert ("prod", "reader") in loaded.roles
