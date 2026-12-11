"""Regression tests for review fixes: built-in groups, cluster-scoped
primitives, resourceNames semantics, union-based escalate/bind, and
malformed-input hardening."""

import json
import zipfile

import pytest

from kube_rbac_blast.analysis import analyze, can_i
from kube_rbac_blast.loader import InputError, load_inputs
from kube_rbac_blast.resolver import resolve


def _analyze_items(tmp_path, items):
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps({"kind": "List", "items": items}), encoding="utf-8")
    loaded = load_inputs([str(path)])
    resolution = resolve(loaded)
    return loaded, resolution, analyze(loaded, resolution)


def _cr(name, rules):
    return {"kind": "ClusterRole", "metadata": {"name": name}, "rules": rules}


def _sa(name, namespace):
    return {"kind": "ServiceAccount", "metadata": {"name": name, "namespace": namespace}}


def _crb(name, role_name, subjects):
    return {
        "kind": "ClusterRoleBinding",
        "metadata": {"name": name},
        "roleRef": {"kind": "ClusterRole", "name": role_name},
        "subjects": subjects,
    }


def _subj_sa(name, namespace):
    return {"kind": "ServiceAccount", "name": name, "namespace": namespace}


def _codes(analysis):
    return {(f.code, f.severity) for f in analysis.findings}


def test_unauthenticated_secrets_binding_is_top_finding(tmp_path):
    _l, _r, analysis = _analyze_items(
        tmp_path,
        [
            _cr("r", [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list"]}]),
            _crb("b", "r", [{"kind": "Group", "name": "system:unauthenticated"}]),
            _sa("app", "prod"),
        ],
    )
    hits = [f for f in analysis.findings if f.code == "UNAUTHENTICATED_GRANT"]
    assert len(hits) == 1
    assert hits[0].severity == "CRITICAL"
    assert hits[0].subject == "ClusterRoleBinding/b"
    assert "without credentials" in hits[0].message


def test_authenticated_read_only_binding_is_high(tmp_path):
    _l, _r, analysis = _analyze_items(
        tmp_path,
        [
            _cr("r", [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}]),
            _crb("b", "r", [{"kind": "Group", "name": "system:authenticated"}]),
            _sa("app", "prod"),
        ],
    )
    hits = [f for f in analysis.findings if f.code == "AUTHENTICATED_GRANT"]
    assert len(hits) == 1
    assert hits[0].severity == "HIGH"


def test_nonresource_only_authenticated_binding_is_not_a_finding(tmp_path):
    _l, _r, analysis = _analyze_items(
        tmp_path,
        [
            _cr(
                "r",
                [
                    {
                        "apiGroups": [""],
                        "resources": [],
                        "verbs": ["get"],
                        "nonResourceURLs": ["/healthz"],
                    }
                ],
            ),
            _crb("b", "r", [{"kind": "Group", "name": "system:authenticated"}]),
            _sa("app", "prod"),
        ],
    )
    assert "AUTHENTICATED_GRANT" not in {f.code for f in analysis.findings}


def test_masters_group_binding_flags_bypass_for_trivial_role(tmp_path):
    _l, _r, analysis = _analyze_items(
        tmp_path,
        [
            _cr("r", [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}]),
            _crb("b", "r", [{"kind": "Group", "name": "system:masters"}]),
        ],
    )
    hits = [f for f in analysis.findings if f.code == "MASTERS_GROUP_BYPASS"]
    assert len(hits) == 1
    assert hits[0].severity == "CRITICAL"
    # No duplicate per-principal capability finding for the group itself.
    assert not [f for f in analysis.findings if f.subject == "group:system:masters"]


def test_impersonate_masters_group_is_critical(tmp_path):
    _l, _r, analysis = _analyze_items(
        tmp_path,
        [
            _cr(
                "r",
                [
                    {
                        "apiGroups": [""],
                        "resources": ["groups"],
                        "verbs": ["impersonate"],
                        "resourceNames": ["system:masters"],
                    }
                ],
            ),
            _crb("b", "r", [_subj_sa("app", "prod")]),
            _sa("app", "prod"),
        ],
    )
    hits = [f for f in analysis.findings if f.code == "IMPERSONATE"]
    assert hits and hits[0].severity == "CRITICAL"
    assert "system:masters" in hits[0].message


def test_cluster_primitives_flagged_cluster_wide(tmp_path):
    _l, _r, analysis = _analyze_items(
        tmp_path,
        [
            _cr(
                "r",
                [
                    {"apiGroups": [""], "resources": ["nodes/proxy"], "verbs": ["get"]},
                    {
                        "apiGroups": ["admissionregistration.k8s.io"],
                        "resources": ["validatingwebhookconfigurations"],
                        "verbs": ["update"],
                    },
                    {
                        "apiGroups": ["certificates.k8s.io"],
                        "resources": ["certificatesigningrequests/approval"],
                        "verbs": ["update"],
                    },
                    {
                        "apiGroups": ["certificates.k8s.io"],
                        "resources": ["signers"],
                        "verbs": ["approve"],
                    },
                ],
            ),
            _crb("b", "r", [_subj_sa("app", "prod")]),
            _sa("app", "prod"),
        ],
    )
    codes = _codes(analysis)
    assert ("NODES_PROXY", "CRITICAL") in codes
    assert ("WEBHOOK_WRITE", "CRITICAL") in codes
    assert ("CSR_APPROVAL", "CRITICAL") in codes


def test_csr_create_without_approval_is_medium(tmp_path):
    _l, _r, analysis = _analyze_items(
        tmp_path,
        [
            _cr(
                "r",
                [
                    {
                        "apiGroups": ["certificates.k8s.io"],
                        "resources": ["certificatesigningrequests"],
                        "verbs": ["create"],
                    }
                ],
            ),
            _crb("b", "r", [_subj_sa("app", "prod")]),
            _sa("app", "prod"),
        ],
    )
    assert ("CSR_CREATE", "MEDIUM") in _codes(analysis)
    assert "CSR_APPROVAL" not in {f.code for f in analysis.findings}


def test_rolebinding_cannot_grant_cluster_scoped_via_wildcard_or_explicit(tmp_path):
    items = [
        _cr("cluster-admin", [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]),
        {
            "kind": "RoleBinding",
            "metadata": {"name": "b", "namespace": "prod"},
            "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
            "subjects": [_subj_sa("rootish", "prod")],
        },
        _sa("rootish", "prod"),
    ]
    _l, resolution, _a = _analyze_items(tmp_path, items)
    principal = "serviceaccount:prod/rootish"
    assert can_i(resolution, principal, "get", "namespaces", namespace="prod")[0] is False
    assert can_i(resolution, principal, "get", "nodes/proxy", namespace="prod")[0] is False
    assert can_i(resolution, principal, "get", "secrets", namespace="prod")[0] is True

    items[0] = _cr("nr", [{"apiGroups": [""], "resources": ["nodes/proxy"], "verbs": ["get"]}])
    items[1] = {
        "kind": "RoleBinding",
        "metadata": {"name": "b", "namespace": "prod"},
        "roleRef": {"kind": "ClusterRole", "name": "nr"},
        "subjects": [_subj_sa("rootish", "prod")],
    }
    _l, resolution, _a = _analyze_items(tmp_path, items)
    assert can_i(resolution, principal, "get", "nodes/proxy", namespace="prod")[0] is False


def test_star_verbs_named_rule_does_not_cover_unnamed_get(tmp_path):
    _l, resolution, _a = _analyze_items(
        tmp_path,
        [
            _cr(
                "r",
                [
                    {
                        "apiGroups": [""],
                        "resources": ["secrets"],
                        "verbs": ["*"],
                        "resourceNames": ["app-token"],
                    }
                ],
            ),
            _crb("b", "r", [_subj_sa("app", "prod")]),
            _sa("app", "prod"),
        ],
    )
    principal = "serviceaccount:prod/app"
    assert can_i(resolution, principal, "get", "secrets", cluster=True)[0] is False
    assert can_i(resolution, principal, "get", "secrets", cluster=True, name="app-token")[0] is True
    assert can_i(resolution, principal, "get", "secrets", cluster=True, name="other")[0] is False
    # list/create ignore resourceNames, as documented.
    assert can_i(resolution, principal, "list", "secrets", cluster=True)[0] is True
    assert can_i(resolution, principal, "create", "secrets", cluster=True)[0] is True


def test_pod_create_resource_names_does_not_block_sa_path(tmp_path):
    _l, _r, analysis = _analyze_items(
        tmp_path,
        [
            _cr("cluster-admin", [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]),
            _cr(
                "podder",
                [
                    {
                        "apiGroups": [""],
                        "resources": ["pods"],
                        "verbs": ["create"],
                        "resourceNames": ["mypod"],
                    }
                ],
            ),
            _crb("adm", "cluster-admin", [_subj_sa("ci-runner", "prod")]),
            _crb("podb", "podder", [_subj_sa("deployer", "prod")]),
            _sa("ci-runner", "prod"),
            _sa("deployer", "prod"),
        ],
    )
    paths = [
        f
        for f in analysis.findings
        if f.code == "ESCALATION_PATH" and f.subject == "prod/deployer"
    ]
    assert paths and paths[0].severity == "CRITICAL"


def test_create_clusterroles_only_is_high_without_admin_path(tmp_path):
    _l, _r, analysis = _analyze_items(
        tmp_path,
        [
            _cr(
                "r",
                [
                    {
                        "apiGroups": ["rbac.authorization.k8s.io"],
                        "resources": ["clusterroles"],
                        "verbs": ["create"],
                    }
                ],
            ),
            _crb("b", "r", [_subj_sa("app", "prod")]),
            _sa("app", "prod"),
        ],
    )
    hits = [f for f in analysis.findings if f.code == "RBAC_WRITE"]
    assert hits and hits[0].severity == "HIGH"
    assert "does not attach" in hits[0].message
    assert not [f for f in analysis.findings if f.code == "ESCALATION_PATH"]


def test_escalate_or_bind_alone_are_inert(tmp_path):
    for verb in ("escalate", "bind"):
        _l, _r, analysis = _analyze_items(
            tmp_path,
            [
                _cr(
                    "r",
                    [
                        {
                            "apiGroups": ["rbac.authorization.k8s.io"],
                            "resources": ["clusterroles"],
                            "verbs": [verb],
                        }
                    ],
                ),
                _crb("b", "r", [_subj_sa("app", "prod")]),
                _sa("app", "prod"),
            ],
        )
        assert analysis.findings == [], verb


def test_patch_roles_only_namespace_is_medium(tmp_path):
    _l, _r, analysis = _analyze_items(
        tmp_path,
        [
            {
                "kind": "Role",
                "metadata": {"name": "r", "namespace": "prod"},
                "rules": [
                    {
                        "apiGroups": ["rbac.authorization.k8s.io"],
                        "resources": ["roles"],
                        "verbs": ["update", "patch"],
                    }
                ],
            },
            {
                "kind": "RoleBinding",
                "metadata": {"name": "b", "namespace": "prod"},
                "roleRef": {"kind": "Role", "name": "r"},
                "subjects": [_subj_sa("app", "prod")],
            },
            _sa("app", "prod"),
        ],
    )
    hits = [f for f in analysis.findings if f.code == "RBAC_WRITE"]
    assert hits and hits[0].severity == "MEDIUM"


def test_exec_and_portforward_same_rule_both_flagged(tmp_path):
    _l, _r, analysis = _analyze_items(
        tmp_path,
        [
            _cr(
                "r",
                [
                    {
                        "apiGroups": [""],
                        "resources": ["pods/exec", "pods/portforward"],
                        # exec is create; port-forward is get.
                        "verbs": ["create", "get"],
                    }
                ],
            ),
            _crb("b", "r", [_subj_sa("app", "prod")]),
            _sa("app", "prod"),
        ],
    )
    codes = {f.code for f in analysis.findings}
    assert "PODS_EXEC_ATTACH" in codes
    assert "PODS_PORTFORWARD" in codes


def test_impersonate_sa_namespace_slash_name_form(tmp_path):
    _l, _r, analysis = _analyze_items(
        tmp_path,
        [
            _cr("cluster-admin", [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]),
            _cr(
                "imp",
                [
                    {
                        "apiGroups": [""],
                        "resources": ["serviceaccounts"],
                        "verbs": ["impersonate"],
                        "resourceNames": ["prod/ci-runner"],
                    }
                ],
            ),
            _crb("adm", "cluster-admin", [_subj_sa("ci-runner", "prod")]),
            _crb("b", "imp", [_subj_sa("app", "prod")]),
            _sa("ci-runner", "prod"),
            _sa("app", "prod"),
        ],
    )
    paths = [
        f
        for f in analysis.findings
        if f.code == "ESCALATION_PATH" and f.subject == "prod/app"
    ]
    assert paths and paths[0].severity == "CRITICAL"


def test_can_i_unknown_principals_via_builtin_groups(tmp_path):
    _l, resolution, _a = _analyze_items(
        tmp_path,
        [
            _cr("r", [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["list"]}]),
            _crb("b", "r", [{"kind": "Group", "name": "system:authenticated"}]),
            _sa("app", "prod"),
        ],
    )
    ghost_sa = can_i(
        resolution, "serviceaccount:prod/ghost", "list", "secrets", cluster=True
    )[0]
    assert ghost_sa is True
    assert can_i(
        resolution, "user:mallory", "list", "secrets", cluster=True
    )[0] is True
    auth_group = can_i(
        resolution, "group:system:authenticated", "list", "secrets", cluster=True
    )[0]
    assert auth_group is True
    # An authenticated SA is not unauthenticated: no match via that group.
    known_sa = can_i(
        resolution, "serviceaccount:prod/app", "list", "secrets", cluster=True
    )[0]
    assert known_sa is True


def test_can_i_unknown_sa_via_serviceaccounts_namespace_group(tmp_path):
    _l, resolution, _a = _analyze_items(
        tmp_path,
        [
            _cr("r", [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["list"]}]),
            _crb("b", "r", [{"kind": "Group", "name": "system:serviceaccounts:staging"}]),
            _sa("app", "staging"),
        ],
    )
    staging_ghost = can_i(
        resolution, "serviceaccount:staging/ghost", "list", "secrets", cluster=True
    )[0]
    assert staging_ghost is True
    prod_ghost = can_i(
        resolution, "serviceaccount:prod/ghost", "list", "secrets", cluster=True
    )[0]
    assert prod_ghost is False


def test_deep_nesting_is_one_parse_error_not_traceback(tmp_path):
    path = tmp_path / "deep.json"
    path.write_text("[" * 20000, encoding="utf-8")
    loaded = load_inputs([str(path)])
    assert loaded.objects_seen == 0
    assert [f.code for f in loaded.findings] == ["PARSE_ERROR"]


def test_scalar_list_entries_dedupe_to_one_finding(tmp_path):
    path = tmp_path / "scalars.json"
    path.write_text(json.dumps([1, 2, "three", None]), encoding="utf-8")
    loaded = load_inputs([str(path)])
    assert [f.code for f in loaded.findings] == ["MALFORMED_OBJECT"]


def test_duplicate_service_account_objects_deduped(tmp_path):
    path = tmp_path / "dup.json"
    path.write_text(
        json.dumps(
            [
                {"kind": "ServiceAccount", "metadata": {"name": "a", "namespace": "p"}},
                {"kind": "ServiceAccount", "metadata": {"name": "a", "namespace": "p"}},
            ]
        ),
        encoding="utf-8",
    )
    loaded = load_inputs([str(path)])
    assert len(loaded.service_accounts) == 1


def test_sa_subject_with_slash_in_name_skipped(tmp_path):
    _l, resolution, _a = _analyze_items(
        tmp_path,
        [
            _cr("r", [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}]),
            _crb("b", "r", [_subj_sa("bad/name", "prod")]),
            _sa("app", "prod"),
        ],
    )
    assert resolution.grants == []
    assert any(f.code == "MALFORMED_OBJECT" for f in _l.findings)


def test_oversized_input_refused(tmp_path, monkeypatch):
    import kube_rbac_blast.loader as loader_module

    monkeypatch.setattr(loader_module, "MAX_INPUT_BYTES", 10)
    path = tmp_path / "big.json"
    sa_doc = {"kind": "ServiceAccount", "metadata": {"name": "a", "namespace": "p"}}
    path.write_text(json.dumps(sa_doc), encoding="utf-8")
    with pytest.raises(InputError):
        load_inputs([str(path)])

    archive = tmp_path / "big.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("roles.json", json.dumps(sa_doc))
    with pytest.raises(InputError):
        load_inputs([str(archive)])
