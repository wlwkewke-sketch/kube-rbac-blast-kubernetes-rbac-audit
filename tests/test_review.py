"""Regression tests from an independent review of the first implementation."""

import json
import zipfile
from pathlib import Path

import pytest

import kube_rbac_blast.loader as loader_module
from kube_rbac_blast.analysis import analyze, can_i
from kube_rbac_blast.cli import main
from kube_rbac_blast.loader import InputError, load_inputs
from kube_rbac_blast.resolver import resolve

FIXTURES = Path(__file__).parent / "fixtures"
EXAMPLE = str(FIXTURES / "example" / "bundle.json")


def _write_items(tmp_path, items):
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps({"kind": "List", "items": items}), encoding="utf-8")
    return path


def _analyze_items(tmp_path, items):
    path = _write_items(tmp_path, items)
    loaded = load_inputs([str(path)])
    resolution = resolve(loaded)
    return loaded, resolution, analyze(loaded, resolution)


def _cr(name, rules):
    return {"kind": "ClusterRole", "metadata": {"name": name}, "rules": rules}


def _sa(name, namespace, **extra):
    item = {"kind": "ServiceAccount", "metadata": {"name": name, "namespace": namespace}}
    item.update(extra)
    return item


def _crb(name, role_name, subjects):
    return {
        "kind": "ClusterRoleBinding",
        "metadata": {"name": name},
        "roleRef": {"kind": "ClusterRole", "name": role_name},
        "subjects": subjects,
    }


def _rb(name, namespace, ref_kind, ref_name, subjects):
    return {
        "kind": "RoleBinding",
        "metadata": {"name": name, "namespace": namespace},
        "roleRef": {"kind": ref_kind, "name": ref_name},
        "subjects": subjects,
    }


def _subj_sa(name, namespace):
    return {"kind": "ServiceAccount", "name": name, "namespace": namespace}


def _admin_role():
    return _cr("cluster-admin", [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}])


def test_impersonate_unrestricted_grant_not_downgraded_by_named_grant(tmp_path):
    _l, _r, analysis = _analyze_items(
        tmp_path,
        [
            _cr("r1", [{"apiGroups": [""], "resources": ["users"], "verbs": ["impersonate"]}]),
            _cr(
                "r2",
                [
                    {
                        "apiGroups": [""],
                        "resources": ["groups"],
                        "verbs": ["impersonate"],
                        "resourceNames": ["devs"],
                    }
                ],
            ),
            _crb("b1", "r1", [_subj_sa("app", "prod")]),
            _crb("b2", "r2", [_subj_sa("app", "prod")]),
            _sa("app", "prod"),
        ],
    )
    hits = [f for f in analysis.findings if f.code == "IMPERSONATE"]
    assert len(hits) == 1
    assert hits[0].severity == "CRITICAL"
    assert "can impersonate any user cluster-wide" in hits[0].message


def test_cluster_admin_suppresses_namespace_capability_findings(tmp_path):
    _l, _r, analysis = _analyze_items(
        tmp_path,
        [
            _admin_role(),
            _cr("sr", [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list"]}]),
            _crb("adm", "cluster-admin", [_subj_sa("root", "prod")]),
            _rb("b", "prod", "ClusterRole", "sr", [_subj_sa("root", "prod")]),
            _sa("root", "prod"),
        ],
    )
    codes = [f.code for f in analysis.findings if f.subject == "prod/root"]
    assert codes == ["CLUSTER_ADMIN_EQUIVALENT"]


def test_rbac_escalate_and_bind_both_reported(tmp_path):
    rbac = "rbac.authorization.k8s.io"
    _l, _r, analysis = _analyze_items(
        tmp_path,
        [
            _cr(
                "r",
                [
                    {
                        "apiGroups": [rbac],
                        "resources": ["clusterroles"],
                        "verbs": ["escalate", "bind", "create"],
                    },
                    {
                        "apiGroups": [rbac],
                        "resources": ["clusterrolebindings"],
                        "verbs": ["create"],
                    },
                ],
            ),
            _crb("b", "r", [_subj_sa("app", "prod")]),
            _sa("app", "prod"),
        ],
    )
    by_code = {f.code: f.severity for f in analysis.findings}
    assert by_code["RBAC_ESCALATE"] == "CRITICAL"
    assert by_code["RBAC_BIND"] == "CRITICAL"


def test_token_create_edge_requires_core_group(tmp_path):
    _l, _r, analysis = _analyze_items(
        tmp_path,
        [
            _admin_role(),
            _cr(
                "tok",
                [
                    {
                        "apiGroups": ["apps"],
                        "resources": ["serviceaccounts/token"],
                        "verbs": ["create"],
                    }
                ],
            ),
            _crb("adm", "cluster-admin", [_subj_sa("root", "prod")]),
            _crb("b", "tok", [_subj_sa("app", "prod")]),
            _sa("root", "prod"),
            _sa("app", "prod"),
        ],
    )
    assert not [f for f in analysis.findings if f.subject == "prod/app"]


def test_token_create_resource_names_limit_reach(tmp_path):
    # The serviceaccount name is in the TokenRequest URL, so it is
    # known at authorization time and resourceNames does restrict
    # which accounts tokens can be minted for, unlike collection
    # create. Naming only the minter's own account gives no reach to
    # the privileged account.
    _l, _r, analysis = _analyze_items(
        tmp_path,
        [
            _admin_role(),
            _cr(
                "tok",
                [
                    {
                        "apiGroups": [""],
                        "resources": ["serviceaccounts/token"],
                        "verbs": ["create"],
                        "resourceNames": ["app"],
                    }
                ],
            ),
            _crb("adm", "cluster-admin", [_subj_sa("root", "prod")]),
            _rb("b", "prod", "ClusterRole", "tok", [_subj_sa("app", "prod")]),
            _sa("root", "prod"),
            _sa("app", "prod"),
        ],
    )
    paths = [
        f
        for f in analysis.findings
        if f.code == "ESCALATION_PATH" and f.subject == "prod/app"
    ]
    assert paths == []


def test_duplicate_binding_and_subject_objects_deduped(tmp_path):
    binding = _crb("b", "r", [_subj_sa("app", "prod"), _subj_sa("app", "prod")])
    loaded, resolution, _a = _analyze_items(
        tmp_path,
        [
            _cr("r", [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}]),
            binding,
            dict(binding),
            _sa("app", "prod"),
        ],
    )
    assert len(loaded.bindings) == 1
    assert len(resolution.grants) == 1


def test_can_i_matches_deduped_via_group_expansion(tmp_path):
    _l, resolution, _a = _analyze_items(
        tmp_path,
        [
            _cr("r", [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["list"]}]),
            _crb("b", "r", [{"kind": "Group", "name": "system:authenticated"}]),
            _sa("app", "prod"),
        ],
    )
    allowed, matches = can_i(
        resolution, "serviceaccount:prod/app", "list", "secrets", cluster=True
    )
    assert allowed is True
    assert len(matches) == 1


def test_aggregated_member_role_not_flagged_unbound(tmp_path):
    member = {
        "kind": "ClusterRole",
        "metadata": {"name": "member", "labels": {"agg": "true"}},
        "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list"]}],
    }
    agg = {
        "kind": "ClusterRole",
        "metadata": {"name": "agg"},
        "aggregationRule": {"clusterRoleSelectors": [{"matchLabels": {"agg": "true"}}]},
        "rules": [],
    }
    _l, _r, analysis = _analyze_items(
        tmp_path,
        [member, agg, _crb("b", "agg", [_subj_sa("app", "prod")]), _sa("app", "prod")],
    )
    assert not [
        f for f in analysis.findings if f.code == "DANGEROUS_ROLE_UNBOUND"
    ]
    assert any(
        f.code == "SECRETS_READ" and f.subject == "prod/app" for f in analysis.findings
    )


def test_ineffective_resource_names_lists_all_rules(tmp_path):
    role = {
        "kind": "Role",
        "metadata": {"name": "r", "namespace": "prod"},
        "rules": [
            {
                "apiGroups": [""],
                "resources": ["secrets"],
                "verbs": ["list"],
                "resourceNames": ["x"],
            },
            {
                "apiGroups": [""],
                "resources": ["configmaps"],
                "verbs": ["watch"],
                "resourceNames": ["y"],
            },
        ],
    }
    _l, _r, analysis = _analyze_items(tmp_path, [role, _sa("app", "prod")])
    hits = [f for f in analysis.findings if f.code == "INEFFECTIVE_RESOURCE_NAMES"]
    assert len(hits) == 1
    assert len(hits[0].evidence) == 2


def test_rolebinding_cannot_grant_new_cluster_scoped_resources(tmp_path):
    rules = [
        {"apiGroups": ["storage.k8s.io"], "resources": ["volumeattachments"], "verbs": ["get"]},
        {
            "apiGroups": ["admissionregistration.k8s.io"],
            "resources": ["validatingadmissionpolicies"],
            "verbs": ["get"],
        },
        {"apiGroups": [""], "resources": ["componentstatuses"], "verbs": ["get"]},
    ]
    queries = [
        ("volumeattachments", "storage.k8s.io"),
        ("validatingadmissionpolicies", "admissionregistration.k8s.io"),
        ("componentstatuses", ""),
    ]
    _l, resolution, _a = _analyze_items(
        tmp_path,
        [
            _cr("r", rules),
            _rb("b", "prod", "ClusterRole", "r", [_subj_sa("app", "prod")]),
            _sa("app", "prod"),
        ],
    )
    for resource, group in queries:
        allowed, _m = can_i(
            resolution,
            "serviceaccount:prod/app",
            "get",
            resource,
            api_group=group,
            namespace="prod",
        )
        assert allowed is False, resource

    _l, resolution, _a = _analyze_items(
        tmp_path,
        [
            _cr("r", rules),
            _crb("b", "r", [_subj_sa("app", "prod")]),
            _sa("app", "prod"),
        ],
    )
    for resource, group in queries:
        allowed, _m = can_i(
            resolution,
            "serviceaccount:prod/app",
            "get",
            resource,
            api_group=group,
            cluster=True,
        )
        assert allowed is True, resource


def test_corrupt_zip_payload_is_input_error(tmp_path):
    payload = json.dumps(
        {
            "kind": "RoleList",
            "items": [
                {
                    "kind": "Role",
                    "metadata": {"name": "r", "namespace": "p"},
                    "rules": [
                        {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}
                    ],
                }
            ],
        }
    ) * 50
    archive = tmp_path / "corrupt.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("roles.json", payload)
    raw = bytearray(archive.read_bytes())
    name_len = int.from_bytes(raw[26:28], "little")
    extra_len = int.from_bytes(raw[28:30], "little")
    start = 30 + name_len + extra_len
    for index in range(start + 5, start + 13):
        raw[index] ^= 0xFF
    archive.write_bytes(bytes(raw))
    with pytest.raises(InputError):
        load_inputs([str(archive)])


def test_unauthenticated_group_has_single_binding_finding(tmp_path):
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
    assert not [f for f in analysis.findings if f.subject == "group:system:unauthenticated"]


def test_namespace_admin_path_to_cluster_admin(tmp_path):
    _l, _r, analysis = _analyze_items(
        tmp_path,
        [
            _admin_role(),
            _crb("adm", "cluster-admin", [_subj_sa("root", "prod")]),
            _rb("b", "prod", "ClusterRole", "cluster-admin", [_subj_sa("local", "prod")]),
            _sa("root", "prod"),
            _sa("local", "prod"),
        ],
    )
    paths = [
        f
        for f in analysis.findings
        if f.code == "ESCALATION_PATH" and f.subject == "prod/local"
    ]
    assert paths and paths[0].severity == "CRITICAL"
    assert "cluster-admin" in paths[0].message


def test_best_path_prefers_cluster_admin_over_namespace_admin(tmp_path):
    _l, _r, analysis = _analyze_items(
        tmp_path,
        [
            _admin_role(),
            _cr(
                "tok",
                [
                    {
                        "apiGroups": [""],
                        "resources": ["serviceaccounts/token"],
                        "verbs": ["create"],
                    }
                ],
            ),
            _crb("adm", "cluster-admin", [_subj_sa("root", "prod")]),
            _rb("localadm", "prod", "ClusterRole", "cluster-admin", [_subj_sa("local", "prod")]),
            _rb("b", "prod", "ClusterRole", "tok", [_subj_sa("app", "prod")]),
            _sa("root", "prod"),
            _sa("local", "prod"),
            _sa("app", "prod"),
        ],
    )
    paths = [
        f
        for f in analysis.findings
        if f.code == "ESCALATION_PATH" and f.subject == "prod/app"
    ]
    assert paths and paths[0].severity == "CRITICAL"
    assert "can reach cluster-admin" in paths[0].message


def test_service_account_automount_false_lowers_pod_finding(tmp_path):
    root_sa = _sa("root", "prod", automountServiceAccountToken=False)
    pod = {
        "kind": "Pod",
        "metadata": {"name": "web", "namespace": "prod"},
        "spec": {"serviceAccountName": "root"},
    }
    exec_role = _cr(
        "exec",
        [{"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["create"]}],
    )
    _l, _r, analysis = _analyze_items(
        tmp_path,
        [
            _admin_role(),
            exec_role,
            _crb("adm", "cluster-admin", [_subj_sa("root", "prod")]),
            _crb("execb", "exec", [_subj_sa("app", "prod")]),
            root_sa,
            _sa("app", "prod"),
            pod,
        ],
    )
    hits = [f for f in analysis.findings if f.code == "POD_WITH_PRIVILEGED_SA"]
    assert len(hits) == 1
    assert hits[0].severity == "HIGH"
    assert "false on its ServiceAccount" in hits[0].message
    # The Pod carries no token, so exec into it is not a path to prod/root.
    assert not [
        f
        for f in analysis.findings
        if f.code == "ESCALATION_PATH" and f.subject == "prod/app"
    ]


def test_yaml_alias_references_do_not_expand(tmp_path):
    lines = [
        "apiVersion: v1",
        "kind: Pod",
        "metadata:",
        "  name: p",
        "  namespace: prod",
        "  annotations:",
        "    a0: &a0 ['x']",
    ]
    for level in range(1, 31):
        lines.append(f"    a{level}: &a{level} [*a{level - 1}, *a{level - 1}]")
    lines.append("spec:")
    lines.append("  serviceAccountName: app")
    path = tmp_path / "pod.yaml"
    path.write_text("\n".join(lines), encoding="utf-8")
    loaded = load_inputs([str(path)])
    assert [pod.name for pod in loaded.pods] == ["p"]


def test_document_step_limit_is_one_parse_error(tmp_path, monkeypatch):
    monkeypatch.setattr(loader_module, "MAX_DOCUMENT_STEPS", 5)
    items = [_sa(f"sa{i}", "prod") for i in range(20)]
    loaded = load_inputs([str(_write_items(tmp_path, items))])
    assert [f.code for f in loaded.findings].count("PARSE_ERROR") == 1


def test_non_string_label_values_do_not_match_selectors(tmp_path):
    member = {
        "kind": "ClusterRole",
        "metadata": {"name": "member", "labels": {"n": 123}},
        "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}],
    }
    agg = {
        "kind": "ClusterRole",
        "metadata": {"name": "agg"},
        "aggregationRule": {"clusterRoleSelectors": [{"matchLabels": {"n": "123"}}]},
        "rules": [],
    }
    _l, resolution, _a = _analyze_items(
        tmp_path,
        [member, agg, _crb("b", "agg", [_subj_sa("app", "prod")]), _sa("app", "prod")],
    )
    allowed, _m = can_i(
        resolution, "serviceaccount:prod/app", "get", "secrets", cluster=True
    )
    assert allowed is False


def test_can_i_options_without_query_are_usage_errors(capsys):
    assert main([EXAMPLE, "--namespace", "prod"]) == 2
    assert "can-i" in capsys.readouterr().err
    code = main(
        [
            EXAMPLE,
            "--sa",
            "prod/giant",
            "--principal",
            "prod/giant",
            "--verb",
            "get",
            "--resource",
            "secrets",
            "--cluster",
        ]
    )
    assert code == 2
    assert "cannot be combined" in capsys.readouterr().err


def test_deep_dive_pod_only_service_account(capsys, tmp_path):
    pod = {
        "kind": "Pod",
        "metadata": {"name": "web", "namespace": "prod"},
        "spec": {"serviceAccountName": "ghost-sa"},
    }
    path = _write_items(tmp_path, [pod, _sa("other", "prod")])
    code = main([str(path), "--sa", "prod/ghost-sa"])
    captured = capsys.readouterr()
    assert code == 0
    assert "PRINCIPAL prod/ghost-sa" in captured.out
