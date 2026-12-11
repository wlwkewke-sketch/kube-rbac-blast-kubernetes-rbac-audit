"""Resolver tests: real RBAC scoping semantics."""

import json
from pathlib import Path

from kube_rbac_blast.analysis import can_i, parse_principal
from kube_rbac_blast.loader import LoadResult, load_inputs
from kube_rbac_blast.model import Role, Rule, Selector
from kube_rbac_blast.resolver import Resolver, resolve

FIXTURES = Path(__file__).parent / "fixtures"


def _load_cluster_a():
    loaded = load_inputs([str(FIXTURES / "cluster-a")])
    return loaded, resolve(loaded)


def _write_bundle(tmp_path, items):
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps({"kind": "List", "items": items}), encoding="utf-8")
    return str(path)


def _sa(name, namespace):
    return {"kind": "ServiceAccount", "metadata": {"name": name, "namespace": namespace}}


def _binding(kind, name, namespace, ref_kind, ref_name, subjects):
    item = {
        "kind": kind,
        "metadata": {"name": name},
        "roleRef": {"kind": ref_kind, "name": ref_name},
        "subjects": subjects,
    }
    if namespace:
        item["metadata"]["namespace"] = namespace
    return item


def _sa_subject(name, namespace=None):
    subject = {"kind": "ServiceAccount", "name": name}
    if namespace:
        subject["namespace"] = namespace
    return subject


def test_rolebinding_to_clusterrole_is_namespace_scoped():
    _loaded, resolution = _load_cluster_a()
    principal = "serviceaccount:prod/app"
    allowed_prod, _ = can_i(resolution, principal, "get", "secrets", namespace="prod")
    allowed_staging, _ = can_i(resolution, principal, "get", "secrets", namespace="staging")
    allowed_cluster, _ = can_i(resolution, principal, "get", "secrets", cluster=True)
    assert allowed_prod is True
    assert allowed_staging is False
    assert allowed_cluster is False


def test_clusterrolebinding_is_cluster_wide():
    _loaded, resolution = _load_cluster_a()
    principal = "serviceaccount:prod/ci-runner"
    allowed, _ = can_i(resolution, principal, "delete", "secrets", namespace="staging")
    allowed_cluster, _ = can_i(resolution, principal, "delete", "secrets", cluster=True)
    assert allowed is True
    assert allowed_cluster is True


def test_group_subject_expands_only_its_namespace():
    _loaded, resolution = _load_cluster_a()
    for name in ("staging/app", "staging/viewer", "staging/ops"):
        allowed, _ = can_i(resolution, f"serviceaccount:{name}", "get", "secrets", cluster=True)
        assert allowed is True, name
    allowed, _ = can_i(resolution, "serviceaccount:prod/app", "get", "secrets", cluster=True)
    assert allowed is False


def test_aggregated_clusterrole_rules_flow_through_rolebinding():
    _loaded, resolution = _load_cluster_a()
    principal = "serviceaccount:staging/ops"
    allowed, matches = can_i(resolution, principal, "get", "configmaps", namespace="staging")
    assert allowed is True
    assert any("via aggregation into ClusterRole/aggregated-ops" in g.rule.origin for g in matches)
    allowed_log, _ = can_i(resolution, principal, "get", "pods/log", namespace="staging")
    assert allowed_log is True
    # Namespaces is cluster-scoped: a RoleBinding cannot grant it, even
    # though the aggregated role defines the rule.
    allowed_ns, _ = can_i(resolution, principal, "get", "namespaces", namespace="staging")
    assert allowed_ns is False


def test_rolebinding_to_role_in_wrong_namespace_dangles(tmp_path):
    secret_role_prod = {
        "kind": "Role",
        "metadata": {"name": "reader", "namespace": "prod"},
        "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}],
    }
    binding = _binding(
        "RoleBinding", "cross", "staging", "Role", "reader", [_sa_subject("app", "staging")]
    )
    path = _write_bundle(tmp_path, [secret_role_prod, binding, _sa("app", "staging")])
    loaded = load_inputs([path])
    resolution = resolve(loaded)
    allowed, _ = can_i(
        resolution, "serviceaccount:staging/app", "get", "secrets", namespace="staging"
    )
    assert allowed is False
    assert any(f.code == "DANGLING_ROLE_REF" for f in resolution.findings)


def test_clusterrolebinding_referencing_role_is_invalid(tmp_path):
    items = [
        {
            "kind": "Role",
            "metadata": {"name": "reader", "namespace": "prod"},
            "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}],
        },
        _binding("ClusterRoleBinding", "bad", "", "Role", "reader", [_sa_subject("app", "prod")]),
        _sa("app", "prod"),
    ]
    loaded = load_inputs([_write_bundle(tmp_path, items)])
    resolution = resolve(loaded)
    assert any(f.code == "INVALID_ROLE_REF" for f in resolution.findings)
    assert resolution.grants == []


def test_missing_cluster_admin_role_is_assumed_and_flagged(tmp_path):
    items = [
        _binding(
            "ClusterRoleBinding",
            "admins",
            "",
            "ClusterRole",
            "cluster-admin",
            [_sa_subject("root", "prod")],
        ),
        _sa("root", "prod"),
    ]
    loaded = load_inputs([_write_bundle(tmp_path, items)])
    resolution = resolve(loaded)
    assert any(
        f.code == "ASSUMED_BUILTIN_ROLE" and f.severity == "INFO" for f in resolution.findings
    )
    allowed, matches = can_i(resolution, "serviceaccount:prod/root", "get", "secrets", cluster=True)
    assert allowed is True
    assert matches[0].role.assumed_builtin is True


def test_sa_subject_namespace_defaults_to_binding_namespace(tmp_path):
    items = [
        {
            "kind": "Role",
            "metadata": {"name": "reader", "namespace": "prod"},
            "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}],
        },
        _binding("RoleBinding", "b", "prod", "Role", "reader", [_sa_subject("app")]),
        _sa("app", "prod"),
    ]
    loaded = load_inputs([_write_bundle(tmp_path, items)])
    resolution = resolve(loaded)
    assert {g.principal for g in resolution.grants} == {"serviceaccount:prod/app"}


def test_user_form_serviceaccount_subject_maps_to_sa(tmp_path):
    items = [
        {
            "kind": "ClusterRole",
            "metadata": {"name": "reader"},
            "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}],
        },
        _binding(
            "ClusterRoleBinding",
            "b",
            "",
            "ClusterRole",
            "reader",
            [{"kind": "User", "name": "system:serviceaccount:prod:app"}],
        ),
        _sa("app", "prod"),
    ]
    loaded = load_inputs([_write_bundle(tmp_path, items)])
    resolution = resolve(loaded)
    assert {g.principal for g in resolution.grants} == {"serviceaccount:prod/app"}


def test_aggregation_selectors_expressions_and_cycles():
    base = Role(
        kind="ClusterRole",
        name="base",
        labels={"team": "ops", "tier": "gold"},
        rules=(
            Rule(
                api_groups=("",),
                resources=("configmaps",),
                verbs=("get",),
                origin="ClusterRole/base",
            ),
        ),
    )
    other = Role(
        kind="ClusterRole",
        name="other",
        labels={"team": "dev"},
        rules=(
            Rule(api_groups=("",), resources=("pods",), verbs=("get",), origin="ClusterRole/other"),
        ),
    )
    agg = Role(
        kind="ClusterRole",
        name="agg",
        selectors=(Selector(match_expressions=(("team", "In", ("ops",)), ("tier", "Exists", ()))),),
        rules=(
            Rule(
                api_groups=("",),
                resources=("namespaces",),
                verbs=("get",),
                origin="ClusterRole/agg",
            ),
        ),
    )
    loopy = Role(
        kind="ClusterRole",
        name="loopy",
        labels={"team": "ops", "tier": "gold"},
        selectors=(Selector(match_labels=(("team", "ops"),)),),
        rules=(
            Rule(
                api_groups=("",), resources=("secrets",), verbs=("get",), origin="ClusterRole/loopy"
            ),
        ),
    )
    loaded = LoadResult()
    loaded.cluster_roles = {"base": base, "other": other, "agg": agg, "loopy": loopy}
    resolver = Resolver(loaded)
    resources = {
        r
        for rule in resolver.effective_cluster_role_rules("agg", frozenset())
        for r in rule.resources
    }
    # base matches (In ops + Exists tier); loopy also matches via base label
    # aggregation through its own selector-independent label match is not
    # how agg selects, so only base is pulled in directly here.
    assert "configmaps" in resources
    assert "namespaces" in resources
    assert "pods" not in resources
    # Self-referential aggregation must terminate.
    loopy_rules = resolver.effective_cluster_role_rules("loopy", frozenset())
    assert any("secrets" in rule.resources for rule in loopy_rules)


def test_parse_principal_forms():
    assert parse_principal("prod/app") == "serviceaccount:prod/app"
    assert parse_principal("serviceaccount:prod/app") == "serviceaccount:prod/app"
    assert parse_principal("user:alice") == "user:alice"
    assert parse_principal("group:devs") == "group:devs"
    assert parse_principal("system:serviceaccount:prod:app") == "serviceaccount:prod/app"
    assert parse_principal("just-a-name") is None
    assert parse_principal("a/b/c") is None
