"""Analysis tests: findings, severity calibration, and escalation paths."""

import json
from pathlib import Path

from kube_rbac_blast.analysis import analyze
from kube_rbac_blast.loader import load_inputs
from kube_rbac_blast.resolver import resolve

FIXTURES = Path(__file__).parent / "fixtures"


def _analyze(path):
    loaded = load_inputs([str(path)])
    resolution = resolve(loaded)
    analysis = analyze(loaded, resolution)
    return loaded, resolution, analysis


def _cluster_a():
    return _analyze(FIXTURES / "cluster-a")


def _findings_for(analysis, subject):
    return [f for f in analysis.findings if f.subject == subject]


def _codes(analysis, subject):
    return [f.code for f in _findings_for(analysis, subject)]


def _write_bundle(tmp_path, items):
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps({"kind": "List", "items": items}), encoding="utf-8")
    return path


def test_cluster_admin_binding_is_critical():
    _l, _r, analysis = _cluster_a()
    findings = _findings_for(analysis, "prod/ci-runner")
    assert ("CLUSTER_ADMIN_EQUIVALENT", "CRITICAL") in [(f.code, f.severity) for f in findings]
    assert all(f.evidence for f in findings)
    assert all(f.remediation for f in findings)


def test_namespace_admin_suppresses_cascading_capability_findings(tmp_path):
    items = [
        {
            "kind": "ClusterRole",
            "metadata": {"name": "cluster-admin"},
            "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}],
        },
        {
            "kind": "RoleBinding",
            "metadata": {"name": "local-admin", "namespace": "prod"},
            "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
            "subjects": [{"kind": "ServiceAccount", "name": "rootish", "namespace": "prod"}],
        },
        {"kind": "ServiceAccount", "metadata": {"name": "rootish", "namespace": "prod"}},
    ]
    _l, _r, analysis = _analyze(_write_bundle(tmp_path, items))
    findings = _findings_for(analysis, "prod/rootish")
    assert [f.code for f in findings] == ["NAMESPACE_ADMIN_EQUIVALENT"]
    assert findings[0].severity == "HIGH"


def test_secrets_named_get_is_medium_but_unrestricted_is_high():
    _l, _r, analysis = _cluster_a()
    default_findings = _findings_for(analysis, "prod/default")
    secrets = [f for f in default_findings if f.code == "SECRETS_READ"]
    assert len(secrets) == 1
    assert secrets[0].severity == "MEDIUM"
    assert "app-token" in secrets[0].message

    app_findings = [f for f in _findings_for(analysis, "prod/app") if f.code == "SECRETS_READ"]
    assert app_findings[0].severity == "HIGH"


def test_ineffective_resource_names_role_finding():
    _l, _r, analysis = _cluster_a()
    role_findings = [f for f in analysis.findings if f.code == "INEFFECTIVE_RESOURCE_NAMES"]
    assert len(role_findings) == 1
    assert role_findings[0].subject == "Role/prod/secret-lister"
    assert role_findings[0].severity == "LOW"


def test_pods_exec_anchored_not_triggered_by_plain_pods_create():
    _l, _r, analysis = _cluster_a()
    assert "PODS_EXEC_ATTACH" in _codes(analysis, "prod/app")
    # prod/deployer creates plain Pods; that is pod-create risk, not exec.
    assert "PODS_EXEC_ATTACH" not in _codes(analysis, "prod/deployer")
    assert "POD_CREATE_SA_RISK" in _codes(analysis, "prod/deployer")


def test_impersonate_restricted_and_path_to_cluster_admin():
    _l, _r, analysis = _cluster_a()
    findings = _findings_for(analysis, "prod/impersonator")
    codes = [(f.code, f.severity) for f in findings]
    assert ("IMPERSONATE", "MEDIUM") in codes
    paths = [f for f in findings if f.code == "ESCALATION_PATH"]
    assert paths and paths[0].severity == "CRITICAL"
    assert "cluster-admin" in paths[0].message


def test_deployer_path_to_cluster_admin_via_pod_creation():
    _l, _r, analysis = _cluster_a()
    paths = [f for f in _findings_for(analysis, "prod/deployer") if f.code == "ESCALATION_PATH"]
    assert paths, "expected deployer path via running as prod/ci-runner"
    assert paths[0].severity == "CRITICAL"
    assert "ci-runner" in paths[0].message or "run a Pod" in paths[0].message


def test_rbac_bind_and_write_namespace():
    # release-bot holds bind on roles plus RoleBinding write in prod: the
    # bind verb bites because binding write sits next to it in the same
    # scope (rules are additive). Its escalate verb has no role write
    # beside it, so no RBAC_ESCALATE finding is emitted for that alone.
    # Binding ClusterRole/cluster-admin takes bind on clusterroles, so a
    # bind on roles alone raises RBAC_WRITE for Roles only, with no
    # ClusterRole/cluster-admin claim.
    _l, _r, analysis = _cluster_a()
    findings = _findings_for(analysis, "prod/release-bot")
    by_code = {f.code: f for f in findings}
    assert by_code["RBAC_BIND"].severity == "HIGH"
    assert by_code["RBAC_WRITE"].severity == "HIGH"
    assert "cluster-admin" not in by_code["RBAC_WRITE"].message
    assert "RBAC_ESCALATE" not in by_code


def test_sa_token_create_high():
    _l, _r, analysis = _cluster_a()
    findings = [f for f in _findings_for(analysis, "staging/app") if f.code == "SA_TOKEN_CREATE"]
    assert findings[0].severity == "HIGH"


def test_pod_inherits_privileged_sa_with_automount_calibration():
    _l, _r, analysis = _cluster_a()
    by_subject = {f.subject: f for f in analysis.findings if f.code == "POD_WITH_PRIVILEGED_SA"}
    assert by_subject["Pod/prod/batch"].severity == "CRITICAL"
    assert by_subject["Pod/prod/app-1"].severity == "HIGH"
    assert by_subject["Pod/prod/debug"].severity == "MEDIUM"  # automount false
    # worker runs as prod/default, which only has a named-secret get.
    assert "Pod/prod/worker" not in by_subject


def test_unused_privileged_sa_and_used_sa_not_flagged():
    _l, _r, analysis = _cluster_a()
    unused = {f.subject for f in analysis.findings if f.code == "UNUSED_PRIVILEGED_SA"}
    assert "prod/orphan-priv" in unused
    assert "prod/app" not in unused  # used by prod/app-1 and prod/debug


def test_group_broad_binding_finding():
    _l, _r, analysis = _cluster_a()
    findings = [f for f in analysis.findings if f.code == "GROUP_BROAD_BINDING"]
    assert len(findings) == 1
    assert findings[0].subject == "ClusterRoleBinding/staging-secrets-group"
    assert "system:serviceaccounts:staging" in findings[0].message


def test_clean_identity_has_no_findings(tmp_path):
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
        {
            "kind": "Pod",
            "metadata": {"name": "quiet-1", "namespace": "prod"},
            "spec": {"serviceAccountName": "quiet"},
        },
    ]
    _l, _r, analysis = _analyze(_write_bundle(tmp_path, items))
    assert analysis.findings == []


def test_same_capability_from_two_bindings_merges_to_one_finding(tmp_path):
    role = {
        "kind": "ClusterRole",
        "metadata": {"name": "secret-reader"},
        "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}],
    }
    items = [
        role,
        {
            "kind": "RoleBinding",
            "metadata": {"name": "one", "namespace": "prod"},
            "roleRef": {"kind": "ClusterRole", "name": "secret-reader"},
            "subjects": [{"kind": "ServiceAccount", "name": "app", "namespace": "prod"}],
        },
        {
            "kind": "RoleBinding",
            "metadata": {"name": "two", "namespace": "prod"},
            "roleRef": {"kind": "ClusterRole", "name": "secret-reader"},
            "subjects": [{"kind": "ServiceAccount", "name": "app", "namespace": "prod"}],
        },
        {"kind": "ServiceAccount", "metadata": {"name": "app", "namespace": "prod"}},
    ]
    _l, _r, analysis = _analyze(_write_bundle(tmp_path, items))
    findings = [f for f in _findings_for(analysis, "prod/app") if f.code == "SECRETS_READ"]
    assert len(findings) == 1
    assert len(findings[0].evidence) == 2


def test_wildcard_verbs_only_is_broad_but_not_admin(tmp_path):
    items = [
        {
            "kind": "Role",
            "metadata": {"name": "cm-admin", "namespace": "prod"},
            "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["*"]}],
        },
        {
            "kind": "RoleBinding",
            "metadata": {"name": "b", "namespace": "prod"},
            "roleRef": {"kind": "Role", "name": "cm-admin"},
            "subjects": [{"kind": "ServiceAccount", "name": "app", "namespace": "prod"}],
        },
        {"kind": "ServiceAccount", "metadata": {"name": "app", "namespace": "prod"}},
    ]
    _l, _r, analysis = _analyze(_write_bundle(tmp_path, items))
    findings = _findings_for(analysis, "prod/app")
    assert [(f.code, f.severity) for f in findings] == [("WILDCARD_BROAD", "MEDIUM")]


def test_findings_sorted_by_severity_descending():
    _l, _r, analysis = _cluster_a()
    ranks = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    values = [ranks[f.severity] for f in analysis.findings]
    assert values == sorted(values, reverse=True)
    assert analysis.findings[0].severity == "CRITICAL"


def test_named_role_bind_with_rolebinding_write_stays_high(tmp_path):
    # bind restricted to one named Role still lets the holder bind that
    # Role to itself beyond its own permissions, so RBAC_WRITE stays HIGH
    # and makes no cluster-admin claim.
    items = [
        {
            "kind": "Role",
            "metadata": {"name": "deployer", "namespace": "prod"},
            "rules": [
                {
                    "apiGroups": ["rbac.authorization.k8s.io"],
                    "resources": ["rolebindings"],
                    "verbs": ["create"],
                },
                {
                    "apiGroups": ["rbac.authorization.k8s.io"],
                    "resources": ["roles"],
                    "verbs": ["bind"],
                    "resourceNames": ["db-admin"],
                },
            ],
        },
        {
            "kind": "RoleBinding",
            "metadata": {"name": "deployer", "namespace": "prod"},
            "roleRef": {"kind": "Role", "name": "deployer"},
            "subjects": [{"kind": "ServiceAccount", "name": "deploy", "namespace": "prod"}],
        },
        {"kind": "ServiceAccount", "metadata": {"name": "deploy", "namespace": "prod"}},
    ]
    _l, _r, analysis = _analyze(_write_bundle(tmp_path, items))
    by_code = {f.code: f for f in _findings_for(analysis, "prod/deploy")}
    assert by_code["RBAC_WRITE"].severity == "HIGH"
    assert "cluster-admin" not in by_code["RBAC_WRITE"].message
