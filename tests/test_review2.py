"""Regression tests from a second independent review."""

import io
import json
from pathlib import Path

from kube_rbac_blast.analysis import analyze, can_i
from kube_rbac_blast.cli import main
from kube_rbac_blast.loader import load_inputs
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


def _admin():
    return _cr("cluster-admin", [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}])


def _paths(analysis, subject):
    return [
        f for f in analysis.findings if f.code == "ESCALATION_PATH" and f.subject == subject
    ]


def test_token_create_names_restrict_minting_to_named_sa_only(tmp_path):
    rule = {
        "apiGroups": [""],
        "resources": ["serviceaccounts/token"],
        "verbs": ["create"],
        "resourceNames": ["app"],
    }
    items = [
        _admin(),
        _cr("tok", [rule]),
        _crb("adm", "cluster-admin", [_subj_sa("root", "prod")]),
        {
            "kind": "RoleBinding",
            "metadata": {"name": "b", "namespace": "prod"},
            "roleRef": {"kind": "ClusterRole", "name": "tok"},
            "subjects": [_subj_sa("app", "prod")],
        },
        _sa("root", "prod"),
        _sa("app", "prod"),
    ]
    _l, resolution, analysis = _analyze_items(tmp_path, items)
    principal = "serviceaccount:prod/app"
    # The SA name is in the request URL, so resourceNames does restrict
    # token creation even though the verb is create.
    assert can_i(resolution, principal, "create", "serviceaccounts/token",
                 namespace="prod", name="app")[0] is True
    assert can_i(resolution, principal, "create", "serviceaccounts/token",
                 namespace="prod", name="root")[0] is False
    assert _paths(analysis, "prod/app") == []
    hits = [f for f in analysis.findings if f.code == "SA_TOKEN_CREATE"]
    assert hits and hits[0].severity == "MEDIUM"
    assert "root" not in hits[0].message


def test_token_create_named_privileged_sa_still_paths_to_admin(tmp_path):
    rule = {
        "apiGroups": [""],
        "resources": ["serviceaccounts/token"],
        "verbs": ["create"],
        "resourceNames": ["root"],
    }
    items = [
        _admin(),
        _cr("tok", [rule]),
        _crb("adm", "cluster-admin", [_subj_sa("root", "prod")]),
        {
            "kind": "RoleBinding",
            "metadata": {"name": "b", "namespace": "prod"},
            "roleRef": {"kind": "ClusterRole", "name": "tok"},
            "subjects": [_subj_sa("app", "prod")],
        },
        _sa("root", "prod"),
        _sa("app", "prod"),
    ]
    _l, _r, analysis = _analyze_items(tmp_path, items)
    paths = _paths(analysis, "prod/app")
    assert paths and paths[0].severity == "CRITICAL"


def test_pods_exec_names_restrict_and_portforward_uses_get(tmp_path):
    exec_rule = {
        "apiGroups": [""],
        "resources": ["pods/exec"],
        "verbs": ["create"],
        "resourceNames": ["lowpod"],
    }
    pf_rule = {"apiGroups": [""], "resources": ["pods/portforward"], "verbs": ["get"]}
    pf_create_rule = {"apiGroups": [""], "resources": ["pods/portforward"], "verbs": ["create"]}
    pod_low = {
        "kind": "Pod",
        "metadata": {"name": "lowpod", "namespace": "prod"},
        "spec": {"serviceAccountName": "low"},
    }
    pod_priv = {
        "kind": "Pod",
        "metadata": {"name": "privpod", "namespace": "prod"},
        "spec": {"serviceAccountName": "root"},
    }
    binding = {
        "kind": "RoleBinding",
        "metadata": {"name": "b", "namespace": "prod"},
        "roleRef": {"kind": "ClusterRole", "name": "r"},
        "subjects": [_subj_sa("app", "prod")],
    }
    items = [
        _admin(),
        _cr("r", [exec_rule, pf_rule]),
        _crb("adm", "cluster-admin", [_subj_sa("root", "prod")]),
        binding,
        _sa("root", "prod"),
        _sa("app", "prod"),
        _sa("low", "prod"),
        pod_low,
        pod_priv,
    ]
    _l, resolution, analysis = _analyze_items(tmp_path, items)
    principal = "serviceaccount:prod/app"
    assert can_i(resolution, principal, "create", "pods/exec",
                 namespace="prod", name="lowpod")[0] is True
    assert can_i(resolution, principal, "create", "pods/exec",
                 namespace="prod", name="privpod")[0] is False
    assert _paths(analysis, "prod/app") == []
    exec_hits = [f for f in analysis.findings if f.code == "PODS_EXEC_ATTACH"]
    assert exec_hits and exec_hits[0].severity == "MEDIUM"
    assert "PODS_PORTFORWARD" in {f.code for f in analysis.findings}

    # SPDY port-forward is a POST, so create also grants it.
    items[1] = _cr("r", [pf_create_rule])
    _l, _r, analysis2 = _analyze_items(tmp_path, items)
    assert "PODS_PORTFORWARD" in {f.code for f in analysis2.findings}

    # WebSocket exec is a GET, so get on pods/exec also grants exec.
    exec_get_rule = {"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["get"]}
    items[1] = _cr("r", [exec_get_rule])
    _l, _r, analysis3 = _analyze_items(tmp_path, items)
    assert "PODS_EXEC_ATTACH" in {f.code for f in analysis3.findings}


def test_impersonate_uids_flagged_and_user_impersonate_needs_cluster_scope(tmp_path):
    uids_rule = {"apiGroups": [""], "resources": ["uids"], "verbs": ["impersonate"]}
    items = [
        _cr("r", [uids_rule]),
        _crb("b", "r", [_subj_sa("app", "prod")]),
        _sa("app", "prod"),
    ]
    _l, _r, analysis = _analyze_items(tmp_path, items)
    hits = [f for f in analysis.findings if f.code == "IMPERSONATE"]
    assert hits and hits[0].severity == "CRITICAL"

    users_rule = {"apiGroups": [""], "resources": ["users"], "verbs": ["impersonate"]}
    items[0] = _cr("r", [users_rule])
    binding = {
        "kind": "RoleBinding",
        "metadata": {"name": "b", "namespace": "prod"},
        "roleRef": {"kind": "ClusterRole", "name": "r"},
        "subjects": [_subj_sa("app", "prod")],
    }
    items[1] = binding
    _l, resolution, analysis2 = _analyze_items(tmp_path, items)
    assert not [f for f in analysis2.findings if f.code == "IMPERSONATE"]
    allowed, _m = can_i(resolution, "serviceaccount:prod/app", "impersonate", "users",
                        namespace="prod", name="alice")
    assert allowed is False


def test_csr_approval_alone_and_signers_alone_are_inert(tmp_path):
    approval = {
        "apiGroups": ["certificates.k8s.io"],
        "resources": ["certificatesigningrequests/approval"],
        "verbs": ["update"],
    }
    signers = {
        "apiGroups": ["certificates.k8s.io"],
        "resources": ["signers"],
        "verbs": ["approve"],
    }
    for rules in ([approval], [signers]):
        items = [_cr("r", rules), _crb("b", "r", [_subj_sa("app", "prod")]), _sa("app", "prod")]
        _l, _r, analysis = _analyze_items(tmp_path, items)
        assert not [f for f in analysis.findings if f.code == "CSR_APPROVAL"], rules

    named = dict(signers, resourceNames=["kubernetes.io/kubelet-serving"])
    items = [_cr("r", [approval, named]), _crb("b", "r", [_subj_sa("app", "prod")]),
             _sa("app", "prod")]
    _l, _r, analysis = _analyze_items(tmp_path, items)
    hits = [f for f in analysis.findings if f.code == "CSR_APPROVAL"]
    assert hits and hits[0].severity == "HIGH"


def test_clusterrolebinding_write_without_bind_does_not_grant_admin(tmp_path):
    rules = [
        {"apiGroups": ["rbac.authorization.k8s.io"],
         "resources": ["clusterrolebindings"], "verbs": ["create"]},
    ]
    items = [_cr("r", rules), _crb("b", "r", [_subj_sa("app", "prod")]), _sa("app", "prod")]
    _l, _r, analysis = _analyze_items(tmp_path, items)
    hits = [f for f in analysis.findings if f.code == "RBAC_WRITE"]
    assert hits and hits[0].severity == "HIGH"
    assert "bind" in hits[0].message
    assert _paths(analysis, "prod/app") == []


def test_authenticated_self_review_only_is_not_a_finding(tmp_path):
    rules = [{"apiGroups": [""], "resources": ["selfsubjectaccessreviews"], "verbs": ["create"]}]
    items = [
        _cr("r", rules),
        _crb("b", "r", [{"kind": "Group", "name": "system:authenticated"}]),
        _sa("app", "prod"),
    ]
    _l, _r, analysis = _analyze_items(tmp_path, items)
    assert not [f for f in analysis.findings if f.code == "AUTHENTICATED_GRANT"]


def test_authenticated_generic_create_is_high_not_critical(tmp_path):
    rules = [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["create"]}]
    items = [
        _cr("r", rules),
        _crb("b", "r", [{"kind": "Group", "name": "system:authenticated"}]),
        _sa("app", "prod"),
    ]
    _l, _r, analysis = _analyze_items(tmp_path, items)
    hits = [f for f in analysis.findings if f.code == "AUTHENTICATED_GRANT"]
    assert hits and hits[0].severity == "HIGH"


def test_masters_group_can_i_bypasses_rbac(tmp_path):
    items = [_sa("app", "prod")]
    _l, resolution, _a = _analyze_items(tmp_path, items)
    allowed, _m = can_i(resolution, "group:system:masters", "get", "secrets", cluster=True)
    assert allowed is True


def test_no_banner_on_offline_tool(capsys):
    assert main([EXAMPLE]) == 1
    captured = capsys.readouterr()
    assert "Authorized use only" not in captured.out
    assert "Authorized use only" not in captured.err


def test_deep_dive_shows_core_group_not_dash(capsys):
    assert main([str(FIXTURES / "cluster-a"), "--sa", "prod/app"]) == 1
    out = capsys.readouterr().out
    grants_line = next(
        line for line in out.splitlines() if "app-secret-reader" in line and "secrets" in line
    )
    assert '""' in grants_line


def test_wrong_apiversion_and_subject_apigroup_are_malformed(tmp_path):
    bad_role = {
        "apiVersion": "example.com/v1",
        "kind": "Role",
        "metadata": {"name": "r", "namespace": "prod"},
        "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}],
    }
    loaded = load_inputs([str(_write_items(tmp_path, [bad_role]))])
    assert loaded.roles == {}
    assert [f.code for f in loaded.findings] == ["MALFORMED_OBJECT"]

    items = [
        _cr("r", [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}]),
        _crb("b", "r", [{"kind": "ServiceAccount", "name": "app", "namespace": "prod",
                         "apiGroup": "rbac.authorization.k8s.io"}]),
        _sa("app", "prod"),
    ]
    _l, resolution, _a = _analyze_items(tmp_path, items)
    assert resolution.grants == []


def test_default_cluster_bindings_are_quiet(tmp_path):
    items = [
        _cr("system:basic-user", [
            {"apiGroups": [""], "resources": ["selfsubjectaccessreviews"],
             "verbs": ["create"]},
        ]),
        _cr("system:discovery", [
            {"apiGroups": [""], "resources": [], "verbs": ["get"],
             "nonResourceURLs": ["/api", "/apis", "/version"]},
        ]),
        _crb("basic-user", "system:basic-user",
             [{"kind": "Group", "name": "system:authenticated"}]),
        _crb("discovery-auth", "system:discovery",
             [{"kind": "Group", "name": "system:authenticated"}]),
        _crb("discovery-unauth", "system:discovery",
             [{"kind": "Group", "name": "system:unauthenticated"}]),
        _sa("default", "prod"),
        {
            "kind": "Pod",
            "metadata": {"name": "web", "namespace": "prod"},
            "spec": {"serviceAccountName": "default"},
        },
    ]
    _l, _r, analysis = _analyze_items(tmp_path, items)
    assert analysis.findings == []


def test_wrong_apigroup_wildcard_does_not_read_core_secrets(tmp_path):
    rules = [{"apiGroups": ["apps"], "resources": ["*"], "verbs": ["*"]}]
    items = [_cr("r", rules), _crb("b", "r", [_subj_sa("app", "prod")]), _sa("app", "prod")]
    _l, resolution, analysis = _analyze_items(tmp_path, items)
    assert "SECRETS_READ" not in {f.code for f in analysis.findings}
    principal = "serviceaccount:prod/app"
    assert can_i(resolution, principal, "get", "secrets", cluster=True)[0] is False
    assert can_i(resolution, principal, "get", "deployments",
                 api_group="apps", cluster=True)[0] is True


def test_namespace_wildcard_impersonate_covers_sa_not_users(tmp_path):
    rules = [{"apiGroups": [""], "resources": ["*"], "verbs": ["impersonate"]}]
    items = [
        _cr("r", rules),
        {
            "kind": "RoleBinding",
            "metadata": {"name": "b", "namespace": "prod"},
            "roleRef": {"kind": "ClusterRole", "name": "r"},
            "subjects": [_subj_sa("app", "prod")],
        },
        _sa("app", "prod"),
    ]
    _l, resolution, analysis = _analyze_items(tmp_path, items)
    hits = [f for f in analysis.findings if f.code == "IMPERSONATE"]
    assert hits and hits[0].severity == "HIGH"
    assert "service accounts" in hits[0].message
    principal = "serviceaccount:prod/app"
    assert can_i(resolution, principal, "impersonate", "users",
                 namespace="prod", name="alice")[0] is False
    assert can_i(resolution, principal, "impersonate", "serviceaccounts",
                 namespace="prod", name="root")[0] is True


def test_csr_create_with_approval_only_is_medium(tmp_path):
    rules = [
        {"apiGroups": ["certificates.k8s.io"],
         "resources": ["certificatesigningrequests/approval"], "verbs": ["update"]},
        {"apiGroups": ["certificates.k8s.io"],
         "resources": ["certificatesigningrequests"], "verbs": ["create"]},
    ]
    items = [_cr("r", rules), _crb("b", "r", [_subj_sa("app", "prod")]), _sa("app", "prod")]
    _l, _r, analysis = _analyze_items(tmp_path, items)
    hits = [f for f in analysis.findings if f.code == "CSR_CREATE"]
    assert hits and hits[0].severity == "MEDIUM"
    assert not [f for f in analysis.findings if f.code == "CSR_APPROVAL"]


def test_namespace_binding_cannot_grant_nodes_proxy_or_webhooks(tmp_path):
    rules = [
        {"apiGroups": [""], "resources": ["nodes/proxy"], "verbs": ["get"]},
        {"apiGroups": ["admissionregistration.k8s.io"],
         "resources": ["validatingwebhookconfigurations"], "verbs": ["patch"]},
    ]
    items = [
        _cr("r", rules),
        {
            "kind": "RoleBinding",
            "metadata": {"name": "b", "namespace": "prod"},
            "roleRef": {"kind": "ClusterRole", "name": "r"},
            "subjects": [_subj_sa("app", "prod")],
        },
        _sa("app", "prod"),
    ]
    _l, resolution, analysis = _analyze_items(tmp_path, items)
    codes = {f.code for f in analysis.findings}
    assert "NODES_PROXY" not in codes
    assert "WEBHOOK_WRITE" not in codes
    principal = "serviceaccount:prod/app"
    assert can_i(resolution, principal, "get", "nodes/proxy", cluster=True)[0] is False


def test_break_it_binary_crlf_unicode_and_duplicate_input(tmp_path, capsys):
    binary = tmp_path / "bin.json"
    binary.write_bytes(b"\x00\xff\xfe{not json")
    assert main([str(binary)]) == 2
    assert "Traceback" not in capsys.readouterr().err

    crlf = tmp_path / "crlf.yaml"
    crlf.write_bytes(
        b"kind: ServiceAccount\r\nmetadata:\r\n  name: caf\xc3\xa9\r\n  namespace: prod\r\n"
    )
    loaded = load_inputs([str(crlf)])
    assert [sa.name for sa in loaded.service_accounts] == ["café"]

    single = load_inputs([EXAMPLE])
    double = load_inputs([EXAMPLE, EXAMPLE])
    single_grants = len(resolve(single).grants)
    assert len(resolve(double).grants) == single_grants


def test_truncated_file_beside_valid_one_is_one_finding_not_traceback(tmp_path, capsys):
    good = tmp_path / "good.json"
    good.write_text(json.dumps(_sa("app", "prod")), encoding="utf-8")
    bad = tmp_path / "bad.json"
    bad.write_text('{"kind": "Pod", "metadata": {"name": "x", "namespa', encoding="utf-8")
    assert main([str(good), str(bad)]) == 1
    captured = capsys.readouterr()
    assert "PARSE_ERROR" in captured.out
    assert "Traceback" not in captured.err
    assert "ServiceAccounts 1" in captured.out


def test_empty_stdin_and_empty_dir_are_usage_errors(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert main(["-"]) == 2
    assert "no Kubernetes objects" in capsys.readouterr().err

    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    assert main([str(empty_dir)]) == 2
    assert "no .json/.yaml/.yml files" in capsys.readouterr().err
