"""Risk findings and escalation paths over resolved RBAC grants."""

from __future__ import annotations

from collections import defaultdict, deque

from kube_rbac_blast.loader import LoadResult
from kube_rbac_blast.model import (
    RESOURCE_NAMES_IGNORED_VERBS,
    SEVERITY_RANK,
    Finding,
    Grant,
    Rule,
    canonical_principal,
    is_cluster_scoped_resource,
    principal_display,
    sort_findings,
)
from kube_rbac_blast.resolver import Resolution

RBAC_GROUP = "rbac.authorization.k8s.io"

# Group principals whose grants are reported once, on the binding, by
# _group_binding_findings. Repeating every capability finding for the
# group itself would only duplicate that binding-level finding.
BINDING_LEVEL_GROUPS = frozenset(
    {"group:system:masters", "group:system:unauthenticated", "group:system:authenticated"}
)
# (apiGroup, resource) pairs whose pod template can carry a serviceAccountName.
WORKLOAD_PAIRS = (
    ("apps", "deployments"),
    ("apps", "statefulsets"),
    ("apps", "daemonsets"),
    ("apps", "replicasets"),
    ("batch", "jobs"),
    ("batch", "cronjobs"),
    ("", "replicationcontrollers"),
)


def _workload_write(rule: Rule) -> bool:
    if not _any_verb(rule, ("create", "update", "patch")):
        return False
    if "*" in rule.resources and "*" in rule.verbs:
        return False
    return any(
        _res_matches(rule, res) and _group_matches(rule, group) for group, res in WORKLOAD_PAIRS
    )


WRITE_VERBS = ("create", "update", "patch", "*")


def _verb_matches(rule: Rule, verb: str) -> bool:
    return verb in rule.verbs or "*" in rule.verbs


def _any_verb(rule: Rule, verbs: tuple[str, ...]) -> bool:
    return any(_verb_matches(rule, verb) for verb in verbs)


def _res_matches(rule: Rule, resource: str) -> bool:
    return resource in rule.resources or "*" in rule.resources


def _group_matches(rule: Rule, group: str) -> bool:
    return group in rule.api_groups or "*" in rule.api_groups


def _unrestricted_for(rule: Rule, verb: str, resource: str = "") -> bool:
    """resourceNames does not restrict collection-style verbs.

    Create on a subresource is the exception: the parent name is in the
    request URL, so resourceNames does restrict it (see model.Rule).
    """
    if not rule.resource_names:
        return True
    if verb in RESOURCE_NAMES_IGNORED_VERBS:
        if verb == "create" and "/" in resource:
            return False
        return True
    return False


def _evidence(grants: list[Grant]) -> tuple[str, ...]:
    seen: list[str] = []
    for grant in grants:
        text = grant.evidence()
        if text not in seen:
            seen.append(text)
    return tuple(seen)


def _scope_text(key) -> str:
    return "cluster-wide" if key[1] == "cluster" else f"in namespace {key[2]}"


def _merge_names(grants: list[Grant]) -> list[str]:
    names: list[str] = []
    for grant in grants:
        if grant.rule is None:
            continue
        for name in grant.rule.resource_names:
            if name not in names:
                names.append(name)
    return names


class Analysis:
    def __init__(self, loaded: LoadResult, resolution: Resolution) -> None:
        self.loaded = loaded
        self.resolution = resolution
        self.findings: list[Finding] = []
        self.by_principal_scope: dict[tuple[str, str, str], list[Grant]] = defaultdict(list)
        for grant in resolution.grants:
            key = (grant.principal, grant.scope_kind, grant.scope_namespace)
            self.by_principal_scope[key].append(grant)
        self.admin_scopes: set[tuple[str, str, str]] = set()
        self.policy_findings_by_principal: dict[str, list[Finding]] = defaultdict(list)
        self._all_admin_scopes: set[tuple[str, str, str]] = {
            key
            for key, grants in self.by_principal_scope.items()
            if any(g.rule is not None and g.rule.is_wildcard_all() for g in grants)
        }
        self._sa_namespaces_cache: dict[str, set[str]] | None = None
        self._sa_automount: dict[str, bool | None] = {
            sa.canonical: sa.automount_token for sa in loaded.service_accounts
        }
        self._secrets_cluster: set[str] = {
            grant.principal
            for grant in resolution.grants
            if grant.scope_kind == "cluster"
            and grant.rule is not None
            and _group_matches(grant.rule, "")
            and _res_matches(grant.rule, "secrets")
            and any(
                _verb_matches(grant.rule, verb) and _unrestricted_for(grant.rule, verb)
                for verb in ("list", "watch", "get")
            )
        }
        self._edge_cache: dict[str, list[tuple[str, str]]] = {}

    # -- helpers -----------------------------------------------------------

    def _add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def _grants_matching(
        self,
        grants: list[Grant],
        verb: str,
        resource: str,
        api_group: str = "",
        *,
        unrestricted_only: bool = False,
    ) -> list[Grant]:
        out: list[Grant] = []
        for grant in grants:
            rule = grant.rule
            if rule is None:
                continue
            if not (rule.matches(verb, resource, api_group)):
                continue
            if unrestricted_only and not _unrestricted_for(rule, verb, resource):
                continue
            out.append(grant)
        return out

    def _effective_automount(self, pod) -> bool | None:
        """Pod setting wins, then its service account's, then unset."""
        if pod.automount_token is not None:
            return pod.automount_token
        canonical = canonical_principal("ServiceAccount", pod.service_account, pod.namespace)
        return self._sa_automount.get(canonical)

    def _sa_namespaces(self) -> dict[str, set[str]]:
        """namespace -> canonical SA principals known in it."""
        if self._sa_namespaces_cache is not None:
            return self._sa_namespaces_cache
        result: dict[str, set[str]] = defaultdict(set)
        for sa in self.loaded.service_accounts:
            result[sa.namespace].add(sa.canonical)
        for pod in self.loaded.pods:
            result[pod.namespace].add(
                canonical_principal("ServiceAccount", pod.service_account, pod.namespace)
            )
        for principal in self.resolution.principals:
            if principal.startswith("serviceaccount:"):
                body = principal[len("serviceaccount:") :]
                if "/" in body:
                    ns = body.split("/", 1)[0]
                    result[ns].add(principal)
        self._sa_namespaces_cache = dict(result)
        return self._sa_namespaces_cache

    # -- per-principal-scope capability findings ------------------------------

    def _check_admin(self, key, grants: list[Grant], display: str, scope_label: str) -> bool:
        matched = [g for g in grants if g.rule is not None and g.rule.is_wildcard_all()]
        cluster_admin_role = [
            g
            for g in grants
            if g.role is not None
            and g.role.kind == "ClusterRole"
            and g.role.name == "cluster-admin"
            and g.rule is not None
            and g.rule.is_wildcard_all()
        ]
        matched = matched or cluster_admin_role
        if not matched:
            return False
        assumed = any(g.role is not None and g.role.assumed_builtin for g in matched)
        scope_kind = key[1]
        if scope_kind == "cluster":
            severity = "CRITICAL"
            code = "CLUSTER_ADMIN_EQUIVALENT"
            message = (
                f"{display} holds cluster-admin-equivalent permissions cluster-wide (verbs *, "
                "resources *, apiGroups *)."
            )
            remediation = (
                "Remove this binding or replace it with the specific verbs/resources the workload "
                "needs."
            )
        else:
            severity = "HIGH"
            code = "NAMESPACE_ADMIN_EQUIVALENT"
            message = (
                f"{display} holds admin-equivalent permissions (*/*/*) in namespace {key[2]}. A "
                "ClusterRole granted through a RoleBinding is limited to that namespace, but "
                "everything in it is included."
            )
            remediation = "Replace the wildcard role with least-privilege rules for this namespace."
        if assumed:
            message += (
                " The cluster-admin role object was absent from the export, so the built-in "
                "profile was assumed; verify it."
            )
        self._add(
            Finding(
                severity=severity,
                code=code,
                subject=display,
                message=message,
                evidence=_evidence(matched),
                remediation=remediation,
            )
        )
        self.admin_scopes.add(key)
        _ = scope_label
        return True

    def _check_impersonate(self, key, grants, display) -> None:
        matched: list[Grant] = []
        covered_all: set[str] = set()
        unrestricted_covered: set[str] = set()
        masters_group = False
        for grant in grants:
            rule = grant.rule
            if rule is None or not _verb_matches(rule, "impersonate"):
                continue
            if not _group_matches(rule, ""):
                continue
            # users/groups/uids are cluster-scoped pseudo-resources: a
            # RoleBinding cannot grant them, and a "*" resource entry in
            # namespace scope covers only namespaced targets such as
            # serviceaccounts. Impersonating a serviceaccount is scoped
            # to that account's namespace, so it works in both scopes.
            covered = [
                res
                for res in ("users", "groups", "serviceaccounts", "uids")
                if _res_matches(rule, res)
                and (res == "serviceaccounts" or key[1] == "cluster")
            ]
            if not covered:
                continue
            covered_all.update(covered)
            if not rule.resource_names:
                unrestricted_covered.update(covered)
            if "groups" in covered and "system:masters" in rule.resource_names:
                masters_group = True
            matched.append(grant)
        if not matched:
            return
        names = _merge_names(matched)
        # Severity follows the broadest grant: one unrestricted rule must
        # not be downgraded to the named-only case by another rule that
        # happens to carry resourceNames.
        unrestricted = any(
            g.rule is not None and not g.rule.resource_names for g in matched
        )
        evidence = _evidence(matched)
        if masters_group:
            severity = "CRITICAL"
            message = (
                f"{display} can impersonate the system:masters group; members of that group "
                "bypass RBAC entirely, so this is cluster-admin by one call."
            )
            remediation = "Remove impersonate rights on groups."
        elif covered_all == {"uids"} and unrestricted and key[1] == "cluster":
            severity = "CRITICAL"
            message = f"{display} can impersonate any user by UID cluster-wide."
            remediation = (
                "Remove impersonate rights; impersonation is cluster takeover with one call."
            )
        elif unrestricted and key[1] == "cluster":
            severity = "CRITICAL"
            nouns = {
                "users": "user",
                "groups": "group",
                "serviceaccounts": "service account",
                "uids": "user by UID",
            }
            parts = [nouns[res] for res in ("users", "groups", "serviceaccounts", "uids")
                     if res in unrestricted_covered]
            if len(parts) == 1:
                phrase = parts[0]
            elif len(parts) == 2:
                phrase = f"{parts[0]} or {parts[1]}"
            else:
                phrase = ", ".join(parts[:-1]) + f", or {parts[-1]}"
            message = f"{display} can impersonate any {phrase} cluster-wide."
            remediation = (
                "Remove impersonate rights; impersonation is cluster takeover with one call."
            )
        elif names and not unrestricted:
            severity = "MEDIUM"
            message = (
                f"{display} can impersonate the named principals ({', '.join(names)}) "
                f"{_scope_text(key)}."
            )
            remediation = (
                "Remove impersonate rights, or narrow resourceNames to exactly the accounts this "
                "workload must act as."
            )
        else:
            severity = "HIGH"
            message = (
                f"{display} can impersonate service accounts in namespace {key[2]}."
            )
            remediation = (
                "Remove impersonate rights, or narrow resourceNames to exactly the accounts this "
                "workload must act as."
            )
        self._add(Finding(severity, "IMPERSONATE", display, message, evidence, remediation))

    def _check_rbac_verb(self, key, grants, display) -> None:
        # RBAC rules are additive across bindings, so escalate/bind are
        # judged on the union of this principal's rules in this scope: an
        # escalate verb matters only with role write alongside it, and a
        # bind verb only with binding write. Either verb on its own does
        # nothing (the apiserver only consults it during a role/binding
        # write), and flagging it would be a false positive.
        escalate: list[Grant] = []
        bind_roles: list[Grant] = []
        bind_clusterroles: list[Grant] = []
        role_write: list[Grant] = []
        write_rolebindings: list[Grant] = []
        write_clusterrolebindings: list[Grant] = []

        def covers(rule: Rule, res: str) -> bool:
            # A "*" resource entry in namespace scope covers namespaced
            # resources only, never a cluster-scoped one.
            if key[1] == "namespace" and is_cluster_scoped_resource(res):
                return res in rule.resources
            return _res_matches(rule, res)

        for grant in grants:
            rule = grant.rule
            if rule is None or not _group_matches(rule, RBAC_GROUP):
                continue
            on_roles = covers(rule, "roles") or covers(rule, "clusterroles")
            if on_roles and _verb_matches(rule, "escalate"):
                escalate.append(grant)
            if covers(rule, "roles") and _verb_matches(rule, "bind"):
                bind_roles.append(grant)
            if covers(rule, "clusterroles") and _verb_matches(rule, "bind"):
                bind_clusterroles.append(grant)
            if on_roles and _any_verb(rule, ("create", "update", "patch")):
                role_write.append(grant)
            if covers(rule, "rolebindings") and _any_verb(rule, ("create", "update", "patch")):
                write_rolebindings.append(grant)
            if covers(rule, "clusterrolebindings") and _any_verb(
                rule, ("create", "update", "patch")
            ):
                write_clusterrolebindings.append(grant)
        # Bind is checked against the referenced role kind: binding a
        # ClusterRole needs bind on clusterroles, binding a Role needs
        # bind on roles. A RoleBinding may reference either kind.
        bind: list[Grant] = []
        binding_write: list[Grant] = []
        if bind_clusterroles and (write_rolebindings or write_clusterrolebindings):
            bind.extend(bind_clusterroles)
            binding_write.extend(write_rolebindings + write_clusterrolebindings)
        if bind_roles and write_rolebindings:
            bind.extend(bind_roles)
            binding_write.extend(write_rolebindings)
        if escalate and role_write:
            severity = "CRITICAL" if key[1] == "cluster" else "HIGH"
            self._add(
                Finding(
                    severity,
                    "RBAC_ESCALATE",
                    display,
                    f"{display} holds the escalate verb on RBAC roles {_scope_text(key)} "
                    "together with role write; escalate bypasses the check that you cannot "
                    "grant yourself more than you "
                    "have.",
                    _evidence(escalate + role_write),
                    "Remove escalate. If role editing is required, scope it with resourceNames to "
                    "named, non-privileged roles.",
                )
            )
        if bind and binding_write:
            severity = "CRITICAL" if key[1] == "cluster" else "HIGH"
            self._add(
                Finding(
                    severity,
                    "RBAC_BIND",
                    display,
                    f"{display} holds the bind verb on RBAC roles {_scope_text(key)} together "
                    "with binding write; bind lets a principal attach a role it could not "
                    "otherwise grant.",
                    _evidence(bind + binding_write),
                    "Remove bind unless role assignment is a core duty, and scope it with "
                    "resourceNames.",
                )
            )

    def _check_rbac_write(self, key, grants, display) -> None:
        matched: list[Grant] = []
        for grant in grants:
            rule = grant.rule
            if rule is None or not _group_matches(rule, RBAC_GROUP):
                continue
            if not any(
                _res_matches(rule, res)
                for res in ("roles", "clusterroles", "rolebindings", "clusterrolebindings")
            ):
                continue
            if not _any_verb(rule, ("create", "update", "patch")):
                continue
            matched.append(grant)
        if not matched:
            return
        # Writing bindings and writing roles are different primitives.
        # Binding write attaches a role to an identity; role write alone
        # attaches nothing (it needs binding write, or escalate, to take
        # effect), so the two are scored and worded separately.
        writes_cluster_bindings = any(
            g.rule is not None
            and g.scope_kind == "cluster"
            and _res_matches(g.rule, "clusterrolebindings")
            for g in matched
        )
        writes_bindings = any(
            g.rule is not None
            and any(_res_matches(g.rule, res) for res in ("rolebindings", "clusterrolebindings"))
            for g in matched
        )
        # The apiserver only lets a binding creator attach a role whose
        # permissions exceed its own when it also holds bind on that
        # role. Binding write on its own therefore does not grant
        # cluster-admin; it can only re-grant permissions already held.
        # Bind is checked against the referenced role's resource, so
        # binding ClusterRole/cluster-admin takes bind on clusterroles
        # naming it (or unrestricted), not a bind on roles. An
        # unrestricted bind on roles still lets a namespace binding
        # writer attach any Role in its namespace beyond its own
        # permissions, without any ClusterRole claim.
        bind_cluster_admin = any(
            g.rule is not None
            and _group_matches(g.rule, RBAC_GROUP)
            and _res_matches(g.rule, "clusterroles")
            and _verb_matches(g.rule, "bind")
            and (not g.rule.resource_names or "cluster-admin" in g.rule.resource_names)
            for g in grants
        )
        bind_roles = any(
            g.rule is not None
            and _group_matches(g.rule, RBAC_GROUP)
            and _res_matches(g.rule, "roles")
            and _verb_matches(g.rule, "bind")
            and not g.rule.resource_names
            for g in grants
        )
        # A bind restricted to named roles still lets the holder bind
        # those roles beyond its own permissions.
        bind_named = any(
            g.rule is not None
            and _group_matches(g.rule, RBAC_GROUP)
            and any(_res_matches(g.rule, res) for res in ("roles", "clusterroles"))
            and _verb_matches(g.rule, "bind")
            for g in grants
        )
        scope_text = "cluster-wide" if key[1] == "cluster" else f"in namespace {key[2]}"
        if writes_cluster_bindings and not bind_cluster_admin:
            severity = "HIGH"
            message = (
                f"{display} can write ClusterRoleBindings cluster-wide; without the bind "
                "verb on ClusterRoles it can only bind roles whose permissions it already "
                "holds, so this alone does not grant cluster-admin."
            )
        elif writes_cluster_bindings:
            severity = "CRITICAL"
            message = (
                f"{display} can write ClusterRoleBindings cluster-wide and has bind rights, "
                "so it can therefore grant itself cluster-admin."
            )
        elif key[1] == "cluster" and writes_bindings and not bind_cluster_admin:
            severity = "HIGH"
            message = (
                f"{display} can write RoleBindings in every namespace cluster-wide; without "
                "the bind verb on the referenced role it can only bind roles whose "
                "permissions it already holds, so this alone does not grant cluster-admin "
                "in any namespace."
            )
        elif key[1] == "cluster" and writes_bindings:
            severity = "CRITICAL"
            message = (
                f"{display} can write RoleBindings in every namespace cluster-wide and has "
                "bind rights, so it can bind cluster-admin's rules to itself in each one."
            )
        elif key[1] == "cluster":
            severity = "HIGH"
            message = (
                f"{display} can write RBAC roles cluster-wide; defining or editing a role "
                "alone does not attach it to this identity, but combined with bind rights, "
                "binding write, or escalate it is cluster takeover."
            )
        elif writes_bindings and bind_cluster_admin:
            severity = "HIGH"
            message = (
                f"{display} can write RoleBindings in namespace {key[2]} and has bind "
                "rights, so it can grant itself a namespace-scoped ClusterRole, including "
                "cluster-admin's rules in that namespace."
            )
        elif writes_bindings and bind_roles:
            severity = "HIGH"
            message = (
                f"{display} can write RoleBindings in namespace {key[2]} and holds bind "
                f"on Roles, so it can bind any Role in namespace {key[2]} to itself, "
                "beyond the permissions it already holds."
            )
        elif writes_bindings and bind_named:
            severity = "HIGH"
            message = (
                f"{display} can write RoleBindings in namespace {key[2]} and holds bind "
                f"on named roles, so it can bind those roles in namespace {key[2]} to "
                "itself, beyond the permissions it already holds."
            )
        elif writes_bindings:
            severity = "MEDIUM"
            message = (
                f"{display} can write RoleBindings in namespace {key[2]}; without the bind "
                "verb on the referenced role it can only bind roles whose permissions it "
                "already holds in that namespace, so this alone does not grant itself "
                "namespace admin."
            )
        else:
            severity = "MEDIUM"
            message = (
                f"{display} can write Roles {scope_text}; without escalate rights this cannot "
                "widen its permissions beyond what it already holds, and without RoleBinding "
                "write it cannot attach a new role to itself."
            )
        self._add(
            Finding(
                severity,
                "RBAC_WRITE",
                display,
                message,
                _evidence(matched),
                "Remove write access to rbac.authorization.k8s.io resources from workload "
                "identities; use a separate admin identity for RBAC changes.",
            )
        )

    def _check_secrets_read(self, key, grants, display) -> None:
        matched: list[Grant] = []
        for grant in grants:
            rule = grant.rule
            if rule is None or not _group_matches(rule, ""):
                continue
            if not _res_matches(rule, "secrets"):
                continue
            if any(_verb_matches(rule, verb) for verb in ("get", "list", "watch")):
                matched.append(grant)
        if not matched:
            return

        # A rule restricted to named secrets with get-only verbs is a
        # narrower finding than a collection-wide read.
        def _broad(g: Grant) -> bool:
            rule = g.rule
            if rule is None or not rule.resource_names:
                return True
            return any(
                _verb_matches(rule, verb) and _unrestricted_for(rule, verb)
                for verb in ("list", "watch")
            )

        broad = [g for g in matched if _broad(g)]
        if broad:
            if key[1] == "cluster":
                severity = "CRITICAL"
                message = f"{display} can read Secrets in every namespace cluster-wide."
            else:
                severity = "HIGH"
                message = f"{display} can read Secrets in namespace {key[2]}."
                if key[2] == "kube-system":
                    message += " kube-system holds the most sensitive service account tokens."
            evidence = _evidence(broad)
        else:
            names = _merge_names(matched)
            severity = "MEDIUM"
            message = (
                f"{display} can get named Secrets ({', '.join(names) or 'see evidence'}) "
                f"{_scope_text(key)}."
            )
            evidence = _evidence(matched)
        self._add(
            Finding(
                severity,
                "SECRETS_READ",
                display,
                message,
                evidence,
                "Remove secrets read from the workload identity, or restrict it to the specific "
                "named Secret objects it needs.",
            )
        )

    def _check_secrets_write(self, key, grants, display) -> None:
        matched: list[Grant] = []
        for grant in grants:
            rule = grant.rule
            if rule is None or not _group_matches(rule, "") or not _res_matches(rule, "secrets"):
                continue
            if _any_verb(rule, ("create", "update", "patch", "delete", "deletecollection")):
                matched.append(grant)
        if not matched:
            return
        names = _merge_names(matched)
        # resourceNames limits get-style verbs only; deletecollection (and
        # create, and "*") ignore it, so a named rule with either verb is
        # still a collection-wide write.
        severity = (
            "MEDIUM"
            if names
            and all(
                g.rule is not None
                and "create" not in g.rule.verbs
                and "deletecollection" not in g.rule.verbs
                and "*" not in g.rule.verbs
                for g in matched
            )
            else "HIGH"
        )
        self._add(
            Finding(
                severity,
                "SECRETS_WRITE",
                display,
                f"{display} can write Secrets in scope {key[1]}"
                f"{'' if key[1] == 'cluster' else ' ' + key[2]}; writable Secrets include service "
                "account token Secrets on older clusters and planted credentials.",
                _evidence(matched),
                "Restrict Secret writes to named objects the workload owns.",
            )
        )

    def _check_pods_exec(self, key, grants, display) -> None:
        matched: list[Grant] = []
        portforward: list[Grant] = []
        for grant in grants:
            rule = grant.rule
            if rule is None or not _group_matches(rule, ""):
                continue
            # exec/attach/port-forward are authorized as create (SPDY
            # POST) or get (WebSocket GET, kubectl's default transport in
            # newer releases), so either verb grants the action. The Pod
            # name is in the request URL, so resourceNames restricts them.
            if _any_verb(rule, ("create", "get")) and (
                _res_matches(rule, "pods/exec") or _res_matches(rule, "pods/attach")
            ):
                matched.append(grant)
            if _any_verb(rule, ("create", "get")) and _res_matches(rule, "pods/portforward"):
                portforward.append(grant)
        if matched:
            broad = [
                g for g in matched
                if g.rule is not None and _unrestricted_for(g.rule, "create", "pods/exec")
            ]
            if broad:
                severity = "HIGH"
                message = (
                    f"{display} can exec or attach into Pods in scope {key[1]}"
                    f"{'' if key[1] == 'cluster' else ' ' + key[2]}; an exec session can read the "
                    "Pod's mounted service account token."
                )
                evidence = _evidence(broad)
            else:
                severity = "MEDIUM"
                names = _merge_names(matched)
                message = (
                    f"{display} can exec or attach only into the named Pods "
                    f"({', '.join(names) or 'see evidence'}) in scope {key[1]}"
                    f"{'' if key[1] == 'cluster' else ' ' + key[2]}; an exec session can read "
                    "that Pod's mounted service account token."
                )
                evidence = _evidence(matched)
            self._add(
                Finding(
                    severity,
                    "PODS_EXEC_ATTACH",
                    display,
                    message,
                    evidence,
                    "Remove pods/exec and pods/attach from workload identities, or limit them "
                    "with resourceNames to debug targets.",
                )
            )
        if portforward:
            self._add(
                Finding(
                    "MEDIUM",
                    "PODS_PORTFORWARD",
                    display,
                    f"{display} can port-forward to Pods in scope {key[1]}.",
                    _evidence(portforward),
                    "Remove pods/portforward from workload identities that do not need direct Pod "
                    "reachability.",
                )
            )

    def _check_sa_token_create(self, key, grants, display) -> None:
        matched = self._grants_matching(grants, "create", "serviceaccounts/token", "")
        matched = [g for g in matched if g.rule and _verb_matches(g.rule, "create")]
        if not matched:
            return
        # Unlike create on a collection, the TokenRequest URL carries
        # the serviceaccount name, so resourceNames does restrict which
        # accounts tokens can be minted for.
        unrestricted = [g for g in matched if g.rule is not None and not g.rule.resource_names]
        full_severity = "CRITICAL" if key[1] == "cluster" else "HIGH"
        if unrestricted:
            severity = full_severity
            message = (
                f"{display} can create tokens for service accounts in scope {key[1]}"
                f"{'' if key[1] == 'cluster' else ' ' + key[2]}; that is acting as those accounts."
            )
            evidence = _evidence(unrestricted)
        else:
            names = _merge_names(matched)
            target_namespaces = (
                set(self._sa_namespaces())
                if key[1] == "cluster"
                else {key[2]}
            )
            privileged = False
            for ns in target_namespaces:
                for canonical in self._sa_namespaces().get(ns, set()):
                    sa_name = canonical.split("/", 1)[-1]
                    if sa_name not in names:
                        continue
                    if canonical in self._secrets_cluster or any(
                        owner == canonical for owner, _kind, _ns in self._all_admin_scopes
                    ):
                        privileged = True
            severity = full_severity if privileged else "MEDIUM"
            message = (
                f"{display} can create tokens only for the named service accounts "
                f"({', '.join(names) or 'see evidence'}) in scope {key[1]}"
                f"{'' if key[1] == 'cluster' else ' ' + key[2]}; that is acting as those accounts."
            )
            evidence = _evidence(matched)
        self._add(
            Finding(
                severity,
                "SA_TOKEN_CREATE",
                display,
                message,
                evidence,
                "Remove serviceaccounts/token create; mint tokens only through a controlled "
                "broker.",
            )
        )

    def _check_cluster_primitives(self, key, grants, display) -> None:
        # Cluster-scoped resources only: a RoleBinding cannot grant these,
        # so namespace-scoped grants (the resolver already drops the
        # explicit resources, and "*" through a RoleBinding covers only
        # namespaced resources) must not fire here.
        if key[1] != "cluster":
            return

        def collect(pred) -> list[Grant]:
            return [g for g in grants if g.rule is not None and pred(g.rule)]

        nodes_proxy = collect(
            lambda r: _group_matches(r, "")
            and _res_matches(r, "nodes/proxy")
            and _any_verb(r, ("get", "create", "update", "patch", "delete"))
        )
        if nodes_proxy:
            self._add(
                Finding(
                    "CRITICAL",
                    "NODES_PROXY",
                    display,
                    f"{display} can use the nodes/proxy subresource cluster-wide (the kubelet "
                    "API); that reaches Pods and node services bypassing Pod-level RBAC.",
                    _evidence(nodes_proxy),
                    "Remove nodes/proxy from workload identities; node debugging belongs to a "
                    "separate, audited admin identity.",
                )
            )
        webhooks = collect(
            lambda r: _group_matches(r, "admissionregistration.k8s.io")
            and any(
                _res_matches(r, res)
                for res in ("mutatingwebhookconfigurations", "validatingwebhookconfigurations")
            )
            and _any_verb(r, ("create", "update", "patch", "delete"))
        )
        if webhooks:
            self._add(
                Finding(
                    "CRITICAL",
                    "WEBHOOK_WRITE",
                    display,
                    f"{display} can write admission webhook configurations cluster-wide; a "
                    "pointed webhook intercepts or rewrites requests cluster-wide, including "
                    "Secret-bearing ones.",
                    _evidence(webhooks),
                    "Remove write access to admissionregistration.k8s.io webhook "
                    "configurations from workload identities.",
                )
            )
        approval = collect(
            lambda r: _group_matches(r, "certificates.k8s.io")
            and _res_matches(r, "certificatesigningrequests/approval")
            and _any_verb(r, ("update",))
        )
        signers = collect(
            lambda r: _group_matches(r, "certificates.k8s.io")
            and _res_matches(r, "signers")
            and _any_verb(r, ("approve",))
        )
        # Approving a CSR takes both halves: update on the approval
        # subresource and approve on signers for the CSR's signerName.
        # Either half on its own approves nothing, like escalate or
        # bind on their own. resourceNames on signers limits which
        # signerNames can be approved; only the kube-apiserver-client
        # signers mint a cluster credential directly.
        client_signers = {
            "kubernetes.io/kube-apiserver-client",
            "kubernetes.io/kube-apiserver-client-kubelet",
        }
        signer_names = _merge_names(signers)
        signers_unrestricted = any(
            g.rule is not None and not g.rule.resource_names for g in signers
        )
        if approval and signers:
            if signers_unrestricted or client_signers & set(signer_names):
                severity = "CRITICAL"
                message = (
                    f"{display} can approve certificate signing requests and signers "
                    "cluster-wide; a self-approved kube-apiserver-client certificate for a "
                    "privileged user name is a cluster credential."
                )
            else:
                severity = "HIGH"
                message = (
                    f"{display} can approve certificate signing requests and the named "
                    f"signers ({', '.join(signer_names) or 'see evidence'}) cluster-wide; "
                    "with CSR creation that mints certificates for those signers."
                )
            self._add(
                Finding(
                    severity,
                    "CSR_APPROVAL",
                    display,
                    message,
                    _evidence(approval + signers),
                    "Remove approval rights on certificatesigningrequests and approve rights "
                    "on signers from workload identities.",
                )
            )
        if not (approval and signers):
            csr_create = collect(
                lambda r: _group_matches(r, "certificates.k8s.io")
                and _res_matches(r, "certificatesigningrequests")
                and _verb_matches(r, "create")
            )
            if csr_create:
                self._add(
                    Finding(
                        "MEDIUM",
                        "CSR_CREATE",
                        display,
                        f"{display} can create certificate signing requests cluster-wide; on "
                        "its own a CSR only asks for a certificate, but with lax approval it "
                        "mints client credentials.",
                        _evidence(csr_create),
                        "Restrict CSR creation, and audit signerName policy on approvers.",
                    )
                )

    def _check_wildcard(self, key, grants, display) -> None:
        matched = [
            g
            for g in grants
            if g.rule is not None
            and not g.rule.is_wildcard_all()
            and ("*" in g.rule.verbs or "*" in g.rule.resources)
            and g.rule.non_resource_urls == ()
        ]
        if not matched:
            return
        severity = "HIGH" if key[1] == "cluster" else "MEDIUM"
        self._add(
            Finding(
                severity,
                "WILDCARD_BROAD",
                display,
                f"{display} holds wildcard verbs or resources in scope {key[1]}"
                f"{'' if key[1] == 'cluster' else ' ' + key[2]} (not a full */*/* rule).",
                _evidence(matched),
                "Replace wildcards with the explicit verbs and resources the workload calls.",
            )
        )

    def _check_pod_create(self, key, grants, display, dangerous_sas: set[str]) -> None:
        matched: list[Grant] = []
        for grant in grants:
            rule = grant.rule
            if rule is None:
                continue
            pod_create = (
                _group_matches(rule, "")
                and _res_matches(rule, "pods")
                and _verb_matches(rule, "create")
            )
            workload_write = _workload_write(rule)
            # Wildcard resource rules are already reported as admin/wildcard;
            # still count an explicit pods/workload grant.
            if pod_create or workload_write:
                if rule.resources == ("*",) and "*" in rule.verbs:
                    continue
                matched.append(grant)
        if not matched:
            return
        target_ns: set[str]
        if key[1] == "cluster":
            target_ns = set(self._sa_namespaces().keys())
        else:
            target_ns = {key[2]}
        privileged_targets = [
            name
            for ns in target_ns
            for name in self._sa_namespaces().get(ns, set())
            if name in dangerous_sas and principal_display(name) != display
        ]
        if privileged_targets:
            severity = "HIGH"
            message = (
                f"{display} can create Pods or write workload templates in scope {key[1]}"
                f"{'' if key[1] == 'cluster' else ' ' + key[2]} and can therefore run as "
                "privileged service accounts "
                f"({', '.join(sorted(principal_display(p) for p in privileged_targets)[:6])}) "
                "unless admission controls block serviceAccountName selection."
            )
        else:
            severity = "MEDIUM"
            message = (
                f"{display} can create Pods or write workload templates in scope {key[1]}"
                f"{'' if key[1] == 'cluster' else ' ' + key[2]}; Pod creation lets this identity "
                "choose a service account in that namespace."
            )
        self._add(
            Finding(
                severity,
                "POD_CREATE_SA_RISK",
                display,
                message,
                _evidence(matched),
                "Restrict Pod/workload creation, or enforce admission rules on which "
                "serviceAccountName a workload may specify.",
            )
        )

    # -- role / binding / pod findings -------------------------------------

    def _role_level_findings(self) -> None:
        loaded = self.loaded
        bound_role_refs: set[tuple[str, str, str]] = set()
        for record in self.resolution.binding_records:
            if record["status"] in ("ok", "assumed"):
                ref = str(record["role_ref"])
                kind, _, name = ref.partition("/")
                scope = str(record["scope"])
                bound_ns = scope[len("namespace:") :] if scope.startswith("namespace:") else ""
                bound_role_refs.add((kind, bound_ns if kind == "Role" else "", name))
        # A ClusterRole pulled in only through aggregation is in effect
        # whenever its aggregator is bound, so it is not an unbound role.
        bound_cluster_names = {
            name for kind, _ns, name in bound_role_refs if kind == "ClusterRole"
        }
        pending = list(bound_cluster_names)
        while pending:
            current = pending.pop()
            for member in self.resolution.aggregated_from.get(current, []):
                if member not in bound_cluster_names:
                    bound_cluster_names.add(member)
                    pending.append(member)
        all_roles = list(loaded.roles.values()) + list(loaded.cluster_roles.values())
        for role in all_roles:
            ref = role.ref
            # Ineffective resourceNames restriction, once per role, with
            # every offending rule listed as evidence.
            ineffective = []
            for rule in role.rules:
                if not rule.resource_names:
                    continue
                # Create ignored-names only applies to collections. On a
                # subresource (serviceaccounts/token, pods/exec) the
                # parent name is in the URL, so the restriction works.
                create_offending = "create" in rule.verbs and any(
                    "/" not in res for res in rule.resources
                )
                if (
                    "*" in rule.verbs
                    or create_offending
                    or any(v in rule.verbs for v in ("list", "watch", "deletecollection"))
                ):
                    ineffective.append(rule)
            if ineffective:
                self._add(
                    Finding(
                        "LOW",
                        "INEFFECTIVE_RESOURCE_NAMES",
                        ref,
                        f"{ref} combines collection verbs (list/watch/create/"
                        "deletecollection) with resourceNames; that restriction does not "
                        "limit collection requests the way it limits get-style requests.",
                        tuple(rule.describe() for rule in ineffective),
                        "Split the rule: use resourceNames only on get/update/patch/delete, "
                        "and grant list/watch without names only if a full listing is "
                        "intended.",
                    )
                )
            if (role.kind, role.namespace, role.name) in bound_role_refs:
                continue
            if role.kind == "ClusterRole" and role.name in bound_cluster_names:
                continue
            dangerous = False
            for rule in role.rules:
                if rule.is_wildcard_all():
                    dangerous = True
                elif (
                    _res_matches(rule, "secrets")
                    and _any_verb(rule, ("get", "list", "watch"))
                    and _group_matches(rule, "")
                ):
                    dangerous = True
                elif (
                    _group_matches(rule, RBAC_GROUP)
                    and _any_verb(rule, ("create", "update", "patch"))
                    and any(
                        _res_matches(rule, res)
                        for res in ("roles", "clusterroles", "rolebindings", "clusterrolebindings")
                    )
                ):
                    dangerous = True
            if dangerous:
                self._add(
                    Finding(
                        "LOW",
                        "DANGEROUS_ROLE_UNBOUND",
                        ref,
                        f"{ref} is defined with dangerous rules but no binding in the export "
                        "references it.",
                        tuple(rule.describe() for rule in role.rules),
                        "Delete the role if unused; an unbound dangerous role is one stray binding "
                        "away from a grant.",
                    )
                )

    def _group_binding_findings(self) -> None:
        def binding_grants(binding, group: str, group_principal: str) -> list[Grant]:
            out = [
                g
                for g in self.resolution.grants
                if g.binding == binding and (g.via_group == group or g.principal == group_principal)
            ]
            if not out:
                out = [
                    g
                    for g in self.resolution.group_grants
                    if g.binding == binding and g.principal == group_principal
                ]
            return out

        def nontrivial(grants: list[Grant]) -> list[Grant]:
            standard = (
                "get",
                "list",
                "watch",
                "create",
                "update",
                "patch",
                "delete",
                "deletecollection",
                "impersonate",
                "escalate",
                "bind",
                "proxy",
            )
            # Every cluster ships a system:basic-user binding to
            # system:authenticated that only creates a self-subject
            # review (whoami / can-i self checks). That is not a grant
            # worth flagging, so self-review resources do not count.
            benign_review = {"selfsubjectaccessreviews", "selfsubjectrulesreviews"}
            return [
                g
                for g in grants
                if g.rule is not None
                and g.rule.resources
                and not set(g.rule.resources) <= benign_review
                and ("*" in g.rule.verbs or any(v in g.rule.verbs for v in standard))
            ]

        def impactful(grants: list[Grant]) -> bool:
            # Critical only for capabilities that are takeover-grade on
            # their own. A generic create/get on an ordinary resource
            # for a broad group is High, not Critical.
            for g in grants:
                rule = g.rule
                if rule is None:
                    continue
                if rule.is_wildcard_all():
                    return True
                if _group_matches(rule, ""):
                    if _res_matches(rule, "secrets") and _any_verb(
                        rule, ("get", "list", "watch", "create", "update", "patch", "delete")
                    ):
                        return True
                    if _res_matches(rule, "serviceaccounts/token") and _verb_matches(
                        rule, "create"
                    ):
                        return True
                    if _any_verb(rule, ("create", "get")) and any(
                        _res_matches(rule, res)
                        for res in ("pods/exec", "pods/attach", "pods/portforward")
                    ):
                        return True
                    if _verb_matches(rule, "impersonate") and any(
                        _res_matches(rule, res)
                        for res in ("users", "groups", "serviceaccounts", "uids")
                    ):
                        return True
                    if _res_matches(rule, "nodes/proxy") and _any_verb(
                        rule, ("get", "create", "update", "patch", "delete")
                    ):
                        return True
                if _group_matches(rule, RBAC_GROUP):
                    if _verb_matches(rule, "escalate") or _verb_matches(rule, "bind"):
                        if any(
                            _res_matches(rule, res) for res in ("roles", "clusterroles")
                        ):
                            return True
                    if _any_verb(rule, ("create", "update", "patch")) and any(
                        _res_matches(rule, res)
                        for res in (
                            "roles",
                            "clusterroles",
                            "rolebindings",
                            "clusterrolebindings",
                        )
                    ):
                        return True
                if _group_matches(rule, "admissionregistration.k8s.io") and any(
                    _res_matches(rule, res)
                    for res in (
                        "mutatingwebhookconfigurations",
                        "validatingwebhookconfigurations",
                    )
                ) and _any_verb(rule, ("create", "update", "patch", "delete")):
                    return True
                if _group_matches(rule, "certificates.k8s.io") and (
                    (_res_matches(rule, "certificatesigningrequests/approval")
                     and _verb_matches(rule, "update"))
                    or (_res_matches(rule, "signers") and _verb_matches(rule, "approve"))
                ):
                    return True
            return False

        seen: set[tuple[str, str]] = set()
        for binding in self.loaded.bindings:
            for subject in binding.subjects:
                if subject.kind != "Group":
                    continue
                group = subject.name
                if (binding.ref, group) in seen:
                    continue
                seen.add((binding.ref, group))
                group_principal = canonical_principal("Group", group)
                grants = binding_grants(binding, group, group_principal)
                if group == "system:masters":
                    self._add(
                        Finding(
                            "CRITICAL",
                            "MASTERS_GROUP_BYPASS",
                            binding.ref,
                            f"{binding.ref} names group system:masters, whose members bypass "
                            "RBAC entirely and are cluster-admin regardless of what this "
                            "binding grants; audit the group's membership (authentication "
                            "config, not in this export) as cluster-admin membership.",
                            _evidence(grants[:3])
                            or ("Group subject system:masters on this binding",),
                            "Treat every member of system:masters as cluster-admin; keep the "
                            "group to named break-glass users only.",
                        )
                    )
                    continue
                if group in ("system:unauthenticated", "system:authenticated"):
                    hits = nontrivial(grants)
                    if not hits:
                        # No resource grants (e.g. a /healthz-only rule): not a finding
                        # for these groups.
                        continue
                    unauth = group == "system:unauthenticated"
                    group_phrase = (
                        "the unauthenticated group." if unauth else "the authenticated group."
                    )
                    severity = "CRITICAL" if impactful(hits) else "HIGH"
                    who = (
                        "any caller without credentials"
                        if unauth
                        else "any authenticated identity, including the holder of any "
                        "ServiceAccount token in the cluster"
                    )
                    self._add(
                        Finding(
                            severity,
                            "UNAUTHENTICATED_GRANT" if unauth else "AUTHENTICATED_GRANT",
                            binding.ref,
                            f"{binding.ref} grants group {group} non-trivial permissions; "
                            f"{who} can exercise them.",
                            _evidence(hits[:3]),
                            "Grant to named identities instead of " + group_phrase,
                        )
                    )
                    continue
                broad = group == "system:serviceaccounts" or group.startswith(
                    "system:serviceaccounts:"
                )
                if not broad:
                    continue
                hits = nontrivial(grants)
                if not hits:
                    continue
                expanded = sorted({principal_display(g.principal) for g in grants})
                self._add(
                    Finding(
                        "MEDIUM",
                        "GROUP_BROAD_BINDING",
                        binding.ref,
                        f"{binding.ref} grants to group {group}, which covers {len(expanded)} "
                        "resolved principals "
                        f"({', '.join(expanded[:6])}) rather than one named identity.",
                        _evidence(hits[:3]),
                        "Grant to named service accounts instead of the broad built-in groups.",
                    )
                )

    def _pod_findings(self, max_severity_by_sa: dict[str, int]) -> None:
        if not self.loaded.pods:
            return
        for pod in self.loaded.pods:
            canonical = canonical_principal("ServiceAccount", pod.service_account, pod.namespace)
            rank = max_severity_by_sa.get(canonical, 0)
            if rank < SEVERITY_RANK["HIGH"]:
                continue
            severity_by_rank = {v: k for k, v in SEVERITY_RANK.items()}
            severity = severity_by_rank[rank]
            effective = self._effective_automount(pod)
            if effective is False:
                # Token is not mounted, so container compromise does not
                # hand over the credential directly. Drop one level.
                severity = severity_by_rank[max(rank - 1, 0)]
                if pod.automount_token is False:
                    automount_note = (
                        "automountServiceAccountToken is explicitly false on this Pod"
                    )
                else:
                    automount_note = (
                        "automountServiceAccountToken is false on its ServiceAccount "
                        "and the Pod does not override it"
                    )
            elif effective is True:
                if pod.automount_token is True:
                    automount_note = "automountServiceAccountToken is true on this Pod"
                else:
                    automount_note = (
                        "automountServiceAccountToken is true on its ServiceAccount "
                        "and the Pod does not override it"
                    )
            else:
                automount_note = (
                    "automountServiceAccountToken is not set in the export (cluster default "
                    "applies)"
                )
            if pod.service_account_explicit:
                via = f"spec.serviceAccountName={pod.service_account}"
            else:
                via = (
                    "no service account set on the Pod, so it runs as the namespace default "
                    "service account"
                )
            if effective is False:
                risk_sentence = (
                    "the token is not mounted into this Pod, so the risk is reduced but the "
                    "identity is still over-privileged for this workload"
                )
            else:
                risk_sentence = "anyone with code execution in this Pod can use its token"
            self._add(
                Finding(
                    severity,
                    "POD_WITH_PRIVILEGED_SA",
                    pod.ref,
                    f"{pod.ref} runs as {principal_display(canonical)}, which holds high-impact "
                    f"permissions; {risk_sentence}. {automount_note}; {via}.",
                    (
                        f"{pod.ref} -> ServiceAccount {principal_display(canonical)} "
                        f"({automount_note})",
                    ),
                    "Run the Pod under a least-privilege service account, and set "
                    "automountServiceAccountToken: false where the workload does not call the "
                    "API.",
                )
            )

    def _unused_sa_findings(self, max_severity_by_sa: dict[str, int]) -> None:
        if not self.loaded.pods:
            return
        used = {
            canonical_principal("ServiceAccount", pod.service_account, pod.namespace)
            for pod in self.loaded.pods
        }
        for sa in self.loaded.service_accounts:
            if sa.canonical in used:
                continue
            if max_severity_by_sa.get(sa.canonical, 0) < SEVERITY_RANK["HIGH"]:
                continue
            self._add(
                Finding(
                    "MEDIUM",
                    "UNUSED_PRIVILEGED_SA",
                    principal_display(sa.canonical),
                    f"ServiceAccount {principal_display(sa.canonical)} holds high-impact "
                    "permissions but no Pod in the export uses it; a leftover token for it is "
                    "still a credential.",
                    (
                        f"ServiceAccount {principal_display(sa.canonical)} has no Pod referencing "
                        "it in this export",
                    ),
                    "Delete the account and its tokens if unused, or document why it exists and "
                    "who may use it.",
                )
            )

    # -- escalation paths -----------------------------------------------------

    def _terminal(self, principal: str) -> tuple[str, str] | None:
        """Return (severity, label) if this principal is already a prize."""
        if principal == "group:system:masters":
            # Members bypass RBAC entirely; the group itself is the prize.
            return "CRITICAL", "cluster-admin"
        # Prefer the cluster prize over a namespace one when a principal
        # holds both; grant insertion order must not decide this.
        if (principal, "cluster", "") in self._all_admin_scopes:
            return "CRITICAL", "cluster-admin"
        for scope_ns in sorted(
            ns for owner, kind, ns in self._all_admin_scopes
            if owner == principal and kind == "namespace"
        ):
            return "HIGH", f"admin of namespace {scope_ns}"
        # Secrets cluster-wide is a prize even without full wildcard.
        if principal in self._secrets_cluster:
            return "HIGH", "read all Secrets cluster-wide"
        return None

    def _max_direct_severity(self, principal: str) -> int:
        best = 0
        for finding in self.policy_findings_by_principal.get(principal, []):
            best = max(best, SEVERITY_RANK.get(finding.severity, 0))
        return best

    def _edges_from(self, principal: str) -> list[tuple[str, str]]:
        """(target node, edge label) pairs reachable in one step."""
        if principal in self._edge_cache:
            return list(self._edge_cache[principal])
        edges: list[tuple[str, str]] = []
        sa_by_ns = self._sa_namespaces()

        def sas_in_scope(scope_kind: str, scope_ns: str) -> list[str]:
            if scope_kind == "cluster":
                out: list[str] = []
                for names in sa_by_ns.values():
                    out.extend(sorted(names))
                return out
            return sorted(sa_by_ns.get(scope_ns, set()))

        for grant in self.resolution.grants:
            if grant.principal != principal:
                continue
            rule = grant.rule
            if rule is None:
                continue
            label_base = grant.evidence()
            # impersonate
            if _verb_matches(rule, "impersonate") and _group_matches(rule, ""):
                if _res_matches(rule, "serviceaccounts"):
                    for target in sas_in_scope(grant.scope_kind, grant.scope_namespace):
                        body = target[len("serviceaccount:") :]
                        t_ns, _, t_name = body.partition("/")
                        allowed_forms = {
                            t_name,
                            f"{t_ns}/{t_name}",
                            f"system:serviceaccount:{t_ns}:{t_name}",
                        }
                        if rule.resource_names and not (
                            allowed_forms & set(rule.resource_names)
                        ):
                            continue
                        edges.append(
                            (
                                target,
                                f"impersonate ServiceAccount {principal_display(target)} "
                                f"via {label_base}",
                            )
                        )
                # users/groups are cluster-scoped pseudo-resources; a
                # namespace-scoped grant reaches only serviceaccounts.
                if grant.scope_kind == "cluster" and _res_matches(rule, "users"):
                    for target in sorted(self.resolution.principals):
                        if target.startswith("user:"):
                            name = target[len("user:") :]
                            if rule.resource_names and name not in rule.resource_names:
                                continue
                            edges.append((target, f"impersonate user {name} via {label_base}"))
                if grant.scope_kind == "cluster" and _res_matches(rule, "groups"):
                    for target in sorted(self.resolution.principals):
                        if target.startswith("group:"):
                            name = target[len("group:") :]
                            if rule.resource_names and name not in rule.resource_names:
                                continue
                            edges.append((target, f"impersonate group {name} via {label_base}"))
            # RBAC escalation edges are added once per principal after this
            # loop, on the union of its rules per scope.
            # serviceaccounts/token create. The serviceaccount name is
            # in the TokenRequest URL, so resourceNames does restrict
            # which accounts can be minted here, unlike collection
            # create. The apiGroup must be the core group, as for the
            # direct finding.
            if (
                _group_matches(rule, "")
                and _res_matches(rule, "serviceaccounts/token")
                and _verb_matches(rule, "create")
            ):
                for target in sas_in_scope(grant.scope_kind, grant.scope_namespace):
                    target_name = target.split("/", 1)[-1]
                    if rule.resource_names and target_name not in rule.resource_names:
                        continue
                    edges.append(
                        (
                            target,
                            f"mint a token for {principal_display(target)} via {label_base}",
                        )
                    )
            # pods/exec|attach into a pod that carries a token. The Pod
            # name is in the subresource URL, so resourceNames limits
            # which Pods can be exec'd into.
            if (
                _group_matches(rule, "")
                and _any_verb(rule, ("create", "get"))
                and (_res_matches(rule, "pods/exec") or _res_matches(rule, "pods/attach"))
            ):
                seen_pod_sas: set[str] = set()
                for pod in self.loaded.pods:
                    if self._effective_automount(pod) is False:
                        continue
                    if grant.scope_kind != "cluster" and pod.namespace != grant.scope_namespace:
                        continue
                    if rule.resource_names and pod.name not in rule.resource_names:
                        continue
                    target = canonical_principal(
                        "ServiceAccount", pod.service_account, pod.namespace
                    )
                    if target in seen_pod_sas:
                        continue
                    seen_pod_sas.add(target)
                    edges.append(
                        (
                            target,
                            "exec/attach into a Pod running as "
                            f"{principal_display(target)} via {label_base}",
                        )
                    )
            # create pods / write workloads -> run as any SA in scope
            pod_create = (
                _group_matches(rule, "")
                and _res_matches(rule, "pods")
                and _verb_matches(rule, "create")
            )
            workload_write = _workload_write(rule)
            if (pod_create or workload_write) and not (
                rule.resources == ("*",) and "*" in rule.verbs
            ):
                # resourceNames on pods/workloads restricts the Pod or
                # workload object name (and not at all for create); it
                # never restricts which serviceAccountName may be chosen.
                for target in sas_in_scope(grant.scope_kind, grant.scope_namespace):
                    edges.append(
                        (
                            target,
                            f"run a Pod/workload as {principal_display(target)} "
                            f"via {label_base}",
                        )
                    )
        # RBAC edges on the union of this principal's rules. Cluster-scope
        # grants count in every namespace; namespace grants only in theirs.
        own_grants = [g for g in self.resolution.grants if g.principal == principal]

        def _union_hits(pool: list[Grant], pred) -> Grant | None:
            for g in pool:
                if g.rule is not None and pred(g.rule):
                    return g
            return None

        def _rbac_write(pool: list[Grant], resources: tuple[str, ...]) -> Grant | None:
            return _union_hits(
                pool,
                lambda r: _group_matches(r, RBAC_GROUP)
                and any(_res_matches(r, res) for res in resources)
                and _any_verb(r, ("create", "update", "patch")),
            )

        def _rbac_verb(pool: list[Grant], verb: str, resources: tuple[str, ...]) -> Grant | None:
            return _union_hits(
                pool,
                lambda r: _group_matches(r, RBAC_GROUP)
                and any(_res_matches(r, res) for res in resources)
                and _verb_matches(r, verb),
            )

        def _bind_allows(pool: list[Grant], resources: tuple[str, ...], role_name: str) -> bool:
            # Binding write alone only attaches roles the creator
            # already holds. Binding a role beyond that takes bind
            # on that role, unrestricted or naming it directly. Any
            # qualifying bind grant in the pool counts, not just the
            # first one found.
            for grant in pool:
                rule = grant.rule
                if rule is None:
                    continue
                if not _group_matches(rule, RBAC_GROUP):
                    continue
                if not any(_res_matches(rule, res) for res in resources):
                    continue
                if not _verb_matches(rule, "bind"):
                    continue
                if not rule.resource_names or role_name in rule.resource_names:
                    return True
            return False

        cluster_pool = [g for g in own_grants if g.scope_kind == "cluster"]
        crb_write = _rbac_write(cluster_pool, ("clusterrolebindings",))
        if crb_write is not None and _bind_allows(
            cluster_pool, ("clusterroles",), "cluster-admin"
        ):
            edges.append(
                (
                    "cluster-admin",
                    f"write ClusterRoleBindings with bind via {crb_write.evidence()}",
                )
            )
        escalate_cr = _rbac_verb(cluster_pool, "escalate", ("clusterroles",))
        write_cr = _rbac_write(cluster_pool, ("clusterroles",))
        if escalate_cr is not None and write_cr is not None:
            edges.append(
                (
                    "cluster-admin",
                    f"escalate ClusterRoles with role write via {escalate_cr.evidence()}",
                )
            )
        known_namespaces = set(sa_by_ns) | {
            g.scope_namespace for g in own_grants if g.scope_kind == "namespace"
        }
        for ns in sorted(known_namespaces):
            ns_pool = [
                g for g in own_grants if g.scope_kind == "cluster" or g.scope_namespace == ns
            ]
            binding_write = _rbac_write(ns_pool, ("rolebindings",))
            if binding_write is not None and _bind_allows(
                ns_pool, ("clusterroles",), "cluster-admin"
            ):
                edges.append(
                    (
                        f"namespace-admin:{ns}",
                        f"write RoleBindings with bind in namespace {ns} via "
                        f"{binding_write.evidence()}",
                    )
                )
                continue
            escalate_roles = _rbac_verb(ns_pool, "escalate", ("roles",))
            write_roles = _rbac_write(ns_pool, ("roles",))
            if escalate_roles is not None and write_roles is not None:
                edges.append(
                    (
                        f"namespace-admin:{ns}",
                        f"escalate Roles in namespace {ns} with role write via "
                        f"{escalate_roles.evidence()}",
                    )
                )
        # de-duplicate, keep deterministic order, drop self loops
        seen: dict[str, str] = {}
        for target, label in edges:
            if target == principal:
                continue
            seen.setdefault(target, label)
        result = sorted(seen.items())
        self._edge_cache[principal] = result
        return list(result)

    def _path_findings(self) -> None:
        starts = sorted(
            p for p in self.resolution.principals if p.startswith(("serviceaccount:", "user:"))
        )
        for start in starts:
            start_terminal = self._terminal(start)
            start_rank = SEVERITY_RANK[start_terminal[0]] if start_terminal else 0
            if start_rank >= SEVERITY_RANK["CRITICAL"]:
                continue
            visited: set[str] = {start}
            queue: deque[tuple[str, list[str]]] = deque()
            queue.append((start, []))
            # Best prize reachable within four steps: highest severity,
            # then shortest path. Searching the whole neighbourhood (and
            # expanding through intermediate prize principals) matters
            # when a namespace-admin step is only on the way to
            # cluster-admin, or when edges are ordered so that a lesser
            # prize is seen first.
            found: tuple[str, str, list[str]] | None = None
            found_rank = 0
            while queue:
                node, path = queue.popleft()
                if len(path) >= 4:
                    continue
                for target, label in self._edges_from(node):
                    if target in visited:
                        continue
                    new_path = [*path, f"{principal_display(node)}: {label}"]
                    candidate: tuple[str, str] | None = None
                    pseudo = False
                    if target == "cluster-admin":
                        candidate = ("CRITICAL", "cluster-admin")
                        pseudo = True
                    elif target.startswith("namespace-admin:"):
                        candidate = (
                            "HIGH",
                            f"admin of namespace {target.split(':', 1)[1]}",
                        )
                        pseudo = True
                    else:
                        candidate = self._terminal(target)
                    if candidate is not None:
                        cand_rank = SEVERITY_RANK[candidate[0]]
                        if cand_rank > max(start_rank, found_rank) or (
                            cand_rank == found_rank
                            and found is not None
                            and len(new_path) < len(found[2])
                        ):
                            found = (candidate[0], candidate[1], new_path)
                            found_rank = cand_rank
                            if found_rank >= SEVERITY_RANK["CRITICAL"]:
                                # Breadth-first order means no shorter
                                # critical path can appear later.
                                break
                    if pseudo:
                        continue
                    visited.add(target)
                    queue.append((target, new_path))
                if found_rank >= SEVERITY_RANK["CRITICAL"]:
                    break
            if found is None:
                continue
            severity, prize, path = found
            direct_rank = self._max_direct_severity(start)
            if len(path) < 2 and not (
                prize == "cluster-admin" and direct_rank < SEVERITY_RANK["CRITICAL"]
            ):
                continue
            display = principal_display(start)
            self._add(
                Finding(
                    severity,
                    "ESCALATION_PATH",
                    display,
                    f"{display} can reach {prize} in {len(path)} step(s): " + " -> ".join(path),
                    tuple(path),
                    "Break the chain at its weakest edge: remove the first grant that lets this "
                    "identity act as another principal, create Pods as other service accounts, "
                    "or write RBAC.",
                )
            )
            self.policy_findings_by_principal[start].append(self.findings[-1])

    # -- orchestration ---------------------------------------------------------

    def run(self) -> list[Finding]:
        self.findings.extend(self.loaded.findings)
        self.findings.extend(self.resolution.findings)

        # Pass 1: direct capability findings (excluding pod-create risk,
        # which needs to know which service accounts are already dangerous).
        for key in sorted(self.by_principal_scope):
            if key[0] in BINDING_LEVEL_GROUPS:
                # Reported once per binding by _group_binding_findings; the
                # group's own grants are irrelevant next to that finding.
                continue
            if key[1] == "namespace" and (key[0], "cluster", "") in self._all_admin_scopes:
                # Cluster-admin already covers every namespace grant in
                # this scope; the cluster finding is the root finding.
                continue
            grants = self.by_principal_scope[key]
            display = principal_display(key[0])
            # Group principals are expanded already; a remaining generic
            # group principal still gets findings under its group: name.
            before = len(self.findings)
            is_admin = self._check_admin(key, grants, display, "")
            if not is_admin:
                self._check_impersonate(key, grants, display)
                self._check_rbac_verb(key, grants, display)
                self._check_rbac_write(key, grants, display)
                self._check_secrets_read(key, grants, display)
                self._check_secrets_write(key, grants, display)
                self._check_pods_exec(key, grants, display)
                self._check_sa_token_create(key, grants, display)
                self._check_cluster_primitives(key, grants, display)
                self._check_wildcard(key, grants, display)
            for finding in self.findings[before:]:
                self.policy_findings_by_principal[key[0]].append(finding)

        # Which service accounts are already dangerous (pass-1 findings)?
        dangerous_sas: set[str] = set()
        max_severity_by_sa: dict[str, int] = {}
        for principal, findings in self.policy_findings_by_principal.items():
            if not principal.startswith("serviceaccount:"):
                continue
            best = max((SEVERITY_RANK.get(f.severity, 0) for f in findings), default=0)
            max_severity_by_sa[principal] = best
            if best >= SEVERITY_RANK["HIGH"]:
                dangerous_sas.add(principal)

        # Pass 2: pod-create risk, pod inheritance, unused accounts.
        for key in sorted(self.by_principal_scope):
            if key in self.admin_scopes or key[0] in BINDING_LEVEL_GROUPS:
                continue
            if key[1] == "namespace" and (key[0], "cluster", "") in self._all_admin_scopes:
                continue
            grants = self.by_principal_scope[key]
            display = principal_display(key[0])
            before = len(self.findings)
            self._check_pod_create(key, grants, display, dangerous_sas)
            for finding in self.findings[before:]:
                self.policy_findings_by_principal[key[0]].append(finding)
                if key[0].startswith("serviceaccount:"):
                    rank = SEVERITY_RANK.get(finding.severity, 0)
                    max_severity_by_sa[key[0]] = max(max_severity_by_sa.get(key[0], 0), rank)

        self._pod_findings(max_severity_by_sa)
        self._unused_sa_findings(max_severity_by_sa)
        self._role_level_findings()
        self._group_binding_findings()
        self._path_findings()
        self.findings = sort_findings(self.findings)
        return self.findings


def analyze(loaded: LoadResult, resolution: Resolution) -> Analysis:
    analysis = Analysis(loaded, resolution)
    analysis.run()
    return analysis


def parse_principal(text: str) -> str | None:
    """Parse ns/name, serviceaccount:ns/name, user:NAME, group:NAME."""
    stripped = text.strip()
    if stripped.startswith("serviceaccount:"):
        body = stripped[len("serviceaccount:") :]
        if "/" in body:
            ns, _, name = body.partition("/")
            if ns and name and "/" not in name:
                return stripped
        return None
    if stripped.startswith("system:serviceaccount:"):
        parts = stripped.split(":")
        if (
            len(parts) == 4
            and parts[2]
            and parts[3]
            and "/" not in parts[2]
            and "/" not in parts[3]
        ):
            return f"serviceaccount:{parts[2]}/{parts[3]}"
        return None
    if stripped.startswith("user:"):
        name = stripped[len("user:") :]
        return stripped if name else None
    if stripped.startswith("group:"):
        name = stripped[len("group:") :]
        return stripped if name else None
    if stripped.startswith("system:"):
        return None
    if "/" in stripped:
        ns, _, name = stripped.partition("/")
        if ns and name and "/" not in name:
            return f"serviceaccount:{ns}/{name}"
    return None


def _groups_for(principal: str) -> set[str]:
    """Built-in groups a principal belongs to by construction.

    Group membership of ordinary groups is an authentication-config fact
    and is not inferred; only the built-in memberships the apiserver
    assigns automatically are listed.
    """
    if principal.startswith("serviceaccount:"):
        body = principal[len("serviceaccount:") :]
        ns = body.split("/", 1)[0]
        groups = {
            "group:system:serviceaccounts",
            "group:system:authenticated",
        }
        if ns:
            groups.add(f"group:system:serviceaccounts:{ns}")
        return groups
    if principal.startswith("user:"):
        return {"group:system:authenticated"}
    if principal.startswith("group:"):
        groups = {principal}
        name = principal[len("group:") :]
        if name == "system:authenticated":
            pass
        elif name == "system:serviceaccounts":
            groups.add("group:system:authenticated")
        elif name.startswith("system:serviceaccounts:"):
            groups.add("group:system:serviceaccounts")
            groups.add("group:system:authenticated")
        return groups
    return set()


def can_i(
    resolution: Resolution,
    principal: str,
    verb: str,
    resource: str,
    api_group: str = "",
    namespace: str | None = None,
    cluster: bool = False,
    name: str | None = None,
) -> tuple[bool, list[Grant]]:
    if principal == "group:system:masters":
        # Members of system:masters bypass RBAC entirely, whatever
        # bindings exist; there is no grant to cite as evidence.
        return True, []
    matches: list[Grant] = []
    my_groups = _groups_for(principal)
    candidates = list(resolution.grants)
    candidates.extend(
        g for g in resolution.group_grants if g.principal in my_groups or g.principal == principal
    )
    cluster_scoped = is_cluster_scoped_resource(resource)
    seen: set[tuple[str, str, str, str, str]] = set()
    for grant in candidates:
        if grant.principal != principal and grant.principal not in my_groups:
            continue
        if cluster_scoped and grant.scope_kind != "cluster":
            # A RoleBinding cannot grant cluster-scoped resources, not even
            # via a "*" resource entry.
            continue
        if cluster:
            if grant.scope_kind != "cluster":
                continue
        elif namespace is not None:
            if grant.scope_kind == "namespace" and grant.scope_namespace != namespace:
                continue
        rule = grant.rule
        if rule is None or not rule.matches(verb, resource, api_group):
            continue
        if not rule.matches_resource_name(verb, name, resource):
            continue
        # An expanded group grant and its group-level twin describe the
        # same rule through the same binding; report it once.
        match_key = (
            grant.binding.ref if grant.binding else "",
            grant.role.ref if grant.role else "",
            rule.describe(),
            grant.scope_kind,
            grant.scope_namespace,
        )
        if match_key in seen:
            continue
        seen.add(match_key)
        matches.append(grant)
    return bool(matches), matches
