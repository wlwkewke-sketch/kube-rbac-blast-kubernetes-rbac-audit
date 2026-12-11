"""Resolve bindings into effective per-principal grants.

Real RBAC semantics modelled here:

- A RoleBinding that references a ClusterRole grants that ClusterRole's
  rules only inside the RoleBinding's namespace.
- A ClusterRoleBinding grants cluster-wide (all namespaces, plus
  cluster-scoped resources).
- A RoleBinding referencing a Role only resolves to a Role in the same
  namespace. A ClusterRoleBinding referencing a Role is invalid.
- ClusterRole aggregation: an aggregated ClusterRole's effective rules
  are its own rules plus the rules of every ClusterRole matching its
  aggregationRule selectors (transitively, cycle-safe).
- ``system:serviceaccounts`` / ``system:serviceaccounts:<ns>`` group
  subjects expand to the service accounts known from the export;
  ``system:authenticated`` expands to known service accounts and users.
  Other groups stay as group principals, because group membership of
  named users is an authentication-config fact, not an RBAC fact, and
  the export does not contain it.
- A User subject named ``system:serviceaccount:<ns>:<name>`` is the
  service account ``<ns>/<name>``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from kube_rbac_blast.loader import LoadResult
from kube_rbac_blast.model import (
    CLUSTER_SCOPED_RESOURCES,
    Binding,
    Finding,
    Grant,
    Role,
    Rule,
    canonical_principal,
)

_SA_USER_RE = re.compile(r"^system:serviceaccount:([^:/\s]+):([^:/\s]+)$")
_SA_GROUP_NS_RE = re.compile(r"^system:serviceaccounts:([^:/\s]+)$")

ALL_SERVICEACCOUNTS_GROUP = "system:serviceaccounts"
AUTHENTICATED_GROUP = "system:authenticated"


def _filter_rule_for_scope(rule: Rule, scope_kind: str) -> Rule | None:
    """Drop cluster-scoped resources from a namespace-scoped grant.

    A RoleBinding cannot grant cluster-scoped resources (matched on the
    base resource, so "nodes/proxy" goes with "nodes"). A "*" resource
    entry still covers namespaced resources, so wildcard rules are kept
    as-is; scope-aware checks must not read "*" as covering cluster-scoped
    resources through a RoleBinding.
    """
    if scope_kind != "namespace" or "*" in rule.resources:
        return rule
    kept = tuple(
        res_name
        for res_name in rule.resources
        if res_name.split("/", 1)[0] not in CLUSTER_SCOPED_RESOURCES
    )
    if not kept:
        return None
    if kept == rule.resources:
        return rule
    return Rule(
        api_groups=rule.api_groups,
        resources=kept,
        verbs=rule.verbs,
        resource_names=rule.resource_names,
        non_resource_urls=rule.non_resource_urls,
        origin=rule.origin,
        index=rule.index,
    )


@dataclass
class Resolution:
    grants: list[Grant] = field(default_factory=list)
    # Grants kept at group level (principal is the group) for subjects that
    # were expanded to known principals. can-i queries use these to answer
    # for principals that are not in the export at all (an unknown service
    # account still belongs to system:serviceaccounts:<its namespace>).
    group_grants: list[Grant] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    principals: set[str] = field(default_factory=set)  # canonical
    # binding ref -> status dict-ready record
    binding_records: list[dict[str, object]] = field(default_factory=list)
    aggregated_from: dict[str, list[str]] = field(default_factory=dict)


def builtin_cluster_admin() -> Role:
    return Role(
        kind="ClusterRole",
        name="cluster-admin",
        rules=(
            Rule(
                api_groups=("*",),
                resources=("*",),
                verbs=("*",),
                origin="ClusterRole/cluster-admin",
            ),
        ),
        assumed_builtin=True,
    )


class Resolver:
    def __init__(self, loaded: LoadResult) -> None:
        self.loaded = loaded
        self.resolution = Resolution()
        self._effective_cache: dict[str, tuple[Rule, ...]] = {}
        self._sa_principals_cache: set[str] | None = None
        self._user_principals_cache: set[str] | None = None

    # -- aggregated clusterroles -----------------------------------------

    def effective_cluster_role_rules(self, name: str, _visited: frozenset[str]) -> tuple[Rule, ...]:
        if name in self._effective_cache and not _visited:
            return self._effective_cache[name]
        role = self.loaded.cluster_roles.get(name)
        if role is None:
            return ()
        visited = _visited | {name}
        rules: list[Rule] = list(role.rules)
        aggregated: list[str] = []
        for selector in role.selectors:
            for other_name in sorted(self.loaded.cluster_roles):
                if other_name in visited:
                    continue
                other = self.loaded.cluster_roles[other_name]
                if not selector.matches(other.labels):
                    continue
                visited = visited | {other_name}
                aggregated.append(other_name)
                for sub in self.effective_cluster_role_rules(other_name, visited):
                    rules.append(
                        Rule(
                            api_groups=sub.api_groups,
                            resources=sub.resources,
                            verbs=sub.verbs,
                            resource_names=sub.resource_names,
                            non_resource_urls=sub.non_resource_urls,
                            origin=f"{sub.origin} via aggregation into ClusterRole/{name}",
                            index=sub.index,
                        )
                    )
        result = tuple(rules)
        if not _visited:
            self._effective_cache[name] = result
            if aggregated:
                self.resolution.aggregated_from[name] = sorted(set(aggregated))
        return result

    def effective_role(self, role: Role) -> Role:
        if role.kind != "ClusterRole":
            return role
        return Role(
            kind=role.kind,
            name=role.name,
            namespace=role.namespace,
            rules=self.effective_cluster_role_rules(role.name, frozenset()),
            labels=role.labels,
            selectors=role.selectors,
            assumed_builtin=role.assumed_builtin,
        )

    # -- principal universe ------------------------------------------------

    def _sa_principals(self) -> set[str]:
        if self._sa_principals_cache is not None:
            return self._sa_principals_cache
        principals: set[str] = set()
        for sa in self.loaded.service_accounts:
            principals.add(sa.canonical)
        for pod in self.loaded.pods:
            principals.add(
                canonical_principal("ServiceAccount", pod.service_account, pod.namespace)
            )
        for binding in self.loaded.bindings:
            for subject in binding.subjects:
                if subject.kind == "ServiceAccount":
                    principals.add(
                        canonical_principal("ServiceAccount", subject.name, subject.namespace)
                    )
                elif subject.kind == "User":
                    match = _SA_USER_RE.match(subject.name)
                    if match:
                        principals.add(
                            canonical_principal("ServiceAccount", match.group(2), match.group(1))
                        )
        self._sa_principals_cache = principals
        return principals

    def _user_principals(self) -> set[str]:
        if self._user_principals_cache is not None:
            return self._user_principals_cache
        principals: set[str] = set()
        for binding in self.loaded.bindings:
            for subject in binding.subjects:
                if subject.kind == "User" and not _SA_USER_RE.match(subject.name):
                    principals.add(canonical_principal("User", subject.name))
        self._user_principals_cache = principals
        return principals

    def expand_subject(self, binding: Binding, subject) -> list[tuple[str, str]]:
        """Return (canonical principal, via_group) pairs for one subject."""
        if subject.kind == "ServiceAccount":
            return [(canonical_principal("ServiceAccount", subject.name, subject.namespace), "")]
        if subject.kind == "User":
            match = _SA_USER_RE.match(subject.name)
            if match:
                return [(canonical_principal("ServiceAccount", match.group(2), match.group(1)), "")]
            return [(canonical_principal("User", subject.name), "")]
        # Group
        group = subject.name
        sa_principals = self._sa_principals()
        if group == ALL_SERVICEACCOUNTS_GROUP:
            expanded = sorted(sa_principals)
            return [(name, group) for name in expanded] or [
                (canonical_principal("Group", group), "")
            ]
        ns_match = _SA_GROUP_NS_RE.match(group)
        if ns_match:
            wanted_ns = ns_match.group(1)
            expanded = sorted(
                name for name in sa_principals if name.startswith(f"serviceaccount:{wanted_ns}/")
            )
            return [(name, group) for name in expanded] or [
                (canonical_principal("Group", group), "")
            ]
        if group == AUTHENTICATED_GROUP:
            expanded = sorted(sa_principals | self._user_principals())
            return [(name, group) for name in expanded] or [
                (canonical_principal("Group", group), "")
            ]
        return [(canonical_principal("Group", group), "")]

    # -- main resolution -----------------------------------------------------

    def _lookup_role(self, binding: Binding) -> tuple[Role | None, str]:
        """Return (effective role, status). Status: ok|assumed|dangling|invalid."""
        if binding.role_ref_kind == "Role":
            if binding.kind == "ClusterRoleBinding":
                return None, "invalid"
            role = self.loaded.roles.get((binding.namespace, binding.role_ref_name))
            return (self.effective_role(role), "ok") if role else (None, "dangling")
        if binding.role_ref_kind == "ClusterRole":
            role = self.loaded.cluster_roles.get(binding.role_ref_name)
            if role is not None:
                return self.effective_role(role), "ok"
            if binding.role_ref_name == "cluster-admin":
                return builtin_cluster_admin(), "assumed"
            return None, "dangling"
        return None, "invalid"

    def resolve(self) -> Resolution:
        res = self.resolution
        # Warm aggregation provenance for every clusterrole.
        for name in sorted(self.loaded.cluster_roles):
            self.effective_cluster_role_rules(name, frozenset())

        known_sa = {sa.canonical for sa in self.loaded.service_accounts}
        known_pod_sa = {
            canonical_principal("ServiceAccount", pod.service_account, pod.namespace)
            for pod in self.loaded.pods
        }
        has_sa_list = len(self.loaded.service_accounts) > 0

        for binding in self.loaded.bindings:
            role, status = self._lookup_role(binding)
            scope_kind = "cluster" if binding.kind == "ClusterRoleBinding" else "namespace"
            scope_ns = "" if scope_kind == "cluster" else binding.namespace
            record: dict[str, object] = {
                "binding": binding.ref,
                "role_ref": f"{binding.role_ref_kind}/{binding.role_ref_name}",
                "status": status,
                "scope": "cluster" if scope_kind == "cluster" else f"namespace:{scope_ns}",
                "subjects": [],
            }
            if status == "invalid":
                res.findings.append(
                    Finding(
                        severity="MEDIUM",
                        code="INVALID_ROLE_REF",
                        subject=binding.ref,
                        message=(
                            f"{binding.ref} references "
                            f"{binding.role_ref_kind}/{binding.role_ref_name}, "
                            "which this binding kind cannot grant; no permissions were resolved "
                            "from it."
                        ),
                        evidence=(
                            f"roleRef kind={binding.role_ref_kind} name={binding.role_ref_name}",
                        ),
                        remediation=(
                            "Fix roleRef: RoleBindings may reference a Role or ClusterRole; "
                            "ClusterRoleBindings must reference a ClusterRole."
                        ),
                    )
                )
            elif status == "dangling":
                res.findings.append(
                    Finding(
                        severity="LOW",
                        code="DANGLING_ROLE_REF",
                        subject=binding.ref,
                        message=(
                            f"{binding.ref} references "
                            f"{binding.role_ref_kind}/{binding.role_ref_name}, "
                            "which is not present in the export; no permissions were resolved from "
                            "it."
                        ),
                        evidence=(
                            f"roleRef {binding.role_ref_kind}/{binding.role_ref_name} not found",
                        ),
                        remediation=(
                            "Check whether the export is complete; if the role truly does not "
                            "exist, remove the binding."
                        ),
                    )
                )
            elif status == "assumed":
                res.findings.append(
                    Finding(
                        severity="INFO",
                        code="ASSUMED_BUILTIN_ROLE",
                        subject=binding.ref,
                        message=(
                            f"{binding.ref} references ClusterRole/cluster-admin, which is absent "
                            "from the "
                            "export; assumed to be the built-in */*/* role. Verify against the "
                            "live cluster."
                        ),
                        evidence=("ClusterRole/cluster-admin object not in export",),
                        remediation="Include clusterroles in the export to remove the assumption.",
                    )
                )
            for subject in binding.subjects:
                expanded = self.expand_subject(binding, subject)
                record_subjects: list[str] = list(record["subjects"])  # type: ignore[arg-type]
                for canonical, via_group in expanded:
                    record_subjects.append(canonical)
                    res.principals.add(canonical)
                    if role is not None:
                        for rule in role.rules:
                            effective_rule = _filter_rule_for_scope(rule, scope_kind)
                            if effective_rule is None:
                                continue
                            res.grants.append(
                                Grant(
                                    principal=canonical,
                                    scope_kind=scope_kind,
                                    scope_namespace=scope_ns,
                                    binding=binding,
                                    role=role,
                                    rule=effective_rule,
                                    via_group=via_group,
                                )
                            )
                if (
                    subject.kind == "Group"
                    and role is not None
                    and expanded != [(canonical_principal("Group", subject.name), "")]
                ):
                    group_principal = canonical_principal("Group", subject.name)
                    for rule in role.rules:
                        effective_rule = _filter_rule_for_scope(rule, scope_kind)
                        if effective_rule is None:
                            continue
                        res.group_grants.append(
                            Grant(
                                principal=group_principal,
                                scope_kind=scope_kind,
                                scope_namespace=scope_ns,
                                binding=binding,
                                role=role,
                                rule=effective_rule,
                                via_group="",
                            )
                        )
                record["subjects"] = record_subjects
                if (
                    subject.kind == "ServiceAccount"
                    and has_sa_list
                    and canonical_principal("ServiceAccount", subject.name, subject.namespace)
                    not in known_sa
                    and canonical_principal("ServiceAccount", subject.name, subject.namespace)
                    not in known_pod_sa
                ):
                    res.findings.append(
                        Finding(
                            severity="LOW",
                            code="DANGLING_SA_SUBJECT",
                            subject=binding.ref,
                            message=(
                                f"{binding.ref} grants to ServiceAccount "
                                f"{subject.namespace}/{subject.name}, "
                                "which is not in the export's service account list."
                            ),
                            evidence=(
                                f"subject ServiceAccount/{subject.namespace}/{subject.name}",
                            ),
                            remediation=(
                                "Check export completeness, or delete the stale subject if the "
                                "account is gone."
                            ),
                        )
                    )
            res.binding_records.append(record)
        return res


def resolve(loaded: LoadResult) -> Resolution:
    return Resolver(loaded).resolve()
