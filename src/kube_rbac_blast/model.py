"""Data model for Kubernetes RBAC objects and resolved grants."""

from __future__ import annotations

from dataclasses import dataclass, field

SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

# Verbs for which the apiserver does not apply a resourceNames restriction
# in the way a reader would expect: the request operates on a collection
# (list/watch/deletecollection) or on an object whose name may not exist
# yet (create on a collection). A rule that lists these verbs together
# with resourceNames therefore grants more than the named resources.
# The exception is create on a subresource (for example
# serviceaccounts/token or pods/exec): the parent object name is in the
# request URL, so it is known at authorization time and resourceNames
# does restrict it.
RESOURCE_NAMES_IGNORED_VERBS = frozenset({"list", "watch", "create", "deletecollection"})

# Built-in resources that exist at cluster scope. A RoleBinding cannot grant
# them: its permissions apply only inside its own namespace, and these
# objects have no namespace. Subresources count with their base resource,
# so "nodes/proxy" is cluster-scoped because "nodes" is. Custom resources
# are not listed: their scope is defined by the CRD, which an RBAC export
# does not contain.
CLUSTER_SCOPED_RESOURCES = frozenset(
    {
        "namespaces",
        "nodes",
        "persistentvolumes",
        "clusterroles",
        "clusterrolebindings",
        "customresourcedefinitions",
        "storageclasses",
        "ingressclasses",
        "priorityclasses",
        "runtimeclasses",
        "mutatingwebhookconfigurations",
        "validatingwebhookconfigurations",
        "certificatesigningrequests",
        "csidrivers",
        "csinodes",
        "apiservices",
        "flowschemas",
        "prioritylevelconfigurations",
        "tokenreviews",
        "subjectaccessreviews",
        "selfsubjectaccessreviews",
        "selfsubjectrulesreviews",
        "clustertrustbundles",
        "componentstatuses",
        "volumeattachments",
        "csistoragecapacities",
        "validatingadmissionpolicies",
        "validatingadmissionpolicybindings",
        "deviceclasses",
        "resourceslices",
        # Pseudo-resources checked by impersonation and CSR signing. They
        # have no namespace, so a RoleBinding cannot grant them; the
        # serviceaccounts impersonation target is the exception because
        # serviceaccounts itself is namespaced.
        "users",
        "groups",
        "uids",
        "signers",
    }
)


def is_cluster_scoped_resource(resource: str) -> bool:
    return resource.split("/", 1)[0] in CLUSTER_SCOPED_RESOURCES


def severity_at_least(severity: str, minimum: str) -> bool:
    return SEVERITY_RANK.get(severity, 0) >= SEVERITY_RANK.get(minimum, 0)


@dataclass(frozen=True)
class Rule:
    api_groups: tuple[str, ...] = ()
    resources: tuple[str, ...] = ()
    verbs: tuple[str, ...] = ()
    resource_names: tuple[str, ...] = ()
    non_resource_urls: tuple[str, ...] = ()
    origin: str = ""  # e.g. "ClusterRole/secret-reader" or aggregated provenance
    index: int = 0

    def _matches(self, values: tuple[str, ...], wanted: str) -> bool:
        return "*" in values or wanted in values

    def matches(self, verb: str, resource: str, api_group: str = "") -> bool:
        return (
            self._matches(self.verbs, verb)
            and self._matches(self.resources, resource)
            and self._matches(self.api_groups, api_group)
        )

    def matches_resource_name(
        self, verb: str, name: str | None, resource: str = ""
    ) -> bool:
        """Whether this rule covers an object with ``name`` for ``verb``.

        resourceNames restricts get/update/patch/delete to the named
        objects, so an unnamed request (name is None) is not covered by a
        restricted rule for those verbs -- including when the rule's verb
        list contains "*". For list/watch/create/deletecollection the
        restriction is ignored by the apiserver, so any name is covered,
        except create on a subresource: there the parent name is in the
        request URL (serviceaccounts/token, pods/exec), so it is known
        at authorization time and the restriction applies.
        """
        if not self.resource_names:
            return True
        if verb in RESOURCE_NAMES_IGNORED_VERBS:
            if not (verb == "create" and "/" in resource):
                return True
        if name is None:
            return False
        return name in self.resource_names

    def is_wildcard_all(self) -> bool:
        return (
            "*" in self.verbs
            and "*" in self.resources
            and "*" in self.api_groups
            and not self.resource_names
        )

    def describe(self) -> str:
        def fmt(values: tuple[str, ...], empty: str = "-") -> str:
            if not values:
                return empty
            rendered = ['""' if value == "" else value for value in values]
            return "[" + ", ".join(rendered) + "]"

        parts = [
            f"apiGroups={fmt(self.api_groups)}",
            f"resources={fmt(self.resources)}",
            f"verbs={fmt(self.verbs)}",
        ]
        if self.resource_names:
            parts.append(f"resourceNames={fmt(self.resource_names)}")
        if self.non_resource_urls:
            parts.append(f"nonResourceURLs={fmt(self.non_resource_urls)}")
        return " ".join(parts)


@dataclass(frozen=True)
class Selector:
    match_labels: tuple[tuple[str, str], ...] = ()
    match_expressions: tuple[tuple[str, str, tuple[str, ...]], ...] = ()

    def matches(self, labels: dict[str, str]) -> bool:
        for key, value in self.match_labels:
            if labels.get(key) != value:
                return False
        for key, operator, values in self.match_expressions:
            present = key in labels
            if operator == "In":
                if not present or labels[key] not in values:
                    return False
            elif operator == "NotIn":
                if present and labels[key] in values:
                    return False
            elif operator == "Exists":
                if not present:
                    return False
            elif operator == "DoesNotExist":
                if present:
                    return False
            else:
                return False
        return True


@dataclass(frozen=True)
class Role:
    kind: str  # Role | ClusterRole
    name: str
    namespace: str = ""
    rules: tuple[Rule, ...] = ()
    labels: dict[str, str] = field(default_factory=dict)
    selectors: tuple[Selector, ...] = ()
    assumed_builtin: bool = False

    @property
    def ref(self) -> str:
        if self.kind == "Role":
            return f"Role/{self.namespace}/{self.name}"
        return f"ClusterRole/{self.name}"


@dataclass(frozen=True)
class Subject:
    kind: str  # ServiceAccount | User | Group
    name: str
    namespace: str = ""  # ServiceAccount only


@dataclass(frozen=True)
class Binding:
    kind: str  # RoleBinding | ClusterRoleBinding
    name: str
    namespace: str = ""  # RoleBinding only; "" for cluster-scoped
    role_ref_kind: str = ""
    role_ref_name: str = ""
    subjects: tuple[Subject, ...] = ()

    @property
    def ref(self) -> str:
        if self.kind == "RoleBinding":
            return f"RoleBinding/{self.namespace}/{self.name}"
        return f"ClusterRoleBinding/{self.name}"


@dataclass(frozen=True)
class ServiceAccount:
    name: str
    namespace: str
    automount_token: bool | None = None  # None = not set on the account

    @property
    def canonical(self) -> str:
        return f"serviceaccount:{self.namespace}/{self.name}"


@dataclass(frozen=True)
class Pod:
    name: str
    namespace: str
    service_account: str = "default"
    service_account_explicit: bool = True
    automount_token: bool | None = None  # None = not set in export

    @property
    def ref(self) -> str:
        return f"Pod/{self.namespace}/{self.name}"


def canonical_principal(kind: str, name: str, namespace: str = "") -> str:
    if kind == "ServiceAccount":
        return f"serviceaccount:{namespace}/{name}"
    if kind == "User":
        return f"user:{name}"
    return f"group:{name}"


def principal_display(canonical: str) -> str:
    if canonical.startswith("serviceaccount:"):
        return canonical[len("serviceaccount:") :]
    return canonical


@dataclass(frozen=True)
class Grant:
    principal: str  # canonical
    scope_kind: str  # cluster | namespace
    scope_namespace: str = ""
    binding: Binding | None = None
    role: Role | None = None
    rule: Rule | None = None
    via_group: str = ""  # original group subject when expanded, else ""

    @property
    def scope_label(self) -> str:
        if self.scope_kind == "cluster":
            return "cluster"
        return f"namespace:{self.scope_namespace}"

    def evidence(self) -> str:
        parts = []
        if self.binding is not None:
            parts.append(self.binding.ref)
        if self.role is not None:
            parts.append(f"-> {self.role.ref}")
            if self.role.assumed_builtin:
                parts.append("(assumed built-in cluster-admin; role object absent from export)")
        if self.rule is not None:
            if (
                self.rule.origin
                and self.role is not None
                and f"/{self.role.name}" not in self.rule.origin
            ):
                parts.append(f"[{self.rule.origin}]")
            parts.append(self.rule.describe())
        if self.via_group:
            parts.append(f"(expanded from Group/{self.via_group})")
        return " ".join(parts)


@dataclass(frozen=True)
class Finding:
    severity: str
    code: str
    subject: str
    message: str
    evidence: tuple[str, ...] = ()
    remediation: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "severity": self.severity,
            "code": self.code,
            "subject": self.subject,
            "message": self.message,
            "evidence": list(self.evidence),
            "remediation": self.remediation,
        }


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.code, f.subject, f.message),
    )
