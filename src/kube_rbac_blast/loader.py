"""Load Kubernetes objects from kubectl JSON/YAML exports.

Accepted inputs, per path given on the command line:
- a single JSON or YAML file (one object, a ``kind: *List`` wrapper, a
  generic ``kind: List``, or a top-level JSON array),
- a directory, read recursively for ``*.json`` / ``*.yaml`` / ``*.yml``,
- a ``.zip`` archive containing such files,
- ``-`` for standard input.

Only Role, ClusterRole, RoleBinding, ClusterRoleBinding, ServiceAccount
and Pod objects are modelled. Other kinds are counted and ignored, except
Secret objects, which are scanned for token material so it can be flagged
and dropped. Values of token-like fields are never kept or printed.
"""

from __future__ import annotations

import json
import sys
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path

from kube_rbac_blast.model import (
    Binding,
    Finding,
    Pod,
    Role,
    Rule,
    Selector,
    ServiceAccount,
    Subject,
)

try:
    import yaml
except ImportError:  # pragma: no cover - exercised only without PyYAML
    yaml = None  # type: ignore[assignment]

NAMESPACED_KINDS = {"Role", "RoleBinding", "ServiceAccount", "Pod"}
KNOWN_KINDS = NAMESPACED_KINDS | {"ClusterRole", "ClusterRoleBinding", "Secret"}

# Exports are read fully into memory (and zip entries are decompressed), so
# refuse implausibly large inputs with one clear error instead of trying.
MAX_INPUT_BYTES = 64 * 1024 * 1024

# Top-level documents converted per file. YAML anchors can alias one subtree
# many times over, so a small file can otherwise expand into millions of
# conversions; stop with one parse finding instead.
MAX_DOCUMENT_STEPS = 200_000


class _TooManyDocuments(Exception):
    pass


@dataclass
class LoadResult:
    roles: dict[tuple[str, str], Role] = field(default_factory=dict)  # (ns, name)
    cluster_roles: dict[str, Role] = field(default_factory=dict)
    bindings: list[Binding] = field(default_factory=list)
    service_accounts: list[ServiceAccount] = field(default_factory=list)
    pods: list[Pod] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)
    files_read: int = 0
    objects_seen: int = 0
    sources: list[str] = field(default_factory=list)

    def add_finding(self, finding: Finding) -> None:
        # One root finding per distinct problem: a file full of scalar
        # entries otherwise repeats the identical malformed finding.
        key = (finding.severity, finding.code, finding.subject, finding.message, finding.evidence)
        if any(
            (other.severity, other.code, other.subject, other.message, other.evidence) == key
            for other in self.findings
        ):
            return
        self.findings.append(finding)


@dataclass(frozen=True)
class _Source:
    label: str
    text: str


class InputError(Exception):
    """Raised when no usable input can be read at all."""


def _is_str_list(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _str_list(value: object) -> tuple[str, ...]:
    if _is_str_list(value):
        return tuple(value)  # type: ignore[arg-type]
    return ()


def _contains_token_material(obj: object) -> bool:
    """True if a parsed object carries token-shaped material.

    Only key names are inspected. Values are never copied anywhere. The
    walk is iterative and visits each container once, so YAML aliases that
    reference the same subtree repeatedly cannot make it exponential.
    """
    seen: set[int] = set()
    stack: list[object] = [obj]
    while stack:
        current = stack.pop()
        if isinstance(current, dict):
            if id(current) in seen:
                continue
            seen.add(id(current))
            for key, value in current.items():
                lowered = str(key).lower()
                if lowered == "token" and isinstance(value, str) and value:
                    return True
                if lowered in ("data", "stringdata") and isinstance(value, dict):
                    # ca.crt/tls.* alone would be noise for RBAC purposes;
                    # only an actual token key counts.
                    if any(
                        str(k).lower() == "token" and isinstance(v, str) and v
                        for k, v in value.items()
                    ):
                        return True
                stack.append(value)
        elif isinstance(current, list):
            if id(current) in seen:
                continue
            seen.add(id(current))
            stack.extend(current)
    return False


class _Loader:
    def __init__(self, default_namespace: str = "") -> None:
        self.result = LoadResult()
        self.default_namespace = default_namespace
        self._document_steps = 0

    # -- findings -------------------------------------------------------

    def malformed(self, source: str, label: str, detail: str) -> None:
        self.result.add_finding(
            Finding(
                severity="MEDIUM",
                code="MALFORMED_OBJECT",
                subject=label,
                message=(
                    f"{label} in {source} could not be read as a Kubernetes object; it was skipped."
                ),
                evidence=(detail,),
                remediation=(
                    "Re-export this object with kubectl and check the export for truncation or "
                    "edits."
                ),
            )
        )

    # -- object conversion ----------------------------------------------

    def _metadata(self, obj: dict, source: str, kind: str) -> tuple[str, str, dict] | None:
        meta = obj.get("metadata")
        if not isinstance(meta, dict):
            self.malformed(source, kind, "metadata is missing or not an object")
            return None
        name = meta.get("name")
        if not isinstance(name, str) or not name:
            self.malformed(source, kind, "metadata.name is missing")
            return None
        namespace = meta.get("namespace", "")
        if kind in NAMESPACED_KINDS:
            if not isinstance(namespace, str) or not namespace:
                if self.default_namespace:
                    namespace = self.default_namespace
                else:
                    self.malformed(
                        source,
                        f"{kind}/{name}",
                        "metadata.namespace is missing for a namespaced object",
                    )
                    return None
        labels: dict[str, str] = {}
        raw_labels = meta.get("labels")
        if isinstance(raw_labels, dict):
            # Label selectors only match string pairs; never coerce other
            # types into strings that could match by accident.
            labels = {
                k: v
                for k, v in raw_labels.items()
                if isinstance(k, str) and isinstance(v, str)
            }
        return name, namespace if isinstance(namespace, str) else "", labels

    def _parse_rule(self, raw: object, source: str, label: str, index: int) -> Rule | None:
        if not isinstance(raw, dict):
            self.malformed(source, label, f"rules[{index}] is not an object")
            return None
        for key in ("apiGroups", "resources", "verbs", "resourceNames", "nonResourceURLs"):
            if key in raw and not _is_str_list(raw[key]):
                self.malformed(source, label, f"rules[{index}].{key} is not a list of strings")
                return None
        return Rule(
            api_groups=_str_list(raw.get("apiGroups")),
            resources=_str_list(raw.get("resources")),
            verbs=_str_list(raw.get("verbs")),
            resource_names=_str_list(raw.get("resourceNames")),
            non_resource_urls=_str_list(raw.get("nonResourceURLs")),
            index=index,
        )

    def _parse_selector(self, raw: object) -> Selector | None:
        if not isinstance(raw, dict):
            return None
        match_labels = raw.get("matchLabels", {})
        if not isinstance(match_labels, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in match_labels.items()
        ):
            return None
        expressions: list[tuple[str, str, tuple[str, ...]]] = []
        raw_exprs = raw.get("matchExpressions", [])
        if not isinstance(raw_exprs, list):
            return None
        for expr in raw_exprs:
            if not isinstance(expr, dict):
                return None
            key, operator = expr.get("key"), expr.get("operator")
            values = expr.get("values", [])
            if (
                not isinstance(key, str)
                or not isinstance(operator, str)
                or not _is_str_list(values)
            ):
                return None
            expressions.append((key, operator, tuple(values)))
        return Selector(
            match_labels=tuple(sorted(match_labels.items())),
            match_expressions=tuple(expressions),
        )

    def convert_role(self, obj: dict, source: str, kind: str) -> None:
        parsed = self._metadata(obj, source, kind)
        if parsed is None:
            return
        name, namespace, labels = parsed
        label = f"ClusterRole/{name}" if kind == "ClusterRole" else f"Role/{namespace}/{name}"
        raw_rules = obj.get("rules", [])
        if not isinstance(raw_rules, list):
            self.malformed(source, label, "rules is not a list")
            return
        rules: list[Rule] = []
        for index, raw in enumerate(raw_rules):
            rule = self._parse_rule(raw, source, label, index)
            if rule is not None:
                rules.append(
                    Rule(
                        api_groups=rule.api_groups,
                        resources=rule.resources,
                        verbs=rule.verbs,
                        resource_names=rule.resource_names,
                        non_resource_urls=rule.non_resource_urls,
                        origin=label,
                        index=index,
                    )
                )
        selectors: list[Selector] = []
        aggregation = obj.get("aggregationRule")
        if aggregation is not None:
            if not isinstance(aggregation, dict):
                self.malformed(source, label, "aggregationRule is not an object")
            else:
                raw_selectors = aggregation.get("clusterRoleSelectors", [])
                if not isinstance(raw_selectors, list):
                    self.malformed(
                        source, label, "aggregationRule.clusterRoleSelectors is not a list"
                    )
                else:
                    for raw_sel in raw_selectors:
                        selector = self._parse_selector(raw_sel)
                        if selector is None:
                            self.malformed(
                                source,
                                label,
                                "aggregationRule.clusterRoleSelectors entry is malformed; "
                                "selector ignored",
                            )
                        else:
                            selectors.append(selector)
        role = Role(
            kind=kind,
            name=name,
            namespace=namespace if kind == "Role" else "",
            rules=tuple(rules),
            labels=labels,
            selectors=tuple(selectors),
        )
        if kind == "Role":
            self.result.roles[(namespace, name)] = role
        else:
            self.result.cluster_roles[name] = role

    def convert_binding(self, obj: dict, source: str, kind: str) -> None:
        parsed = self._metadata(obj, source, kind)
        if parsed is None:
            return
        name, namespace, _labels = parsed
        label = (
            f"ClusterRoleBinding/{name}"
            if kind == "ClusterRoleBinding"
            else f"RoleBinding/{namespace}/{name}"
        )
        role_ref = obj.get("roleRef")
        if not isinstance(role_ref, dict):
            self.malformed(source, label, "roleRef is missing")
            return
        ref_kind, ref_name = role_ref.get("kind"), role_ref.get("name")
        if (
            not isinstance(ref_kind, str)
            or not ref_kind
            or not isinstance(ref_name, str)
            or not ref_name
        ):
            self.malformed(source, label, "roleRef.kind and roleRef.name must be non-empty strings")
            return
        if "apiGroup" in role_ref and role_ref["apiGroup"] != "rbac.authorization.k8s.io":
            self.malformed(source, label, "roleRef.apiGroup is not rbac.authorization.k8s.io")
            return
        raw_subjects = obj.get("subjects", [])
        if not isinstance(raw_subjects, list):
            self.malformed(source, label, "subjects is not a list")
            return
        subjects: list[Subject] = []
        for index, raw in enumerate(raw_subjects):
            if not isinstance(raw, dict):
                self.malformed(
                    source, label, f"subjects[{index}] is not an object; subject skipped"
                )
                continue
            subj_kind, subj_name = raw.get("kind"), raw.get("name")
            if (
                not isinstance(subj_kind, str)
                or subj_kind not in ("ServiceAccount", "User", "Group")
                or not isinstance(subj_name, str)
                or not subj_name
            ):
                self.malformed(
                    source, label, f"subjects[{index}] has no usable kind/name; subject skipped"
                )
                continue
            if "apiGroup" in raw:
                expected_group = (
                    "" if subj_kind == "ServiceAccount" else "rbac.authorization.k8s.io"
                )
                if raw["apiGroup"] != expected_group:
                    self.malformed(
                        source,
                        label,
                        f"subjects[{index}].apiGroup does not match kind {subj_kind}; skipped",
                    )
                    continue
            subj_ns = raw.get("namespace", "")
            if subj_kind == "ServiceAccount" and (
                "/" in subj_name or ":" in subj_name
            ):
                self.malformed(
                    source, label, f"subjects[{index}] has an unusable ServiceAccount name; skipped"
                )
                continue
            if subj_kind == "ServiceAccount":
                if isinstance(subj_ns, str) and ("/" in subj_ns or ":" in subj_ns):
                    self.malformed(
                        source,
                        label,
                        f"subjects[{index}] has an unusable ServiceAccount namespace; skipped",
                    )
                    continue
                if not isinstance(subj_ns, str) or not subj_ns:
                    if kind == "RoleBinding":
                        subj_ns = namespace
                    else:
                        self.malformed(
                            source,
                            label,
                            f"subjects[{index}] is a ServiceAccount without namespace in a "
                            "ClusterRoleBinding; subject skipped",
                        )
                        continue
            subject = Subject(
                kind=subj_kind,
                name=subj_name,
                namespace=subj_ns if isinstance(subj_ns, str) else "",
            )
            if subject not in subjects:
                subjects.append(subject)
        binding = Binding(
            kind=kind,
            name=name,
            namespace=namespace if kind == "RoleBinding" else "",
            role_ref_kind=ref_kind,
            role_ref_name=ref_name,
            subjects=tuple(subjects),
        )
        # Overlapping exports often repeat the same binding object; keep
        # one copy so its grants are not counted twice.
        if binding not in self.result.bindings:
            self.result.bindings.append(binding)

    def convert_service_account(self, obj: dict, source: str) -> None:
        parsed = self._metadata(obj, source, "ServiceAccount")
        if parsed is None:
            return
        name, namespace, _labels = parsed
        automount = obj.get("automountServiceAccountToken")
        if automount is not None and not isinstance(automount, bool):
            self.malformed(
                source,
                f"ServiceAccount/{namespace}/{name}",
                "automountServiceAccountToken is not a boolean; treated as unset",
            )
            automount = None
        candidate = ServiceAccount(name=name, namespace=namespace, automount_token=automount)
        if not any(
            sa.namespace == namespace and sa.name == name
            for sa in self.result.service_accounts
        ):
            self.result.service_accounts.append(candidate)

    def convert_pod(self, obj: dict, source: str) -> None:
        parsed = self._metadata(obj, source, "Pod")
        if parsed is None:
            return
        name, namespace, _labels = parsed
        spec = obj.get("spec", {})
        if spec is None:
            spec = {}
        if not isinstance(spec, dict):
            self.malformed(source, f"Pod/{namespace}/{name}", "spec is not an object")
            return
        sa_name = spec.get("serviceAccountName") or spec.get("serviceAccount")
        explicit = sa_name is not None
        if isinstance(sa_name, str) and ("/" in sa_name or ":" in sa_name):
            self.malformed(
                source, f"Pod/{namespace}/{name}", "spec.serviceAccountName is not a usable name"
            )
            return
        if sa_name is not None and not isinstance(sa_name, str):
            self.malformed(
                source, f"Pod/{namespace}/{name}", "spec.serviceAccountName is not a string"
            )
            return
        automount = spec.get("automountServiceAccountToken")
        if automount is not None and not isinstance(automount, bool):
            self.malformed(
                source,
                f"Pod/{namespace}/{name}",
                "spec.automountServiceAccountToken is not a boolean; treated as unset",
            )
            automount = None
        if any(pod.namespace == namespace and pod.name == name for pod in self.result.pods):
            return
        self.result.pods.append(
            Pod(
                name=name,
                namespace=namespace,
                service_account=sa_name if isinstance(sa_name, str) and sa_name else "default",
                service_account_explicit=explicit,
                automount_token=automount,
            )
        )

    def convert(self, obj: object, source: str) -> None:
        if not isinstance(obj, dict):
            self.malformed(source, "object", "top-level entry is not a JSON/YAML object")
            return
        kind = obj.get("kind")
        self.result.objects_seen += 1
        if not isinstance(kind, str) or not kind:
            self.malformed(source, "object", "kind is missing")
            return
        self.result.counts[kind] = self.result.counts.get(kind, 0) + 1
        if kind in KNOWN_KINDS and "apiVersion" in obj:
            api_version = obj["apiVersion"]
            if kind in ("Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"):
                version_ok = isinstance(api_version, str) and api_version.startswith(
                    "rbac.authorization.k8s.io/"
                )
            else:
                version_ok = api_version == "v1"
            if not version_ok:
                self.malformed(source, kind, "apiVersion does not match kind")
                return
        if kind == "Secret":
            meta = obj.get("metadata") if isinstance(obj.get("metadata"), dict) else {}
            secret_name = meta.get("name") if isinstance(meta.get("name"), str) else "?"
            if _contains_token_material(obj):
                self.result.add_finding(
                    Finding(
                        severity="LOW",
                        code="TOKEN_MATERIAL_IN_EXPORT",
                        subject=f"Secret/{secret_name}",
                        message=(
                            "Export contains Secret token material; it was ignored and is not "
                            "printed."
                        ),
                        evidence=(
                            "token material present under data/stringData; dropped by the loader",
                        ),
                        remediation=(
                            "Treat the export as sensitive, rotate any SA token it contains, and "
                            "re-export without Secret objects."
                        ),
                    )
                )
            return
        if kind not in KNOWN_KINDS:
            return
        if _contains_token_material(obj) and kind in ("ServiceAccount", "Pod"):
            meta = obj.get("metadata") if isinstance(obj.get("metadata"), dict) else {}
            obj_name = meta.get("name") if isinstance(meta.get("name"), str) else "?"
            self.result.add_finding(
                Finding(
                    severity="LOW",
                    code="TOKEN_MATERIAL_IN_EXPORT",
                    subject=f"{kind}/{obj_name}",
                    message=(
                        "Export contains token material on this object; it was ignored and is not "
                        "printed."
                    ),
                    evidence=("token-shaped field present; dropped by the loader",),
                    remediation=(
                        "Treat the export as sensitive and rotate the token if it was live."
                    ),
                )
            )
        if kind in ("Role", "ClusterRole"):
            self.convert_role(obj, source, kind)
        elif kind in ("RoleBinding", "ClusterRoleBinding"):
            self.convert_binding(obj, source, kind)
        elif kind == "ServiceAccount":
            self.convert_service_account(obj, source)
        elif kind == "Pod":
            self.convert_pod(obj, source)

    def convert_document(self, data: object, source: str) -> None:
        self._document_steps += 1
        if self._document_steps > MAX_DOCUMENT_STEPS:
            raise _TooManyDocuments
        if isinstance(data, list):
            for item in data:
                if (
                    isinstance(item, dict)
                    and isinstance(item.get("kind"), str)
                    and item["kind"].endswith("List")
                ):
                    self.convert_document(item, source)
                else:
                    self.convert(item, source)
            return
        if isinstance(data, dict):
            kind = data.get("kind")
            if isinstance(kind, str) and (kind == "List" or kind.endswith("List")):
                items = data.get("items")
                if not isinstance(items, list):
                    self.malformed(source, kind, "items is missing or not a list")
                    return
                for item in items:
                    self.convert_document(item, source)
                return
            self.convert(data, source)
            return
        if data is None:
            return
        self.malformed(source, "document", "document is not an object, list, or *List wrapper")

    def load_text(self, text: str, source: str) -> None:
        # Deeply nested input can exhaust the parser/converter recursion;
        # that is one parse finding, not a traceback.
        try:
            self._load_text_inner(text, source)
        except _TooManyDocuments:
            self.result.add_finding(
                Finding(
                    severity="MEDIUM",
                    code="PARSE_ERROR",
                    subject=source,
                    message=(
                        f"File {source} expands to too many nested entries to convert; "
                        "conversion of this file stopped where the limit was reached."
                    ),
                    evidence=(f"document step limit {MAX_DOCUMENT_STEPS} exceeded",),
                    remediation="Re-export the file with kubectl -o json and retry.",
                )
            )
        except RecursionError:
            self.result.add_finding(
                Finding(
                    severity="MEDIUM",
                    code="PARSE_ERROR",
                    subject=source,
                    message=f"File {source} is nested too deeply to parse; it was skipped.",
                    evidence=("RecursionError while parsing",),
                    remediation="Re-export the file with kubectl -o json and retry.",
                )
            )

    def _load_text_inner(self, text: str, source: str) -> None:
        self._document_steps = 0
        self.result.sources.append(source)
        stripped = text.strip()
        if not stripped:
            return
        # JSON first: kubectl -o json is the primary expected format.
        try:
            self.convert_document(json.loads(stripped), source)
            return
        except (json.JSONDecodeError, ValueError):
            pass
        # NDJSON / concatenated JSON objects, one per line.
        lines = [line for line in stripped.splitlines() if line.strip()]
        if len(lines) > 1:
            parsed_lines: list[object] = []
            ok = True
            for line in lines:
                try:
                    parsed_lines.append(json.loads(line))
                except (json.JSONDecodeError, ValueError):
                    ok = False
                    break
            if ok:
                for entry in parsed_lines:
                    self.convert_document(entry, source)
                return
        if yaml is not None:
            try:
                docs = list(yaml.safe_load_all(stripped))
            except Exception as exc:  # yaml.YAMLError and friends
                self.result.add_finding(
                    Finding(
                        severity="MEDIUM",
                        code="PARSE_ERROR",
                        subject=source,
                        message=(
                            f"File {source} could not be parsed as JSON or YAML; it was skipped."
                        ),
                        evidence=(f"{type(exc).__name__}: {exc}",),
                        remediation="Re-export the file with kubectl -o json and retry.",
                    )
                )
                return
            for doc in docs:
                self.convert_document(doc, source)
            return
        self.result.add_finding(
            Finding(
                severity="MEDIUM",
                code="PARSE_ERROR",
                subject=source,
                message=f"File {source} is not valid JSON (YAML support requires PyYAML).",
                evidence=("JSON decode failed",),
                remediation="Re-export with kubectl -o json, or install the yaml extra dependency.",
            )
        )

    def load_source(self, source: _Source) -> None:
        self.result.files_read += 1
        self.load_text(source.text, source.label)


def _decode_bytes(raw: bytes) -> str:
    # Sniff a BOM so exports redirected in Windows PowerShell (UTF-16LE)
    # and other UTF-16/32 writers parse like the UTF-8 originals.
    if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return raw.decode("utf-32", errors="replace")
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig", errors="replace")
    return raw.decode("utf-8", errors="replace")


def _check_size(label: str, size: int) -> None:
    if size > MAX_INPUT_BYTES:
        raise InputError(
            f"input too large ({size} bytes, limit {MAX_INPUT_BYTES}): {label}"
        )


def _read_directory(path: Path) -> list[_Source]:
    sources: list[_Source] = []
    try:
        children = sorted(path.rglob("*"))
    except OSError as exc:
        raise InputError(f"cannot list directory {path}: {exc}") from exc
    for child in children:
        if child.is_file() and child.suffix.lower() in (".json", ".yaml", ".yml"):
            _check_size(str(child), child.stat().st_size)
            try:
                text = _decode_bytes(child.read_bytes())
            except OSError as exc:
                raise InputError(f"cannot read {child}: {exc}") from exc
            sources.append(_Source(label=str(child), text=text))
    return sources


def _read_zip(path: Path) -> list[_Source]:
    sources: list[_Source] = []
    try:
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                if Path(info.filename).suffix.lower() in (".json", ".yaml", ".yml"):
                    _check_size(f"{path}!{info.filename}", info.file_size)
                    raw = archive.read(info.filename)
                    sources.append(
                        _Source(
                            label=f"{path}!{info.filename}",
                            text=_decode_bytes(raw),
                        )
                    )
    except InputError:
        raise
    except (
        zipfile.BadZipFile,
        OSError,
        RuntimeError,
        NotImplementedError,
        zipfile.LargeZipFile,
        zlib.error,
        EOFError,
    ) as exc:
        raise InputError(f"cannot read zip archive {path}: {exc}") from exc
    return sources


def _read_stdin() -> str:
    buffer = getattr(sys.stdin, "buffer", None)
    if buffer is not None:
        raw = buffer.read(MAX_INPUT_BYTES + 1)
        _check_size("<stdin>", len(raw))
        return _decode_bytes(raw)
    text = sys.stdin.read(MAX_INPUT_BYTES + 1)
    _check_size("<stdin>", len(text))
    return text


def load_inputs(inputs: list[str], default_namespace: str = "") -> LoadResult:
    loader = _Loader(default_namespace=default_namespace)
    total_sources = 0
    for raw in inputs:
        if raw == "-":
            loader.load_source(_Source(label="<stdin>", text=_read_stdin()))
            total_sources += 1
            continue
        path = Path(raw)
        if not path.exists():
            raise InputError(f"input not found: {raw}")
        if path.is_dir():
            sources = _read_directory(path)
            if not sources:
                raise InputError(f"no .json/.yaml/.yml files found under directory: {raw}")
            for source in sources:
                loader.load_source(source)
            total_sources += len(sources)
        elif path.suffix.lower() == ".zip":
            sources = _read_zip(path)
            if not sources:
                raise InputError(f"no .json/.yaml/.yml files found in zip archive: {raw}")
            for source in sources:
                loader.load_source(source)
            total_sources += len(sources)
        elif path.is_file():
            _check_size(str(path), path.stat().st_size)
            try:
                text = _decode_bytes(path.read_bytes())
            except OSError as exc:
                raise InputError(f"cannot read {path}: {exc}") from exc
            loader.load_source(_Source(label=str(path), text=text))
            total_sources += 1
        else:
            raise InputError(f"input is neither a file nor a directory: {raw}")
    if total_sources == 0:
        raise InputError("no input files were read")
    return loader.result
