"""Two-export diff over resolved grants, findings, bindings, and Pods."""

from __future__ import annotations

from dataclasses import dataclass

from kube_rbac_blast.model import SEVERITY_RANK, Finding, Grant, principal_display


def _capability_key(grant: Grant) -> tuple:
    """Capability identity: what the grant allows, not which binding gave it."""
    rule = grant.rule
    return (
        grant.principal,
        grant.scope_kind,
        grant.scope_namespace,
        tuple(sorted(rule.api_groups)) if rule else (),
        tuple(sorted(rule.resources)) if rule else (),
        tuple(sorted(rule.verbs)) if rule else (),
        tuple(sorted(rule.resource_names)) if rule else (),
        tuple(sorted(rule.non_resource_urls)) if rule else (),
    )


def _grant_map(grants) -> dict[tuple, Grant]:
    chosen: dict[tuple, Grant] = {}
    for grant in sorted(grants, key=lambda g: (g.principal, g.evidence())):
        chosen.setdefault(_capability_key(grant), grant)
    return chosen


@dataclass
class DiffResult:
    gained_grants: list[Grant]
    lost_grants: list[Grant]
    new_findings: list[Finding]
    resolved_findings: list[Finding]
    added_bindings: list[str]
    removed_bindings: list[str]
    new_pods_on_dangerous_sa: list[dict[str, object]]

    @property
    def needs_attention(self) -> bool:
        return bool(
            self.gained_grants or self.new_findings or self.new_pods_on_dangerous_sa
        )


def _finding_key(finding: Finding) -> tuple[str, str]:
    return finding.code, finding.subject


def compute_diff(old, new, old_findings, new_findings) -> DiffResult:
    """Compare two loaded/resolved exports.

    ``old`` and ``new`` are ``(loaded, resolution)`` pairs. Findings passed
    in should already be filtered to the chosen minimum severity, so the
    diff answers the same question the report asked.
    """
    old_loaded, old_resolution = old
    new_loaded, new_resolution = new

    old_caps = _grant_map(old_resolution.grants)
    new_caps = _grant_map(new_resolution.grants)
    gained = [new_caps[k] for k in sorted(new_caps.keys() - old_caps.keys(), key=str)]
    lost = [old_caps[k] for k in sorted(old_caps.keys() - new_caps.keys(), key=str)]

    old_best: dict[tuple[str, str], int] = {}
    for finding in old_findings:
        key = _finding_key(finding)
        old_best[key] = max(old_best.get(key, -1), SEVERITY_RANK.get(finding.severity, 0))
    new_keys = {_finding_key(f) for f in new_findings}
    gained_findings = [
        f
        for f in new_findings
        if SEVERITY_RANK.get(f.severity, 0) > old_best.get(_finding_key(f), -1)
    ]
    resolved_findings = [f for f in old_findings if _finding_key(f) not in new_keys]

    old_binding_refs = {b.ref for b in old_loaded.bindings}
    new_binding_refs = {b.ref for b in new_loaded.bindings}

    old_pod_sa = {
        f"{pod.namespace}/{pod.name}": f"{pod.namespace}/{pod.service_account}"
        for pod in old_loaded.pods
    }
    codes_by_sa: dict[str, list[str]] = {}
    for finding in new_findings:
        codes_by_sa.setdefault(finding.subject, []).append(finding.code)
    dangerous_pods: list[dict[str, object]] = []
    for pod in sorted(new_loaded.pods, key=lambda p: (p.namespace, p.name)):
        pod_ref = f"{pod.namespace}/{pod.name}"
        sa_ref = f"{pod.namespace}/{pod.service_account}"
        if old_pod_sa.get(pod_ref) == sa_ref:
            continue
        codes = codes_by_sa.get(sa_ref)
        if codes:
            dangerous_pods.append(
                {
                    "pod": pod_ref,
                    "service_account": sa_ref,
                    "finding_codes": sorted(set(codes)),
                }
            )

    return DiffResult(
        gained_grants=gained,
        lost_grants=lost,
        new_findings=gained_findings,
        resolved_findings=resolved_findings,
        added_bindings=sorted(new_binding_refs - old_binding_refs),
        removed_bindings=sorted(old_binding_refs - new_binding_refs),
        new_pods_on_dangerous_sa=dangerous_pods,
    )


def grant_diff_dict(grant: Grant) -> dict[str, object]:
    rule = grant.rule
    return {
        "principal": grant.principal,
        "display": principal_display(grant.principal),
        "scope": grant.scope_label,
        "binding": grant.binding.ref if grant.binding else None,
        "role": grant.role.ref if grant.role else None,
        "api_groups": list(rule.api_groups) if rule else [],
        "resources": list(rule.resources) if rule else [],
        "verbs": list(rule.verbs) if rule else [],
        "resource_names": list(rule.resource_names) if rule else [],
        "non_resource_urls": list(rule.non_resource_urls) if rule else [],
        "evidence": grant.evidence(),
    }
