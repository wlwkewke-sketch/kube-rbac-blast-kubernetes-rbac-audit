"""Command-line interface for kube-rbac-blast.

Reads kubectl RBAC exports (JSON or YAML files, directories, or zip
archives) and reports effective permissions per identity, dangerous
grants, Pod-to-service-account inheritance, and escalation paths.
No network access is ever made.
"""

from __future__ import annotations

import argparse
import sys
from collections import defaultdict
from collections.abc import Sequence

from kube_rbac_blast import __version__
from kube_rbac_blast.analysis import analyze, can_i, parse_principal
from kube_rbac_blast.diff import compute_diff, grant_diff_dict
from kube_rbac_blast.loader import InputError, load_inputs
from kube_rbac_blast.model import (
    SEVERITY_RANK,
    canonical_principal,
    principal_display,
    severity_at_least,
)
from kube_rbac_blast.output import format_json, format_sarif, format_table
from kube_rbac_blast.resolver import resolve

SEVERITIES = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


def _utf8_streams() -> None:
    # Names may hold any unicode. On a legacy-codepage console or redirect
    # the default encoding would raise mid-report; reports (and JSON) are
    # UTF-8.
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def _line(value: object) -> str:
    # Values from the export land on report lines verbatim; control
    # characters would forge extra lines. JSON/SARIF output is unaffected
    # (it escapes them properly); this is only for human-readable lines.
    return "".join(ch if " " <= ch != "\x7f" else "?" for ch in str(value))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kube-rbac-blast",
        description=(
            "Resolve Kubernetes RBAC blast radius from an offline kubectl "
            "export: who can read Secrets, exec into Pods, write RBAC, or "
            "reach cluster-admin, through which binding, and which Pods "
            "inherit the service account."
        ),
        epilog=(
            "Export first, then analyze the files, for example:\n"
            "  kubectl get roles,clusterroles,rolebindings,clusterrolebindings,"
            "serviceaccounts,pods -A -o json > rbac.json\n"
            "Inputs may be files, directories (read recursively for "
            "*.json/*.yaml/*.yml), .zip archives, or - for stdin. "
            "A RoleBinding that references a ClusterRole grants only inside "
            "that namespace; aggregated ClusterRoles are expanded. "
            "--diff NEW compares the positional export (OLD) with NEW and "
            "reports only gained grants, new findings, added/removed "
            "bindings, and Pods newly on a dangerous service account. "
            "--sarif emits a SARIF 2.1.0 log of the findings (for a diff, "
            "of the new findings only). "
            "Exit codes: 0 = no findings at the chosen severity (or can-i "
            "allowed), 1 = findings present (or can-i denied), 2 = usage or "
            "input error."
        ),
    )
    parser.add_argument(
        "inputs",
        nargs="+",
        metavar="EXPORT",
        help="kubectl export file(s), directory, .zip archive, or - for stdin",
    )
    parser.add_argument(
        "--sa",
        metavar="NS/NAME",
        help="Deep-dive one service account (namespace/name) instead of the full report",
    )
    parser.add_argument(
        "--principal",
        metavar="PRINCIPAL",
        help=(
            "Principal for a can-i query: ns/name, user:NAME, group:NAME, or "
            "serviceaccount:ns/name. Requires --verb and --resource."
        ),
    )
    parser.add_argument(
        "--verb", metavar="VERB", help="can-i query verb, e.g. get, list, create, impersonate"
    )
    parser.add_argument(
        "--resource", metavar="RESOURCE", help="can-i query resource, e.g. secrets, pods/exec"
    )
    parser.add_argument(
        "--api-group",
        dest="api_group",
        default=None,
        metavar="GROUP",
        help='can-i query apiGroup (default: "" core group)',
    )
    parser.add_argument(
        "--namespace", metavar="NS", help="can-i query namespace (cluster grants also match)"
    )
    parser.add_argument("--cluster", action="store_true", help="can-i query at cluster scope only")
    parser.add_argument(
        "--name", metavar="NAME", help="can-i query object name (resourceNames check)"
    )
    parser.add_argument(
        "--min-severity",
        choices=SEVERITIES,
        default="LOW",
        metavar="SEV",
        help="Only report findings at or above this severity (default: LOW)",
    )
    parser.add_argument(
        "--default-namespace",
        default="",
        metavar="NS",
        help="Namespace assumed for namespaced objects that omit metadata.namespace",
    )
    parser.add_argument(
        "--permissions",
        action="store_true",
        help="Also print every effective permission row in the default report",
    )
    parser.add_argument(
        "--diff",
        metavar="NEW_EXPORT",
        default=None,
        help=(
            "Compare the positional export (OLD) with NEW_EXPORT and report "
            "only what changed. NEW_EXPORT is a file, directory, .zip, or - "
            "for stdin. Cannot be combined with --sa or a can-i query."
        ),
    )
    parser.add_argument(
        "--sarif",
        action="store_true",
        help=(
            "Emit a SARIF 2.1.0 log of the findings on stdout instead of a "
            "report. Cannot be combined with --json, --sa, or a can-i query."
        ),
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Emit JSON on stdout instead of a human-readable report",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
        help="Show the tool version and exit",
    )
    return parser


def _summary(loaded, resolution, findings) -> dict[str, object]:
    counts_by_severity = {sev: 0 for sev in SEVERITIES}
    for finding in findings:
        counts_by_severity[finding.severity] = counts_by_severity.get(finding.severity, 0) + 1
    sa_count = len({p for p in resolution.principals if p.startswith("serviceaccount:")})
    return {
        "objects_by_kind": dict(sorted(loaded.counts.items())),
        "objects_parsed": loaded.objects_seen,
        "files_read": loaded.files_read,
        "roles": len(loaded.roles),
        "cluster_roles": len(loaded.cluster_roles),
        "bindings": len(loaded.bindings),
        "bindings_resolved": sum(
            1 for r in resolution.binding_records if r["status"] in ("ok", "assumed")
        ),
        "bindings_dangling_or_invalid": sum(
            1 for r in resolution.binding_records if r["status"] not in ("ok", "assumed")
        ),
        "service_accounts_in_export": len(loaded.service_accounts),
        "pods": len(loaded.pods),
        "principals": len(resolution.principals),
        "service_account_principals": sa_count,
        "grants": len(resolution.grants),
        "findings_by_severity": counts_by_severity,
        "findings": len(findings),
    }


def _principal_summaries(loaded, resolution, findings) -> list[dict[str, object]]:
    codes_by_canonical: dict[str, list[str]] = defaultdict(list)
    max_rank: dict[str, int] = {}
    for finding in findings:
        for canonical in resolution.principals:
            if principal_display(canonical) == finding.subject:
                if finding.code not in codes_by_canonical[canonical]:
                    codes_by_canonical[canonical].append(finding.code)
                rank = SEVERITY_RANK.get(finding.severity, 0)
                max_rank[canonical] = max(max_rank.get(canonical, 0), rank)
    pods_by_sa: dict[str, list[str]] = defaultdict(list)
    for pod in loaded.pods:
        canonical = canonical_principal("ServiceAccount", pod.service_account, pod.namespace)
        pods_by_sa[canonical].append(f"{pod.namespace}/{pod.name}")
    bindings_by_principal: dict[str, list[str]] = defaultdict(list)
    for grant in resolution.grants:
        if (
            grant.binding is not None
            and grant.binding.ref not in bindings_by_principal[grant.principal]
        ):
            bindings_by_principal[grant.principal].append(grant.binding.ref)
    severity_by_rank = {v: k for k, v in SEVERITY_RANK.items()}
    ordered = sorted(
        resolution.principals, key=lambda p: (-max_rank.get(p, 0), principal_display(p))
    )
    out: list[dict[str, object]] = []
    for canonical in ordered:
        if canonical.startswith("serviceaccount:"):
            body = canonical[len("serviceaccount:") :]
            ns, _, name = body.partition("/")
            kind = "ServiceAccount"
        elif canonical.startswith("user:"):
            ns, name, kind = "", canonical[len("user:") :], "User"
        else:
            ns, name, kind = "", canonical[len("group:") :], "Group"
        out.append(
            {
                "principal": canonical,
                "display": principal_display(canonical),
                "kind": kind,
                "name": name,
                "namespace": ns,
                "bindings": sorted(bindings_by_principal.get(canonical, [])),
                "capabilities": codes_by_canonical.get(canonical, []),
                "max_severity": severity_by_rank.get(max_rank.get(canonical, 0), "INFO")
                if canonical in max_rank
                else None,
                "pods": sorted(pods_by_sa.get(canonical, [])),
            }
        )
    return out


def _grant_dict(grant) -> dict[str, object]:
    rule = grant.rule
    return {
        "scope": grant.scope_label,
        "binding": grant.binding.ref if grant.binding else None,
        "role": grant.role.ref if grant.role else None,
        "assumed_builtin": bool(grant.role and grant.role.assumed_builtin),
        "via_group": grant.via_group or None,
        "api_groups": list(rule.api_groups) if rule else [],
        "resources": list(rule.resources) if rule else [],
        "verbs": list(rule.verbs) if rule else [],
        "resource_names": list(rule.resource_names) if rule else [],
        "non_resource_urls": list(rule.non_resource_urls) if rule else [],
        "origin": rule.origin if rule else "",
        "evidence": grant.evidence(),
    }


def _effective_automount(loaded, pod):
    if pod.automount_token is not None:
        return pod.automount_token
    canonical = canonical_principal("ServiceAccount", pod.service_account, pod.namespace)
    for sa in loaded.service_accounts:
        if sa.canonical == canonical:
            return sa.automount_token
    return None


def _principal_detail(canonical, loaded, resolution, findings) -> dict[str, object]:
    display = principal_display(canonical)
    grants = [g for g in resolution.grants if g.principal == canonical]
    pods = [
        {
            "pod": f"{pod.namespace}/{pod.name}",
            "service_account_explicit": pod.service_account_explicit,
            "automount_token": pod.automount_token,
            "effective_automount_token": _effective_automount(loaded, pod),
        }
        for pod in loaded.pods
        if canonical_principal("ServiceAccount", pod.service_account, pod.namespace) == canonical
    ]
    own = [f for f in findings if f.subject == display]
    binding_refs = sorted({g.binding.ref for g in grants if g.binding is not None})
    return {
        "principal": canonical,
        "display": display,
        "bindings": binding_refs,
        "pods": pods,
        "grants": [_grant_dict(g) for g in grants],
        "findings": [f.to_dict() for f in own],
    }


def _format_findings(findings) -> str:
    lines: list[str] = [f"FINDINGS ({len(findings)})"]
    if not findings:
        lines.append("  none at or above the chosen severity")
        return "\n".join(lines)
    for finding in findings:
        lines.append(
            f"[{_line(finding.severity)}] {_line(finding.code)}  {_line(finding.subject)}"
        )
        lines.append(f"  {_line(finding.message)}")
        for item in finding.evidence:
            lines.append(f"  evidence: {_line(item)}")
        if finding.remediation:
            lines.append(f"  Next step: {_line(finding.remediation)}")
    return "\n".join(lines)


def _format_sa_table(summaries: list[dict[str, object]]) -> str:
    rows: list[list[object]] = []
    for entry in summaries:
        if entry["kind"] != "ServiceAccount":
            continue
        caps = entry["capabilities"]
        rows.append(
            [
                entry["display"],
                entry["max_severity"] or "-",
                ", ".join(entry["bindings"]),  # type: ignore[arg-type]
                ", ".join(caps) if caps else "none",  # type: ignore[arg-type]
                ", ".join(entry["pods"]) if entry["pods"] else "-",  # type: ignore[arg-type]
            ]
        )
    if not rows:
        rows = [["(no service account principals resolved)", "", "", "", ""]]
    return "SERVICE ACCOUNTS\n" + format_table(
        ["SA", "MAX", "BINDINGS", "CAPABILITIES", "PODS"], rows
    )


def _format_deep_dive(detail: dict[str, object]) -> str:
    lines = [
        f"PRINCIPAL {_line(detail['display'])}  ({_line(detail['principal'])})",
        "",
    ]
    pods = detail["pods"]  # type: ignore[assignment]
    lines.append(f"PODS USING THIS ACCOUNT ({len(pods) if isinstance(pods, list) else 0})")
    if isinstance(pods, list):
        for pod in pods:
            if isinstance(pod, dict):
                auto = pod.get("effective_automount_token", pod.get("automount_token"))
                auto_label = "unset" if auto is None else str(auto).lower()
                explicit = (
                    "explicit" if pod.get("service_account_explicit") else "via namespace default"
                )
                lines.append(
                    f"  {_line(pod.get('pod'))}  [{explicit}; "
                    f"automountServiceAccountToken={auto_label}]"
                )
    lines.append("")
    lines.append("BINDINGS")
    bindings = detail["bindings"]
    if isinstance(bindings, list) and bindings:
        for ref in bindings:
            lines.append(f"  {_line(ref)}")
    else:
        lines.append("  none")
    lines.append("")
    lines.append("EFFECTIVE PERMISSIONS")
    grants = detail["grants"]
    if isinstance(grants, list) and grants:
        rows = []
        for grant in grants:
            if not isinstance(grant, dict):
                continue
            rows.append(
                [
                    grant["scope"],
                    grant["binding"],
                    grant["role"],
                    '""' if grant["api_groups"] == [""]
                    else ", ".join(grant["api_groups"]) or "-",  # type: ignore[arg-type]
                    ", ".join(grant["resources"]) or "-",  # type: ignore[arg-type]
                    ", ".join(grant["verbs"]) or "-",  # type: ignore[arg-type]
                    ", ".join(grant["resource_names"]) or "-",  # type: ignore[arg-type]
                ]
            )
        lines.append(
            format_table(
                ["SCOPE", "BINDING", "ROLE", "GROUPS", "RESOURCES", "VERBS", "NAMES"],
                rows,
            )
        )
    else:
        lines.append("  no grants resolved")
    lines.append("")
    findings = detail["findings"]
    dict_findings = (
        [f for f in findings if isinstance(f, dict)] if isinstance(findings, list) else []
    )
    lines.append(f"FINDINGS FOR THIS PRINCIPAL ({len(dict_findings)})")
    if not dict_findings:
        lines.append("  none at or above the chosen severity")
    for item in dict_findings:
        lines.append(
            f"[{_line(item.get('severity'))}] {_line(item.get('code'))}  "
            f"{_line(item.get('subject'))}"
        )
        lines.append(f"  {_line(item.get('message'))}")
        for evidence in item.get("evidence") or []:
            lines.append(f"  evidence: {_line(evidence)}")
        if item.get("remediation"):
            lines.append(f"  Next step: {_line(item.get('remediation'))}")
    return "\n".join(lines)


def _verdict_line(findings, objects_seen: int, min_severity: str) -> str:
    if not findings:
        return (
            f"Verdict: clean - no findings at or above {min_severity} "
            f"need attention in {objects_seen} objects."
        )
    counts = {sev: 0 for sev in reversed(SEVERITIES)}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    parts = ", ".join(f"{sev}={counts[sev]}" for sev in reversed(SEVERITIES) if counts.get(sev))
    total = len(findings)
    noun = "finding" if total == 1 else "findings"
    verb = "needs" if total == 1 else "need"
    return f"Verdict: {total} {noun} {verb} your attention ({parts}) in {objects_seen} objects."


def _load_and_analyze(inputs, default_namespace):
    loaded = load_inputs(inputs, default_namespace=default_namespace)
    if loaded.objects_seen == 0:
        raise InputError("no Kubernetes objects found in the supplied input")
    resolution = resolve(loaded)
    analysis = analyze(loaded, resolution)
    return loaded, resolution, analysis


def _format_diff(diff) -> str:
    if diff.needs_attention:
        first = (
            f"Verdict: {len(diff.gained_grants)} gained grant(s), "
            f"{len(diff.new_findings)} new finding(s), and "
            f"{len(diff.new_pods_on_dangerous_sa)} Pod(s) newly on a "
            "dangerous service account need your attention."
        )
    else:
        first = (
            "Verdict: clean - no gained grants or new findings in the new "
            "export compared with the old one."
        )
    lines = [first, ""]
    lines.append(f"GAINED GRANTS ({len(diff.gained_grants)})")
    if not diff.gained_grants:
        lines.append("  none")
    for grant in diff.gained_grants:
        lines.append(
            _line(
                f"  {principal_display(grant.principal)}  [{grant.scope_label}]  "
                f"{grant.rule.describe() if grant.rule else '-'}"
            )
        )
        lines.append(f"    evidence: {_line(grant.evidence())}")
    lines.append("")
    lines.append(_format_findings(diff.new_findings).replace(
        f"FINDINGS ({len(diff.new_findings)})",
        f"NEW FINDINGS ({len(diff.new_findings)})",
    ))
    lines.append("")
    lines.append(f"LOST GRANTS ({len(diff.lost_grants)})")
    if not diff.lost_grants:
        lines.append("  none")
    for grant in diff.lost_grants:
        lines.append(
            _line(
                f"  {principal_display(grant.principal)}  [{grant.scope_label}]  "
                f"{grant.rule.describe() if grant.rule else '-'}"
            )
        )
        lines.append(f"    evidence: {_line(grant.evidence())}")
    lines.append("")
    lines.append(f"BINDINGS ADDED ({len(diff.added_bindings)})")
    if diff.added_bindings:
        lines.extend(f"  + {_line(ref)}" for ref in diff.added_bindings)
    else:
        lines.append("  none")
    lines.append(f"BINDINGS REMOVED ({len(diff.removed_bindings)})")
    if diff.removed_bindings:
        lines.extend(f"  - {_line(ref)}" for ref in diff.removed_bindings)
    else:
        lines.append("  none")
    lines.append(
        f"PODS NEWLY ON A DANGEROUS SERVICE ACCOUNT "
        f"({len(diff.new_pods_on_dangerous_sa)})"
    )
    if not diff.new_pods_on_dangerous_sa:
        lines.append("  none")
    for entry in diff.new_pods_on_dangerous_sa:
        lines.append(
            _line(
                f"  {entry['pod']} -> {entry['service_account']} "
                f"({', '.join(entry['finding_codes'])})"
            )
        )
    lines.append("")
    lines.append(f"RESOLVED FINDINGS ({len(diff.resolved_findings)})")
    if not diff.resolved_findings:
        lines.append("  none")
    for finding in diff.resolved_findings:
        lines.append(
            f"  [{_line(finding.severity)}] {_line(finding.code)}  {_line(finding.subject)}"
        )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    _utf8_streams()
    parser = build_parser()
    args = parser.parse_args(argv)

    # Mode validation before reading any input.
    query_mode = args.principal is not None or args.verb is not None
    if args.verb is not None or args.resource is not None:
        query_mode = True
    if args.sa and query_mode:
        print("error: --sa cannot be combined with a can-i query", file=sys.stderr)
        return 2
    if args.sarif and args.json_output:
        print("error: --sarif cannot be combined with --json", file=sys.stderr)
        return 2
    if args.sarif and (args.sa or query_mode):
        print(
            "error: --sarif needs the full report (or a --diff), not --sa "
            "or a can-i query",
            file=sys.stderr,
        )
        return 2
    if args.diff is not None and (args.sa or query_mode):
        print(
            "error: --diff cannot be combined with --sa or a can-i query",
            file=sys.stderr,
        )
        return 2
    if args.diff == "-" and "-" in args.inputs:
        print(
            "error: stdin can be used for only one side of a diff; pass "
            "the other side as a file",
            file=sys.stderr,
        )
        return 2
    if not query_mode and (
        args.namespace is not None
        or args.cluster
        or args.name is not None
        or args.api_group is not None
    ):
        print(
            "error: --namespace/--cluster/--name/--api-group need a can-i query "
            "(--principal, --verb and --resource)",
            file=sys.stderr,
        )
        return 2
    if query_mode:
        if not args.principal or not args.verb or not args.resource:
            print(
                "error: can-i queries need --principal PRINCIPAL --verb VERB --resource RESOURCE",
                file=sys.stderr,
            )
            return 2
        if args.namespace and args.cluster:
            print(
                "error: pass either --namespace or --cluster, not both",
                file=sys.stderr,
            )
            return 2
        if not args.namespace and not args.cluster:
            print(
                "error: can-i queries need --namespace NS or --cluster",
                file=sys.stderr,
            )
            return 2
        if parse_principal(args.principal) is None:
            print(
                "error: --principal must be ns/name, user:NAME, group:NAME, "
                "or serviceaccount:ns/name",
                file=sys.stderr,
            )
            return 2

    try:
        loaded = load_inputs(args.inputs, default_namespace=args.default_namespace)
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot read input: {exc}", file=sys.stderr)
        return 2
    if loaded.objects_seen == 0:
        print("error: no Kubernetes objects found in the supplied input", file=sys.stderr)
        return 2

    try:
        resolution = resolve(loaded)
        analysis = analyze(loaded, resolution)
    except RecursionError:
        print("error: input is nested too deeply to analyze", file=sys.stderr)
        return 2
    all_findings = analysis.findings
    findings = [f for f in all_findings if severity_at_least(f.severity, args.min_severity)]
    summaries = _principal_summaries(loaded, resolution, findings)
    summary = _summary(loaded, resolution, findings)

    # -- diff mode -----------------------------------------------------------
    if args.diff is not None:
        try:
            new_loaded, new_resolution, new_analysis = _load_and_analyze(
                [args.diff], args.default_namespace
            )
        except InputError as exc:
            print(f"error: --diff input: {exc}", file=sys.stderr)
            return 2
        except OSError as exc:
            print(f"error: cannot read --diff input: {exc}", file=sys.stderr)
            return 2
        except RecursionError:
            print("error: --diff input is nested too deeply to analyze", file=sys.stderr)
            return 2
        new_findings = [
            f
            for f in new_analysis.findings
            if severity_at_least(f.severity, args.min_severity)
        ]
        diff = compute_diff(
            (loaded, resolution), (new_loaded, new_resolution), findings, new_findings
        )
        if args.sarif:
            print(format_sarif(diff.new_findings, __version__))
        elif args.json_output:
            payload = {
                "tool": "kube-rbac-blast",
                "version": __version__,
                "mode": "diff",
                "summary": {
                    "old": summary,
                    "new": _summary(new_loaded, new_resolution, new_findings),
                },
                "diff": {
                    "gained_grants": [grant_diff_dict(g) for g in diff.gained_grants],
                    "lost_grants": [grant_diff_dict(g) for g in diff.lost_grants],
                    "new_findings": [f.to_dict() for f in diff.new_findings],
                    "resolved_findings": [
                        f.to_dict() for f in diff.resolved_findings
                    ],
                    "added_bindings": diff.added_bindings,
                    "removed_bindings": diff.removed_bindings,
                    "new_pods_on_dangerous_sa": diff.new_pods_on_dangerous_sa,
                },
            }
            print(format_json(payload))
        else:
            print(_format_diff(diff))
        return 1 if diff.needs_attention else 0

    # -- SARIF mode ------------------------------------------------------------
    if args.sarif:
        print(format_sarif(findings, __version__))
        return 1 if findings else 0

    # -- can-i query mode --------------------------------------------------
    if query_mode:
        canonical = parse_principal(args.principal) or ""
        api_group = args.api_group or ""
        allowed, matches = can_i(
            resolution,
            canonical,
            args.verb,
            args.resource,
            api_group=api_group,
            namespace=args.namespace,
            cluster=args.cluster,
            name=args.name,
        )
        scope_text = "cluster scope" if args.cluster else f"namespace {args.namespace}"
        if args.json_output:
            payload = {
                "tool": "kube-rbac-blast",
                "version": __version__,
                "query": {
                    "principal": canonical,
                    "verb": args.verb,
                    "resource": args.resource,
                    "api_group": api_group,
                    "namespace": args.namespace,
                    "cluster": args.cluster,
                    "name": args.name,
                    "allowed": allowed,
                },
                "matches": [_grant_dict(g) for g in matches],
            }
            print(format_json(payload))
        elif allowed:
            print(
                _line(
                    f"YES {principal_display(canonical)} can {args.verb} {args.resource}"
                    f" (apiGroup={api_group!r}) in {scope_text}"
                    + (f" named {args.name}" if args.name else "")
                )
            )
            for grant in matches:
                print(f"  via {_line(grant.evidence())}")
        else:
            print(
                _line(
                    f"NO {principal_display(canonical)} cannot {args.verb} {args.resource}"
                    f" (apiGroup={api_group!r}) in {scope_text}"
                    + (f" named {args.name}" if args.name else "")
                    + " (no matching grant in this export)"
                )
            )
        return 0 if allowed else 1

    # -- deep-dive mode ------------------------------------------------------
    deep_target: str | None = None
    if args.sa:
        deep_target = parse_principal(args.sa)
        if deep_target is None or not deep_target.startswith("serviceaccount:"):
            print("error: --sa expects NS/NAME", file=sys.stderr)
            return 2
    if deep_target is not None:
        if (
            deep_target not in resolution.principals
            and not any(sa.canonical == deep_target for sa in loaded.service_accounts)
            and not any(
                canonical_principal("ServiceAccount", pod.service_account, pod.namespace)
                == deep_target
                for pod in loaded.pods
            )
        ):
            known = ", ".join(sorted(principal_display(p) for p in resolution.principals)[:20])
            print(
                _line(
                    f"error: principal {principal_display(deep_target)} not found in "
                    f"this export. Known: {known}"
                ),
                file=sys.stderr,
            )
            return 2
        detail = _principal_detail(deep_target, loaded, resolution, findings)
        if args.json_output:
            payload = {
                "tool": "kube-rbac-blast",
                "version": __version__,
                "summary": summary,
                "principal": detail,
            }
            print(format_json(payload))
        else:
            print(_format_deep_dive(detail))
        own = detail["findings"]
        return 1 if isinstance(own, list) and own else 0

    # -- default report --------------------------------------------------------
    if args.json_output:
        payload = {
            "tool": "kube-rbac-blast",
            "version": __version__,
            "inputs": loaded.sources,
            "summary": summary,
            "findings": [f.to_dict() for f in findings],
            "principals": summaries,
            "pods": [
                {
                    "pod": f"{pod.namespace}/{pod.name}",
                    "service_account": f"{pod.namespace}/{pod.service_account}",
                    "service_account_explicit": pod.service_account_explicit,
                    "automount_token": pod.automount_token,
                    "effective_automount_token": _effective_automount(loaded, pod),
                }
                for pod in loaded.pods
            ],
            "bindings": resolution.binding_records,
            "aggregated_cluster_roles": resolution.aggregated_from,
            "grants": [_grant_dict(g) for g in resolution.grants] if args.permissions else [],
        }
        print(format_json(payload))
    else:
        lines = [
            _verdict_line(findings, loaded.objects_seen, args.min_severity),
            f"Objects: {loaded.objects_seen} parsed from {loaded.files_read} file(s) "
            f"(Roles {len(loaded.roles)}, ClusterRoles {len(loaded.cluster_roles)}, "
            f"Bindings {len(loaded.bindings)}, ServiceAccounts {len(loaded.service_accounts)}, "
            f"Pods {len(loaded.pods)})",
            f"Bindings resolved: {summary['bindings_resolved']} "
            f"(dangling/invalid: {summary['bindings_dangling_or_invalid']}); "
            f"principals: {summary['principals']} ({summary['service_account_principals']} service "
            "accounts); "
            f"effective grants: {summary['grants']}",
            "",
            _format_findings(findings),
            "",
            _format_sa_table(summaries),
        ]
        user_rows = [
            [
                entry["display"],
                entry["max_severity"] or "-",
                ", ".join(entry["bindings"]),  # type: ignore[arg-type]
                ", ".join(entry["capabilities"]) if entry["capabilities"] else "none",  # type: ignore[arg-type]
            ]
            for entry in summaries
            if entry["kind"] in ("User", "Group")
        ]
        if user_rows:
            lines.append("")
            lines.append("OTHER PRINCIPALS")
            lines.append(format_table(["PRINCIPAL", "MAX", "BINDINGS", "CAPABILITIES"], user_rows))
        if args.permissions:
            lines.append("")
            lines.append("EFFECTIVE PERMISSIONS")
            rows = [
                [
                    principal_display(g.principal),
                    g.scope_label,
                    g.binding.ref if g.binding else "-",
                    g.role.ref if g.role else "-",
                    g.rule.describe() if g.rule else "-",
                ]
                for g in resolution.grants
            ]
            lines.append(format_table(["PRINCIPAL", "SCOPE", "BINDING", "ROLE", "RULE"], rows))
        print("\n".join(lines))

    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
