# kube-rbac-blast

[![CI](https://github.com/kayal-cyber/kube-rbac-blast-kubernetes-rbac-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/kayal-cyber/kube-rbac-blast-kubernetes-rbac-audit/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Made by KAYAL](https://img.shields.io/badge/made%20by-KAYAL-0b7285)](https://github.com/kayal-cyber)
[![GitHub stars](https://img.shields.io/github/stars/kayal-cyber/kube-rbac-blast-kubernetes-rbac-audit?style=social)](https://github.com/kayal-cyber/kube-rbac-blast-kubernetes-rbac-audit)

> Kubernetes RBAC blast radius from an offline `kubectl` export: effective
> permissions per identity, which Pods inherit a dangerous service account,
> and which identities can reach cluster-admin in a few steps.

`kube-rbac-blast` reads files you exported from a cluster and answers the
questions that normally take joining Roles, ClusterRoles, Bindings,
ServiceAccounts, and Pods by hand across namespaces: who can read Secrets,
exec into Pods, write RBAC, impersonate someone else, or mint a service
account token, and through which binding. It never contacts a cluster.

## Features

- Resolves every RoleBinding and ClusterRoleBinding to effective grants per
  identity (service accounts, users, groups), keeping cluster scope and
  namespace scope distinct.
- Models real RBAC semantics: a RoleBinding referencing a ClusterRole grants
  only inside that namespace; aggregated ClusterRoles are expanded through
  their selectors; the built-in groups `system:serviceaccounts`,
  `system:serviceaccounts:<ns>`, and `system:authenticated` expand to the
  accounts in the export; a User subject of the form
  `system:serviceaccount:<ns>:<name>` resolves to that service account.
- Findings with evidence and a fix for each: cluster-admin-equivalent
  bindings, namespace admin equivalents, Secrets read/write (named-secret
  restrictions scored lower than collection reads), `pods/exec`/`pods/attach`,
  `impersonate`, `escalate`/`bind`, RBAC write, `serviceaccounts/token`
  create, wildcard rules, broad group bindings, dangling references,
  ineffective `resourceNames` restrictions, and dangerous unbound roles.
- Pod inheritance: a Pod that runs as a high-impact service account is
  flagged, with the effective `automountServiceAccountToken` setting (the
  Pod's, falling back to its service account's) taken into account, and
  Pods with no service account resolve to the namespace `default` account
  the way the apiserver schedules them.
- Escalation paths: shortest chains such as "can create Pods, run one as the
  CI service account, reach cluster-admin" are reported as one finding per
  starting identity.
- `--sa ns/name` deep dive for one account: bindings, effective rules, Pods,
  and its findings.
- Offline can-i queries (`--principal ... --verb ... --resource ...`) with
  namespace, cluster-scope, and `resourceNames` handling.
- Two-export diff (`--diff NEW`): resolves both exports and reports only what
  changed - gained and lost grants per identity (compared by capability, not
  binding name), new and resolved findings (including new escalation paths),
  bindings added or removed, and Pods newly running on a service account
  that has findings in the new export. Exit 1 only when something was gained
  or newly flagged; removals alone exit 0.
- SARIF 2.1.0 output (`--sarif`): each finding becomes a result with rule id,
  mapped level (CRITICAL/HIGH to error, MEDIUM to warning, LOW/INFO to note),
  evidence in properties and location snippet, and the fix in `help` text.
  With `--diff`, SARIF carries the new findings only.
- Inputs: single JSON/YAML files, `*List` wrappers, directories read
  recursively, `.zip` archives, and stdin (`-`). Malformed files and objects
  each produce one finding and are skipped; Secret token material in an
  export is flagged and dropped, never printed.

## Why another tool?

`kubectl auth can-i` answers one question at a time against a live cluster,
and manifest scanners judge one object at a time. Neither joins a whole
export into per-identity blast radius: Pod to service account to binding to
role (including aggregated roles and namespace-scoped ClusterRole grants),
nor shows the short chain by which a low-privilege identity reaches
cluster-admin. That joined view is what this tool adds. The same joined
model also diffs two saved exports offline, so a reviewer can see exactly
which grants a change added without access to either cluster state.

## Installation

With [pipx](https://pipx.pypa.io/) (recommended for CLI tools):

```bash
pipx install git+https://github.com/kayal-cyber/kube-rbac-blast-kubernetes-rbac-audit
```

Or from a clone:

```bash
git clone https://github.com/kayal-cyber/kube-rbac-blast-kubernetes-rbac-audit
cd kube-rbac-blast-kubernetes-rbac-audit
pip install .
```

Requires Python 3.11+. Runtime dependency: PyYAML (for YAML exports).

## Quick start

From a clone, against the synthetic sample export in this repo:

```bash
pip install .
kube-rbac-blast tests/fixtures/example/bundle.json
```

The first line is the verdict. Findings follow, each with what it is, the
evidence chain, and a `Next step:` fix. Exit code 1 here is expected: the
sample contains a cluster-admin binding.

## Usage

Export the RBAC surface from a cluster you are authorized to assess:

```bash
kubectl get roles,clusterroles,rolebindings,clusterrolebindings,serviceaccounts,pods -A -o json > rbac.json
# or, as separate files that this tool reads as a directory:
kubectl get roles -A -o json > roles.json
kubectl get clusterroles -o json > clusterroles.json
kubectl get rolebindings -A -o json > rolebindings.json
kubectl get clusterrolebindings -o json > clusterrolebindings.json
kubectl get serviceaccounts -A -o json > serviceaccounts.json
kubectl get pods -A -o json > pods.json
```

Then analyze the files. No cluster access is needed or attempted.

```bash
# Full report: findings + per-service-account table
kube-rbac-blast rbac.json

# A directory of exports, or a zip of them
kube-rbac-blast ./export-dir/
kube-rbac-blast export.zip

# Deep dive one service account
kube-rbac-blast rbac.json --sa prod/app

# Offline can-i: can prod/app read Secrets in staging? (RoleBinding scope counts)
kube-rbac-blast rbac.json --principal prod/app --verb get --resource secrets --namespace staging
kube-rbac-blast rbac.json --principal prod/app --verb get --resource secrets --namespace prod --name app-token

# Only criticals, with every effective grant listed
kube-rbac-blast rbac.json --min-severity CRITICAL --permissions

# JSON for scripts and pipelines
kube-rbac-blast rbac.json --json

# SARIF for code-scanning / CI ingestion
kube-rbac-blast rbac.json --sarif > results.sarif

# Diff two exports: what did this RBAC change grant?
kube-rbac-blast rbac-before.json --diff rbac-after.json
kube-rbac-blast rbac-before.json --diff rbac-after.json --json

kube-rbac-blast --help     # full option list
kube-rbac-blast --version
```

Exit codes: `0` when there are no findings at or above `--min-severity`
(default `LOW`), a can-i query is allowed, or a diff gained nothing new;
`1` when findings are present, a can-i query is denied, or a diff reports
gained grants, new findings, or Pods newly on a dangerous service account;
`2` on usage or input errors (missing file, no Kubernetes objects found,
missing query arguments, bad flag combinations such as `--sarif` with
`--json`). Report output goes to stdout and errors to stderr, so stdout JSON
and SARIF stay clean.

### RBAC semantics and limits

- Namespace scope is literal: a ClusterRole bound through a RoleBinding
  applies only in that namespace, and cluster-scoped resources such as
  `namespaces` or `clusterroles` cannot be granted by a RoleBinding at all.
  Wildcard resources still cover namespaced resources.
- `resourceNames` restricts get-style verbs to the named objects, and also
  subresource creates whose parent name is in the request URL
  (`serviceaccounts/token`, `pods/exec`, `pods/attach`): a rule naming only
  `app` cannot mint tokens for other service accounts. It is treated as no
  restriction for collection verbs (`list`/`watch`/`create`/
  `deletecollection`), and a Low finding calls out rules that combine them,
  because a collection read is broader than the names suggest.
- Writing RoleBindings or ClusterRoleBindings alone does not attach a role
  beyond the writer's own rights: the apiserver also requires `bind` on the
  referenced role, so binding-write paths to admin are only reported
  together with `bind`
  (as with `escalate` plus role write). Approving a certificate signing
  request likewise needs both `certificatesigningrequests/approval` update
  and `signers` approve; either half alone approves nothing.
- Impersonating users, groups, or UIDs is cluster-scoped, so a RoleBinding
  cannot grant it. Impersonating a serviceaccount is scoped to that
  account's namespace.
- Only `cluster-admin` is assumed when the role object is missing from the
  export (flagged as `ASSUMED_BUILTIN_ROLE` at INFO). Other dangling role
  references resolve to nothing and are flagged, so an incomplete export
  under-reports rather than inventing permissions. Include clusterroles in
  the export when you can.
- Group membership for ordinary groups (for example `devs`) is not in an
  RBAC export, so those stay group principals. Only the built-in groups
  above are expanded.
- Admission controllers, Pod Security standards, and image policy are not
  evaluated. A "can create Pods as another service account" path assumes no
  admission rule blocks choosing `serviceAccountName`; verify on the cluster
  with `kubectl auth can-i` before reporting it as confirmed.
- Severity is calibrated to the grant itself: cluster-admin equivalents and
  cluster-wide Secret reads are Critical; exploitable-in-context paths such
  as Pod creation or `pods/exec` are High; leftover or hygiene issues are
  Medium/Low.

## Example output

Against `tests/fixtures/example/bundle.json` (one cluster-admin binding, one
Pod running as that account, one clean service account):

```text
Verdict: 2 findings need your attention (CRITICAL=2) in 7 objects.
Objects: 7 parsed from 1 file(s) (Roles 1, ClusterRoles 1, Bindings 2, ServiceAccounts 2, Pods 1)
Bindings resolved: 2 (dangling/invalid: 0); principals: 2 (2 service accounts); effective grants: 2

FINDINGS (2)
[CRITICAL] CLUSTER_ADMIN_EQUIVALENT  prod/giant
  prod/giant holds cluster-admin-equivalent permissions cluster-wide (verbs *, resources *, apiGroups *).
  evidence: ClusterRoleBinding/giant-admin-binding -> ClusterRole/cluster-admin apiGroups=[*] resources=[*] verbs=[*]
  Next step: Remove this binding or replace it with the specific verbs/resources the workload needs.
[CRITICAL] POD_WITH_PRIVILEGED_SA  Pod/prod/web
  Pod/prod/web runs as prod/giant, which holds high-impact permissions; anyone with code execution in this Pod can use its token. automountServiceAccountToken is not set in the export (cluster default applies); spec.serviceAccountName=giant.
  evidence: Pod/prod/web -> ServiceAccount prod/giant (automountServiceAccountToken is not set in the export (cluster default applies))
  Next step: Run the Pod under a least-privilege service account, and set automountServiceAccountToken: false where the workload does not call the API.

SERVICE ACCOUNTS
SA            MAX       BINDINGS                                CAPABILITIES              PODS
------------  --------  --------------------------------------  ------------------------  --------
prod/giant    CRITICAL  ClusterRoleBinding/giant-admin-binding  CLUSTER_ADMIN_EQUIVALENT  prod/web
prod/sidecar  -         RoleBinding/prod/sidecar-config         none                      -
```

A can-i query against the repository's two-namespace sample cluster
(`tests/fixtures/cluster-a`), where `prod/app` reads Secrets only through a
RoleBinding, so staging is denied even though the role is a ClusterRole:

```text
$ kube-rbac-blast tests/fixtures/cluster-a --principal prod/app --verb get --resource secrets --namespace staging
NO prod/app cannot get secrets (apiGroup='') in namespace staging (no matching grant in this export)
```

Diff of two synthetic exports where `prod/app` gains Secrets read in `prod`
and the `web` Pod moves onto that account (run as
`kube-rbac-blast tests/fixtures/diff-old.json --diff tests/fixtures/diff-new.json`):

```text
Verdict: 1 gained grant(s), 2 new finding(s), and 1 Pod(s) newly on a dangerous service account need your attention.

GAINED GRANTS (1)
  prod/app  [namespace:prod]  apiGroups=[""] resources=[secrets] verbs=[get, list, watch]
    evidence: RoleBinding/prod/read-secrets -> Role/prod/secret-reader apiGroups=[""] resources=[secrets] verbs=[get, list, watch]

NEW FINDINGS (2)
[HIGH] POD_WITH_PRIVILEGED_SA  Pod/prod/web
  Pod/prod/web runs as prod/app, which holds high-impact permissions; anyone with code execution in this Pod can use its token. automountServiceAccountToken is not set in the export (cluster default applies); spec.serviceAccountName=app.
  evidence: Pod/prod/web -> ServiceAccount prod/app (automountServiceAccountToken is not set in the export (cluster default applies))
  Next step: Run the Pod under a least-privilege service account, and set automountServiceAccountToken: false where the workload does not call the API.
[HIGH] SECRETS_READ  prod/app
  prod/app can read Secrets in namespace prod.
  evidence: RoleBinding/prod/read-secrets -> Role/prod/secret-reader apiGroups=[""] resources=[secrets] verbs=[get, list, watch]
  Next step: Remove secrets read from the workload identity, or restrict it to the specific named Secret objects it needs.

LOST GRANTS (0)
  none

BINDINGS ADDED (1)
  + RoleBinding/prod/read-secrets
BINDINGS REMOVED (0)
  none
PODS NEWLY ON A DANGEROUS SERVICE ACCOUNT (1)
  prod/web -> prod/app (SECRETS_READ)

RESOLVED FINDINGS (0)
  none
```

## Development

```bash
pip install -e ".[dev]"
ruff check .
python -m pytest -q
```

Tests run offline against synthetic fixtures in `tests/fixtures/`; no real
cluster data or secrets are used.

## Disclaimer

This tool is provided as is, for authorized security testing and education only. The author takes no responsibility for misuse or damage caused by its use. You are responsible for having permission to test the systems you assess and for complying with the laws that apply to you.

## Legal & ethical use

Use this tool only on systems you own or are explicitly authorized to test,
with written permission from the system owner. Unauthorized testing may be
illegal in your jurisdiction and can cause harm. The authors accept no
responsibility for misuse. When in doubt, ask the asset owner first and
document the authorization and scope before running anything. Handle RBAC
exports as sensitive: they map exactly where the keys to a cluster are kept.

## License

MIT — see [LICENSE](LICENSE).

---

If kube-rbac-blast helped you, please give it a star on GitHub to support the project: https://github.com/kayal-cyber/kube-rbac-blast-kubernetes-rbac-audit

Made by [KAYAL](https://github.com/kayal-cyber)
