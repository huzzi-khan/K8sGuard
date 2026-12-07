# Module A finding severity checkpoint

This checkpoint explains two existing findings. Severity describes the
impact of the configuration. Evidence confidence describes how directly the
scan supports the conclusion. Coverage describes what the scanner could
read or what the upload supplied.

| Existing rule | Required evidence | Why it has this severity | Unreadable or unresolved evidence |
| --- | --- | --- | --- |
| `EFFECTIVE_SECRET_READ` | A RoleBinding or ClusterRoleBinding names a ServiceAccount and resolves to a Role or ClusterRole. A resolved rule covers the core API group and Secrets, allows `get`, `list`, `watch` or the matching wildcard, and has no `resourceNames` restriction. Show the subject identity, binding, role, scope and matched rule. Confirmation requires the ServiceAccount object and the expected Kubernetes RBAC role reference in the snapshot. | **High.** Broad Secret reads can expose sensitive material within the granted scope. The static grant does not establish credential use or actual reads. | An unresolved role produces a coverage gap without a Secret-read finding. Missing RBAC lists prevent a conclusion about grants beyond the snapshot. A visible rule and binding with an unresolved ServiceAccount or invalid role reference support a conditional concern. A directly evidenced grant stays evidenced when other lists are incomplete. |
| `PRIVILEGED_CONTAINER` | A collected Pod or workload template contains a container with an explicit `securityContext.privileged: true`. Show the workload ID, container name and exact field with its value. | **Critical.** Privileged mode removes important container isolation and makes compromise of the workload more consequential for the node. The field alone describes configuration. | An unreadable workload list leaves the check unevaluated for objects outside collection. An absent or false field in a visible workload does not trigger the rule. |

A workload-to-ServiceAccount relationship shows which account the workload
references. The relationship alone carries no finding severity. See [Operator reference evidence](OPERATOR-REFERENCES.md) for the separate Operator rules.

The graph uses the scan coverage report for resource-type visibility and
identifies unresolved objects separately. A coverage gap carries no severity
and does not count as a finding. Uploaded manifests bound both the evidence
and the inventory. ATT&CK and CIS mappings are outside this checkpoint.

## Firefox verification

| Case | Evidence |
| --- | --- |
| Evidenced broad Secret read | [High-risk grant](screenshots/finding-severity/high-risk-grant.png) shows the scope, binding fields and Role rule behind the red edge. |
| Ordinary relationship | [Workload service account](screenshots/finding-severity/ordinary-relationship.png) shows a reference with no finding attached. |
| Unresolved ServiceAccount | [Conditional grant](screenshots/finding-severity/conditional-grant.png) shows the same high severity with conditional confidence and an amber edge. |
| Unreadable RBAC lists | [Coverage gap](screenshots/finding-severity/coverage-gap.png) shows echo in the Pod-only kind scan. The denied lists prevent a conclusion about broad Secret-read grants. |

The verifier also checks the exact privileged field on the existing
offline Pod fixture. Run the frontend preview and geckodriver as described
in the [cluster graph verification](../lab/verification.md#cluster-graph-in-firefox).
With the named disposable kind lab running and the backend environment
active, run from the repository root:

```bash
PATH="$PWD/lab/milestone-0/.tools/bin:$PATH" PYTHONPATH=k8sguard_initial/backend \
  python -u k8sguard_initial/evaluation/verify_finding_severity.py --screenshots "$(mktemp -d)"
```
