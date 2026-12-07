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
references. The relationship alone carries no finding severity. Existing
cross-scope Operator reference assessments remain conditional concerns.

The graph uses the scan coverage report for resource-type visibility and
identifies unresolved objects separately. A coverage gap carries no severity
and does not count as a finding. Uploaded manifests bound both the evidence
and the inventory. ATT&CK and CIS mappings are outside this checkpoint.
