# Framework references on Module A findings

The graph evaluates severity from the finding and its configuration evidence.
Framework references add context to that result.

## MITRE ATT&CK

| Decision | Evidence and interpretation | Primary source |
| --- | --- | --- |
| Retain T1609 for `EFFECTIVE_POD_EXEC` | **Potential behavior.** The resolved grant explicitly includes the core API group, `pods/exec`, and `create`. The permission is relevant to container command execution. Actual execution, credential use, and runtime authorization remain unobserved. An attach-only or wildcard-only grant supplies less specific evidence. | [T1609 Container Administration Command](https://attack.mitre.org/techniques/T1609/) |
| Retain T1611 for `PRIVILEGED_CONTAINER` | **Relevant condition.** An explicit privileged container setting reduces isolation. ATT&CK identifies privileged containers as a condition relevant to host escape. The field supplies no evidence of host access or a running technique. | [T1611 Escape to Host](https://attack.mitre.org/techniques/T1611/) |
| Remove the blanket T1078 association | A grant establishes a configured permission. ATT&CK describes obtaining and abusing existing credentials. The static snapshot supplies no evidence of that behavior. This applies to findings, candidate paths and transitions, including Secret reads and RBAC impersonation. | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) |
| Omit other speculative technique references | Broad workload creation, privilege escalation settings, individual capabilities and host namespace settings have insufficient technique-specific evidence in this checkpoint. The associated configuration findings remain available to inspect. | [Enterprise ATT&CK](https://attack.mitre.org/matrices/enterprise/) |

## CIS Kubernetes Benchmark

The lab is a self-managed upstream Kubernetes v1.34.3 cluster in kind.
CIS identifies the upstream Kubernetes Benchmark **v2.0.1** for
Kubernetes 1.34 and 1.35. CIS lists v2.1.0 separately and announces support
for Kubernetes 1.36 and 1.37 in that release. Managed distributions have
separate benchmark publications. These editions are reference context.
An uploaded manifest or live scan does not establish the applicable
benchmark profile or distribution for an arbitrary target.
[CIS v2.0.1 announcement](https://www.cisecurity.org/insights/blog/cis-benchmarks-june-2026-update) ·
[CIS v2.1.0 announcement](https://www.cisecurity.org/insights/blog/cis-benchmarks-november-2026-update) ·
[CIS Kubernetes distribution catalogue](https://www.cisecurity.org/benchmark/kubernetes)

The release notes establish edition scope. The public download route
requests registration and the v2.0.1 WorkBench page did not provide the
primary control text for this review. Exact control wording and audit
procedures remain unverified. The result carries local static indicators
and an unassessed CIS status. It contains no numbered control claims or
compliance score. [CIS download page](https://learn.cisecurity.org/benchmarks) ·
[CIS WorkBench v2.0.1 entry](https://workbench.cisecurity.org/benchmarks/26831)

| Local topic | Available evidence | Assessment limits |
| --- | --- | --- |
| Kubernetes Secret access and wildcard RBAC | Supplied rules and, where resolved, ServiceAccount bindings and scope. | A benchmark audit needs the applicable procedure, a complete grant inventory, and context for required privileges. |
| Privileged containers, privilege escalation and host namespace sharing | Explicit workload or Pod fields in the scanned objects. | Admission enforcement requires effective cluster policy, namespace settings, exemptions, and evidence from the applicable audit procedure. |
| ServiceAccount token automount | An explicit Pod or workload setting. | Applicability requires workload needs, effective configuration, and evidence about credential mounts. |
| Read-only root filesystem | A local check of the explicit container field. | An unset or unreadable field leaves the local check unassessed. |

For example, a visible `securityContext.privileged: true` is useful
static evidence for review. It establishes the requested container
configuration. Effective admission policy and compliance remain
unassessed. [Kubernetes 1.34 Pod Security Standards](https://v1-34.docs.kubernetes.io/docs/concepts/security/pod-security-standards/)

## Firefox verification

| Case | Evidence |
| --- | --- |
| Supported ATT&CK association | [T1609 reference](screenshots/framework-mapping/attack-reference.png) shows the explicit execution grant, the potential behavior label, and its source and limits. |
| Local CIS indicator | [Privileged container indicator](screenshots/framework-mapping/cis-local-indicator.png) shows the relevant T1611 condition, the local CIS indicator, and the edition and unassessed status. |
| Actionable finding without a mapping | [RBAC impersonation finding](screenshots/framework-mapping/finding-without-mapping.png) retains critical severity and binding evidence with an empty framework reference list. |

Build the frontend and start its preview and geckodriver using the
[graph verification commands](../lab/verification.md#cluster-graph-in-firefox).
Run the verifier from the repository root with the backend environment
active:

```bash
PYTHONPATH=k8sguard_initial/backend python -u \
  k8sguard_initial/evaluation/verify_framework_mappings.py --screenshots "$(mktemp -d)"
```

The verifier uploads a synthetic manifest to the loopback API. The lab
version establishes which CIS edition is relevant for review. The Firefox
cases exercise static configuration only.
