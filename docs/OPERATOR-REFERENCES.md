# Operator reference evidence

The collector uses the existing optional list-only allowlist. These are the
reference fields evaluated at this checkpoint. A namespaced target is
looked up in the source namespace.

| Source and supported API versions | Source field | Expected target and scope | Authoritative documentation |
| --- | --- | --- | --- |
| Certificate, `cert-manager.io/v1` | `spec.issuerRef` | `Issuer` in the Certificate namespace by default, or an explicitly named cluster-scoped `ClusterIssuer`. An omitted or empty group defaults to `cert-manager.io`. Both target kinds use `cert-manager.io/v1`. | [Certificate resource](https://cert-manager.io/docs/usage/certificate/), [Issuer scope](https://cert-manager.io/docs/concepts/issuer/) |
| ExternalSecret, `external-secrets.io/v1` and `v1beta1` | `spec.secretStoreRef` | `SecretStore` in the ExternalSecret namespace by default, or an explicitly named cluster-scoped `ClusterSecretStore`. Both target kinds use `external-secrets.io/v1` or `v1beta1`. | [ExternalSecret](https://external-secrets.io/latest/api/externalsecret/), [SecretStore](https://external-secrets.io/latest/api/secretstore/), [ClusterSecretStore](https://external-secrets.io/latest/api/clustersecretstore/), [v1beta1 reference](https://external-secrets.io/v0.12.0/api/spec/#secretstoreref) |

A visible reference target gives an ordinary relationship, including
Certificates from different namespaces that name one shared ClusterIssuer.
An unresolved reference has no graph edge. For a live scan with a complete
target list, the inspector can say the target was absent from that list.
A denied, unavailable, incomplete or skipped list leaves its existence
unknown. An upload reports absence from the submitted documents and leaves
live existence unknown.

A specific configuration concern is reported when a visible ExternalSecret
names a visible ClusterSecretStore whose nonempty namespace-name conditions
all exclude the ExternalSecret's namespace. Any matching condition is enough
to allow that namespace under this check. The collector projects only
explicit namespace-name conditions when every condition is understood.
Selector, regex, mixed and malformed conditions are outside this check.
The concern describes the declared reference and store fields. It does not
establish how any controller handled the object. [Current condition semantics](https://external-secrets.io/latest/api/clustersecretstore/), [v1beta1 condition semantics](https://external-secrets.io/v0.12.0/api/clustersecretstore/)

The inspector reports configuration evidence. Issuance, provider access,
Secret synchronization and controller readiness require separate runtime
evidence. External issuer APIs, per-item store overrides, nested
references and lookalike fields in other resource types are outside this
checkpoint. The live collector does not retain provider configuration,
Secret values, external keys or controller status.

## Firefox verification

| Case | Evidence |
| --- | --- |
| Shared ClusterIssuer | [Expected relationship](screenshots/operator-reference-evidence/shared-issuer.png) shows Certificates in two namespaces referring to one cluster-scoped issuer. Both edges stay ordinary in Findings. |
| Missing Issuer | [Unresolved target](screenshots/operator-reference-evidence/unresolved-target.png) shows the expected Issuer in the Certificate's namespace and the limits of the uploaded snapshot. |
| Store namespace restriction | [Configuration concern](screenshots/operator-reference-evidence/store-namespace-concern.png) shows the ExternalSecret namespace and the visible store condition that excludes it. |
| Restricted live collection | [List denied](screenshots/operator-reference-evidence/restricted-target.png) shows the collected Certificate and an unresolved ClusterIssuer. The lab verifier confirms the fixture issuer exists using the separate setup identity. |

Build the frontend and start the preview and geckodriver using the
[cluster graph verification commands](../lab/verification.md#cluster-graph-in-firefox).
From the repository root with the backend environment active and the named
disposable kind lab running, run:

```bash
PATH="$PWD/lab/milestone-0/.tools/bin:$PATH" PYTHONPATH=k8sguard_initial/backend \
  python -u k8sguard_initial/evaluation/verify_operator_reference_evidence.py --screenshots "$(mktemp -d)"
```

The verifier requires the Certificate and ClusterIssuer CRD names to be
free. It creates temporary synthetic CRDs without an Operator controller.
The scan identity can list Certificates only. The script cleans up the
test resources and scoped credentials at exit.
