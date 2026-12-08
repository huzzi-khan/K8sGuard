# Backend API handoff

Use the local FastAPI service on `127.0.0.1:8000`. The new results use
`schema_version: 1`. The existing scanner, replay import, current baseline
and Policy Review endpoints retain their response shapes. Configure a private
`K8SGUARD_STATE_DB` for restart durability and historical review links.
Without it, the most recent import and reviews are held in memory and lab
approval and writes are disabled.

| Method and route | Input | Result |
| --- | --- | --- |
| `POST /api/scans/manifests` | Multipart `file` | Module A scan with `scan_id` and `coverage`. The graph and findings remain available at `GET /api/scans/{scan_id}/graph` and `/findings`. |
| `POST /api/scans/live` | `X-Local-Scan-Token` and configured read-only kubeconfig | Scoped scan with `coverage`, `cluster_context`, `collection_errors` and `collection_partial`. |
| `POST /api/baselines` | Multipart `file` containing the normalized replay report | Version 1 workload baseline. |
| `POST /api/baselines/materialize` | Multipart `snapshot` containing the envelope below | Version 1 baseline from persisted live events and a supplied workload metadata snapshot. Also becomes current. |
| `GET /api/baselines/current` | None | Baseline or JSON `null`. |
| `GET /api/baselines/history` | Persistence enabled | Up to 32 retained snapshots with ID, sources, storage time and window. |
| `GET /api/baselines/history/{id}` | Stored baseline ID | Full version 1 baseline. |
| `GET /api/baselines/deviations?reference={id}&observed={id}` | Two ordered, nonoverlapping windows of equal duration from the same sources | Observed count deltas for matching workload UIDs, nominal slots without retained runs, and both windows' coverage. |
| `POST /api/policy-reviews` | Multipart `manifests` snapshot and optional `coverage` JSON | RBAC review and immutable proposal digests. |
| `GET /api/policy-reviews/current`, `GET /api/policy-reviews/{id}` | Optional review ID | Current or historical review. Current is JSON `null` before the first review. |
| `POST /api/policy-reviews/{review_id}/grants/{grant_id}/admission` | Stored review and grant IDs | Dry-run operation `create` or `replace` and status `accepted`, `rejected` or `unavailable`. |
| `POST /api/lab-policy-actions/approvals` | Approval JSON and `X-Lab-Control-Token` | HTTP 201 with reviewer, digest, target, approval time and exact prior Role. |
| `POST /api/lab-policy-actions/approvals/{id}/apply`, `/rollback` | Approval ID and control token | `applied` or `rolled_back`, with verified Role and workload access HTTP results. |
| `GET /api/lab-policy-actions/approvals/{id}` | Approval ID and control token | Approval, apply and rollback intents and results, and failed attempts. |
| `POST /api/network-reviews` | Multipart `manifests` containing the Pod/Namespace/policy inventory and `coverage` JSON | `propose` or `defer`, with reasons, evidence, modeled before/after flows and optional manifest/diff. |
| `GET /api/network-reviews/{review_id}` | Stored review ID | NetworkPolicy review artifact. |
| `POST /api/network-reviews/{review_id}/admission` | Stored review ID | Separate dry-run create verdict from the verified kind API. |

## Scan coverage

The full scan response, saved scan at `GET /api/scans/{scan_id}` and JSON
export include `coverage`. `scanned_at` is the scan start in UTC. The
live source is `live_cluster`, with the configured kubeconfig `context`
and `scope: "cluster"`. Each row identifies a requested built-in or
optional Operator type by `resource` (Kubernetes plural), `kind` and
`api_version`. The row's scope is `all_namespaces` for namespaced
resources or `cluster` for cluster-scoped resources. Lists are read
sequentially and may reflect different points in time.

| Live status | Meaning |
| --- | --- |
| `read` | A complete list response was received. A count of zero means the list was empty. |
| `denied` | The API returned HTTP 401 or 403. The count of zero describes what the collector received. |
| `unavailable` | The API, endpoint or supported versions could not provide a list. |
| `incomplete` | A list had missing or malformed entries or indicated another page. The count includes the usable items retained for analysis. |
| `not_requested` | The optional Operator collector was disabled. |

For attempted lists, `api_version` is the last version tried. For
disabled types, it is the preferred version. `collection_errors` retains
its text warnings and `collection_partial` is true for denied, unavailable
or incomplete lists. A successful empty list can produce a usable scan with
zero objects. If collection produced zero objects and zero complete lists,
the live API returns 503 with its existing `detail` and the available
collection metadata. Client setup failures return 503 with `detail`.

The manifest upload source is `manifest_upload`, with
`scope: "submitted_manifests"` and no context. Each row reports one
`api_version` and `kind` present in the upload, with status `provided`
and a count of supplied documents. An upload establishes only what was
supplied. The live collector does not list Secret objects. Coverage and
exports contain no Kubernetes or local scan tokens or Secret values.
The graph, findings and legacy scan fields remain available to existing
consumers. The CLI export retains its top-level `source:
"live_cluster_snapshot"` and uses the same coverage object as the API.

For example, in the kind lab, the standard scanner reads the
`echo-ingress` NetworkPolicy and can inspect which supplied Pods match it.
The Pod-only scanner still shows the echo Pod, while its NetworkPolicy row
says `denied`. That scan leaves the administrator without evidence about
which policies select the Pod.

## Operator reference evidence

The full scan and export include `operator_references`. The existing
`status` describes whether a target was resolved. `outcome` distinguishes
`expected`, `unresolved`, and `configuration_concern`. Each row identifies
the source object, supported reference field, target kind and scope,
expected object ID, and target visibility. `target` is populated for
observed objects. An unresolved reference creates no relationship edge.

`target_visibility` distinguishes a target absent from a successful list
from collection gaps and absence from an upload. The store namespace
concern includes the observed explicit namespace names. The [supported
reference table](OPERATOR-REFERENCES.md) lists field semantics, API versions,
and upstream documentation.

## Finding explanations

`EFFECTIVE_SECRET_READ` and `PRIVILEGED_CONTAINER` include an additive
`explanation` in the full result and findings endpoint. The existing
`severity` describes impact. `explanation.confidence` describes whether the
snapshotted evidence directly supports the finding (`configuration_evidence`)
or warrants conditional review (`conditional`). Source rows identify the
Kubernetes object, field, supported value and whether the source was
observed. A directly matched RBAC rule reports its `rules[n]` field. A rule
resolved through aggregation reports the effective rule.

Read these fields alongside the scan's separate `coverage` and
`unresolved_references`. A coverage gap never creates a severity-bearing
finding. The graph retains the existing assessment fields and uses
`conditional_review` for a Secret-read finding whose subject or binding
evidence remains unresolved. See the [rule decisions](FINDING-SEVERITY.md).

## Framework references

`mitre_attack` contains the supported technique ID, source URL, rationale
and evidence limit. `relationship` is `potential_behavior` or
`relevant_condition`. An empty list leaves the finding and its severity
available. Framework graph edges use `semantic_only: true`.

`cis_kubernetes` describes local static indicators and the benchmark
edition used as reference context. `reference_edition` and
`reference_distribution` identify that publication's scope.
`benchmark_version` and `control_id` remain null, and the CIS
`assessment_status` is `unassessed`. The existing `cis_checks.status`
reflects only local fields. `local_result` reports
`indicator_present`, `indicator_absent` or `unassessed`.
See the [framework decisions and primary sources](FRAMEWORK-MAPPINGS.md).

## Runtime window and source health

The materialization upload uses the collector's source labels and a half-open
UTC window. Capture the snapshot at or after the window end. Include only
v1 Pods and batch/v1 Jobs and CronJobs and their required ownership,
container and scheduling metadata.

```json
{
  "audit_source": "kind-k8sguard-m0/configmap-get",
  "falco_source": "kind-k8sguard-m0/falco",
  "window": {
    "start_inclusive": "2026-12-06T16:09:00Z",
    "end_exclusive": "2026-12-06T16:10:00Z"
  },
  "snapshot": {
    "source": "kind-k8sguard-m0/configmap-get",
    "captured_at": "2026-12-06T16:10:05Z",
    "items": []
  }
}
```

`audit_coverage` and `falco_coverage` report `ingestion_status` as
`reading`, `unavailable`, or `unconfigured` for collected windows.
`capture_gaps`, `retention_gap`, `expired_on_arrival`,
`poll_before_window_end` and `last_poll` describe known delivery limits.
Read malformed and uncertain evidence alongside those limits.
`cluster_capture_completeness` remains `unknown`. Permission use, denied
requests, process alerts and TCP connects are separate counters.
`unattributed_audit` and `unattributed_falco` preserve unresolved identity.
An absent run or lower event count in a comparison can reflect capture
limits, workload turnover or an incomplete metadata snapshot.

### Open workload evidence from a scan

Module A's graph exposes `uid` on native Pod, Job and CronJob nodes when
their collected metadata supplies it. The graph endpoint and scan export
carry the same optional field. From a supported workload or its finding,
open runtime evidence to read `GET /api/baselines/current`. Materialize
live evidence from the collector and a workload snapshot, or import a
normalized replay report. The existing API also lets operators browse
and compare retained windows.

The link matches kind, namespace, name and UID. It shows evidence at the
workload identity retained by the baseline, which can roll a scheduled
Pod and Job up to their CronJob. Missing or changed UIDs leave same-name
candidates unverified. Related requests without a verified workload link
stay visible under uncertain attribution, including requests made with
a shared ServiceAccount. Successful attributed uses and denied attempts
are displayed separately from unobserved use. CronJob attribution and
observed scheduled runs retain their separate evidence. Capture gaps,
missing observations and ambiguous attribution provide no basis for
tightening access.

## RBAC review and controlled changes

A recommendation carries `decision` (`retain`, `propose_removal` or
`defer`), `reasons`, `risk_of_retaining`, `change_confidence`,
`confidence_signals` and `evidence`. Use the reasons to explain a decision.
The confidence values are `observed_use`, `sufficient_for_review` and
`insufficient`. A proposal has `target`, `before_rules`, `reviewed_binding`,
`observation_window`, `unified_diff`, `validation` and `proposal_digest`.
Declaring an exact named read scope uses the existing
`complete_named_reads` entries of `AuditCoverage`. A known ingestion gap
forces deferral for an otherwise unobserved grant.

Approval example using IDs and the digest returned by Policy Review:

```json
{
  "review_id": "review UUID",
  "grant_id": "grant ID",
  "proposal_digest": "digest from the proposal",
  "reason": "The routine read is retained in the disposable fixture."
}
```

A successful apply has `status: "applied"`, `admission: "accepted"` and
`workload_access: {"routine-settings": 200, "legacy-settings": 403}`.
Rollback restores the earlier rules and both reads return 200. The stored
Role keeps the action annotation for retry reconciliation. After a lost
response, check the history and retry the same action ID. Intent without a
result means the outcome requires reconciliation. An already verified
request returns its recorded result. Each mutating request requires the
trusted local control token and a separate configured Kubernetes writer.

## NetworkPolicy review

`coverage` declares the Falco source, observation window, namespace,
`destination_uid`, `required_peer_uids`, `unnecessary_peer_uids` and
a nonempty `basis` for the closed fixture inventory. The supported protocol
and port are TCP and 8080. Use Pod UIDs from the snapshot and supply the
current Pod IPs and labels. A proposal requires attributed successful
required-peer connects and evaluates the additive policy union for both
source egress and destination ingress. The declaration identifies the
unnecessary peer. Lack of a Falco alert alone cannot do that.

Show the modeled reachability separately from the subsequent admission
response. The review artifact reports `live_connectivity: "unverified"`.
The independent lab command runs the CNI probes and reports connectivity.
Ingress-only generation leaves the fixture's DNS egress in place.

## Error states

| HTTP status | Meaning |
| --- | --- |
| 403 | Missing or invalid local scan/control token. |
| 404 | Unknown or no longer retained artifact, grant or proposal. |
| 409 | Missing baseline, incompatible comparison windows, expired approval, changed live state, refused write, or failed verification. Read `detail`. |
| 413 | Upload exceeds the 2 MiB limit. |
| 422 | Invalid inputs or unsupported request structure. |
| 503 | Durable storage, lab verification or lab write path unavailable. A recorded intent can require reconciliation. |

Admission endpoints report Kubernetes refusal as a versioned verdict, while
an API request error uses FastAPI's `detail` field. Ordinary offline and read
routes are intended for a trusted local operator. Keep the service bound to
loopback and keep database and credential files private.
