# K8sGuard status

**Checkpoint · 2026-12-06 · `module-c-role-replace-checkpoint`**

Module A passed its documented scope and was merged into main in [PR #1](https://github.com/huzzi-khan/K8sGuard/pull/1). The Module B Runtime Baseline and first Module C review are also in main through [PR #2](https://github.com/huzzi-khan/K8sGuard/pull/2) and [PR #3](https://github.com/huzzi-khan/K8sGuard/pull/3). Continuous ingestion, durable restart checkpoints and broader TCP coverage remain open.

## Existing Role replacement and drift

Firefox generated the existing `legacy-settings` removal proposal against
the seeded `k8sguard-m0/routine-reader` Role. Policy Review reported
**accepted · dry-run replace**. After the verifier removed the
`routine-settings` rule from the fixture, the same review reported
**unavailable · dry-run replace** with “The live Role rules differ from the
reviewed input.”

| Attempt | Live ConfigMap GET rule names before → after | Live resource version before → after |
| --- | --- | --- |
| Matching reviewed rules | `routine-settings`, `legacy-settings` → same | `20459` → `20459` |
| Review stale after fixture edit | `legacy-settings` → same | `20461` → `20461` |

The verifier compared the complete rules arrays immediately around each
attempt. The fixture edit advanced the version between attempts. The
fixture Role was absent after cleanup. Policy Review used the existing
admission validator and did not apply the proposal.

Kind node readiness, the controlled RBAC evaluation, all 123 backend tests,
API smoke and the locked Node 22 frontend build passed locally. Firefox
also passed the earlier dry-run create and HTTP 422 rejection checks. The
[Firefox replacement check](../lab/milestone-0/README.md#check-replacement-and-stale-review-handling)
reproduces both outcomes.

## Policy Review and lab admission

Tested implementation `9531e6b`. Policy Review reads the imported version 1
baseline and runs the existing RBAC engine on the uploaded snapshot. It shows
retain, propose and defer decisions, with risk and confidence as separate
fields. The observation window, reasons and proposed diff are visible.

Firefox verified all three goals in the controlled demo. `routine-settings`
was retained, `legacy-settings` showed a diff that preserved two other modeled
grants, and `maintenance-settings` was deferred because its CronJob had no
scheduled opportunity in the window. The existing kind API **accepted** the
proposed Role in a server-side dry-run create because the fixture Role was
absent. A variant with an invalid label returned **HTTP 422** and the UI showed
**Rejected**. The lab namespace's Role inventory was identical before and after.

The offline result checks which modeled grants change in the supplied
snapshot. The admission result checks whether the lab API accepts the proposed
Role for the displayed operation. A replace check requires the live rules to
match the reviewed rules and carries the live resource version. The UI also
reports unavailable checks when the lab is disabled, unverifiable, unreachable,
or the live rules have drifted.

All 123 backend tests, API smoke, the locked frontend build and the Firefox
check passed. See the [demo commands](../lab/milestone-0/README.md#inspect-an-rbac-policy-review)
for reproduction. The lab check is limited to the verified local kind context
and its fixture namespace. Policy application, wider RBAC and NetworkPolicy
recommendations are subsequent work.

## First Module C RBAC review

Tested engine and verification revision `cada7f4`. The review joins Module A permission records to the version 1 baseline using service account, namespace, API group, resource, verb and object name. It reports the exposure of retaining each grant separately from confidence in changing it. The proposal is a unified diff and an offline reanalysis result.

The synthetic scenario declares its expected outcomes before evaluation. The review window is 12:01–12:02 UTC. The separate 03:00 UTC maintenance run is held out of the review input and shows the rare read's legitimate use.

| Grant | Expected and observed review decision | Simple audit-only decision |
| --- | --- | --- |
| `routine-settings` | Retain. The scheduled run read it in the observation window. | Retain |
| `legacy-settings` | Propose removing its one rule from `routine-reader`. The run and the exact read scope were covered in this fixture, and there was no matching read. Offline reanalysis preserved both other modeled grants. | Propose removal |
| `maintenance-settings` | Defer. The maintenance CronJob had no scheduled opportunity in the window. | Propose removal |

On these three fixture grants, the review proposed zero removals of required grants. Audit-only proposed one. This is a controlled case, with two required grants and one intentionally unnecessary grant.

## Reproduce

From `k8sguard_initial/` with the backend environment loaded:

```bash
PYTHONPATH=backend python evaluation/rbac_review_check.py
(cd backend && python -m pytest tests -q)
PYTHONPATH=backend python evaluation/ci_smoke.py
```

All 119 backend tests and API smoke checks passed locally. The evaluation command emits the decisions, evidence, window and diff as JSON. For an existing version 1 baseline, run `PYTHONPATH=backend python -m app.rbac_review --help` for the offline inputs.

## Limits

The diff gate covers one explicit named ConfigMap GET rule in a namespaced Role with a single ServiceAccount binding. A fixture or reviewer must declare coverage for the exact source, window and read scope. Replay coverage by itself leaves live capture completeness unknown. Shared or overlapping grants, ambiguous attribution, audit gaps and unresolved static references defer changes. The confidence labels are rules for review. Validation is offline over the supplied Module A snapshot. This checkpoint generates a review artifact and performs no cluster writes. NetworkPolicy recommendations, approval and policy application remain later work.
