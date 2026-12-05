# K8sGuard status

**Checkpoint · 2026-12-06 · `milestone-4-rbac-review`**

Module A passed its documented scope and was merged into main in [PR #1](https://github.com/huzzi-khan/K8sGuard/pull/1). This branch is stacked on the verified Module B Runtime Baseline checkpoint `44cb2b8`. Continuous ingestion, durable restart checkpoints and broader TCP coverage remain open.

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

The diff gate covers one explicit named ConfigMap GET rule in a namespaced Role with a single ServiceAccount binding. A fixture or reviewer must declare coverage for the exact source, window and read scope. Replay coverage by itself leaves live capture completeness unknown. Shared or overlapping grants, ambiguous attribution, audit gaps and unresolved static references defer changes. The confidence labels are rules for review. Validation is offline over the supplied Module A snapshot. This checkpoint generates a review artifact and performs no cluster writes. NetworkPolicy recommendations, server-side checks, approval and policy application remain later work.
