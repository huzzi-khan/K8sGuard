# K8sGuard status

**Checkpoint · 2026-12-05 · `milestone-3-audit-replay`**

**Module A.** Passed its documented Milestone 2 scope at `356797e`. PR #1 carries the closeout into `main` and all three hosted checks passed. The Operator check covered list-only access and reference resolution on synthetic cert-manager and External Secrets objects. Controller reconciliation and supervisor approval of the FastAPI/React architecture remain unverified. [Module A PR](https://github.com/huzzi-khan/K8sGuard/pull/1)

**Module B.** The first audit checkpoint is ready for review. Tested implementation revision `722eab1` takes metadata-only Kubernetes audit JSONL and reports observed permission use, denied attempts, and coverage limits for one source and observation window.

| Command | Result |
| --- | --- |
| `lab/milestone-0/lab.sh verify-audit-replay` | On kind v1.34.3, service account `audit-replay-1796494370-31684` made two ConfigMap GETs in `k8sguard-m0`. Both were attributed to it. HTTP 200 counted once and HTTP 403 was recorded separately. Double replay produced a byte-identical report with 1 use. |
| `cd k8sguard_initial/backend && python -m pytest tests -q` | 100 passed, including 5 audit replay regressions. |
| `cd k8sguard_initial && PYTHONPATH=backend python evaluation/ci_smoke.py` | Passed. Evidence generation and the locked frontend production build also passed. |

**Limits.** The live window was 18:12:50.461973 to 18:12:53.468349 UTC on 2026-12-05 and covered two completed ConfigMap GETs. Replay rebuilds a report from supplied files and marks overall capture completeness unknown. Live log following, durable offsets, broader runtime coverage, and workload-owner correlation remain open.

**Next task after review.** Add Job/CronJob ownership and schedule context for service-account activity. Falco baseline integration and dashboard work follow separately.

See the [brief](K8sGuard-Agent-Brief.md), [Module A verification record](../lab/verification.md), and [audit replay commands](../lab/milestone-0/README.md#replay-one-workloads-api-audit-evidence).
