# K8sGuard status

**Checkpoint · 2026-12-05 · `milestone-3-audit-replay`**

**Module A.** The documented scope passed at `356797e`. PR #1 remains open for review with all three hosted checks passed. The live Operator check covered list-only collection and reference resolution with synthetic objects. Controller behavior and supervisor approval of the FastAPI/React architecture remain unverified. [Module A PR](https://github.com/huzzi-khan/K8sGuard/pull/1)

**Module B.** The Runtime Baseline dashboard extends the verified Falco checkpoint `42e8b31`. Tested implementation revision `9789dbf` imports the normalized replay report through FastAPI and exposes schema version 1 at `GET /api/baselines/current`. The JSON links audit evidence and its permission-use flag to workload UIDs and keeps schedules, process events and TCP events distinct. It also exposes unresolved evidence and coverage for consumers that do not use the dashboard.

| Command | Result |
| --- | --- |
| `lab/milestone-0/lab.sh verify-falco-baseline --report` | The existing kind lab captured an HTTP 200 ConfigMap GET, a matching Job run, a `cat` execution and a successful outbound TCP connection for the active CronJob. Separate audit-only and duplicate-replay comparisons passed. |
| `python k8sguard_initial/evaluation/verify_runtime_baseline_browser.py --live-report /private/baseline.json` | Firefox displayed the empty state, recovered after an invalid upload and showed unattributed API and Falco evidence from the synthetic report. The live workload displayed one API permission use, one scheduled opportunity, one observed Job run, one process observation and one TCP connect. The Job name and echo endpoint matched the replay. |
| `lab/milestone-0/lab.sh verify-app` | 114 backend tests passed. API smoke, fixture evidence, locked frontend build and read-only live scan passed. |

The live replay window was 18:41:18.637350–18:42:06.024427 UTC on 2026-12-05. The selected CronJob was `audit-falco-1796496078-30429-active`. Its 18:42 UTC slot matched a Job start, and Falco recorded the connect to `10.244.233.138:8080` as `SUCCESS`.

**Remaining Module B work.** Add continuous ingestion, durable restart checkpoints and explicit log-rotation, delayed-event and retention handling. The current API keeps the latest successful import in memory and starts empty after a restart. Broader runtime baselines and deviation evaluation still need evidence. Verified TCP coverage remains one successful outbound IPv4 connect by BusyBox `wget` to another lab Pod on port 8080. Ingress, IPv6, UDP, failures, traffic volume and capture completeness remain unverified.

See the [brief](K8sGuard-Agent-Brief.md), [Module A verification](../lab/verification.md), and [Runtime Baseline demo](../lab/milestone-0/README.md#inspect-a-replay-report-in-runtime-baseline).
