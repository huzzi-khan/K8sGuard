# K8sGuard status

**Checkpoint · 2026-12-05 · `milestone-3-audit-replay`**

**Module A.** The documented scope passed at `356797e`. PR #1 remains open for review with all three hosted checks passed. Operator evidence covers list-only collection and reference resolution with synthetic objects. Controller behavior and supervisor approval of the FastAPI/React architecture remain unverified. [Module A PR](https://github.com/huzzi-khan/K8sGuard/pull/1)

**Module B.** The Falco baseline extends scheduling checkpoint `084e6b2`. Tested implementation `5bbfd7a` replays two lab Falco rules alongside the existing Kubernetes audit and scheduling reports. The baseline joins evidence through a read-only snapshot of Pods, containers and owners.

| Command | Result |
| --- | --- |
| `lab/milestone-0/lab.sh falco` then `lab/milestone-0/lab.sh verify-falco-baseline` | On kind v1.34.3 with Falco 0.45.1, the scheduled workload showed one ConfigMap GET (HTTP 200), one observed Job run, one `cat` execution and one successful TCP connect. The manual control Job supplied one additional GET. Duplicate replay produced byte-identical output and the audit section matched audit-only replay with 2 observed API uses. |
| `lab/milestone-0/lab.sh verify-audit-replay` and `lab/milestone-0/lab.sh verify-audit-schedule` | The audit-only check retained 1 use and 1 denial. The scheduling check retained 2 uses with a verified owner and an uncertain owner under the partial snapshot. The original Falco process and connect checks also passed. |
| `lab/milestone-0/lab.sh verify-app` | 109 backend tests passed, including 4 new Falco tests and the 10 audit and scheduling regressions. API smoke, evidence generation, locked frontend build and the read-only scan passed. |

In the 18:34:11.532690–18:35:05.987435 UTC window, API authentication identified the scheduled Pod by UID. The Falco process and connect alerts shared container ID prefix `af9e2c00638d`, which matched a unique container on that same Pod. The connect targeted the lab echo Pod at `10.244.233.138:8080` and reported `SUCCESS`.

**Limits.** Live TCP evidence covers one successful outbound IPv4 connection from BusyBox `wget` to another Pod on TCP port 8080. Ingress, IPv6, UDP, failures, traffic volume and capture completeness remain unverified. Process evidence covers the lab's `cat` rule. Names alone leave attribution uncertain, and deleted Pods or missing container metadata can prevent a match. The scheduling snapshot still cannot establish deleted Jobs or earlier configuration changes.

**Next after review.** Dashboard expansion and Module C are subsequent work.

See the [brief](K8sGuard-Agent-Brief.md), [Module A verification](../lab/verification.md), and [Falco baseline commands](../lab/milestone-0/README.md#replay-a-falco-workload-baseline).
