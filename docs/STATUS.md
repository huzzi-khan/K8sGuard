# K8sGuard status

**Checkpoint · 2026-12-05 · `milestone-3-audit-replay`**

**Module A.** The documented scope passed at `356797e`. PR #1 remains open for review with all three hosted checks passed. Operator evidence covers list-only collection and reference resolution with synthetic objects. Controller behavior and supervisor approval of the FastAPI/React architecture remain unverified. [Module A PR](https://github.com/huzzi-khan/K8sGuard/pull/1)

**Module B.** The scheduling checkpoint extends published audit replay `9e4de3e`. Tested implementation `f7b57b1` adds optional Pod, Job and CronJob context from a replayable metadata snapshot. The original audit report and permission counts are preserved.

| Command | Result |
| --- | --- |
| `lab/milestone-0/lab.sh verify-audit-schedule` | A UTC CronJob created a Job with a start time in the window. A suspended CronJob had the same nominal opportunity with no observed run. The scheduled and manual Jobs made two allowed ConfigMap GETs under the same account. The full snapshot resolved both owners. In the partial snapshot the scheduled ownership chain was verified and the manual Job's absent owner was reported as uncertain. Duplicate input gave a byte-identical report with 2 uses. |
| `lab/milestone-0/lab.sh verify-audit-replay` | The original test still reported one allowed use and one separate denial. Duplicate input kept the usage count at 1. |
| `lab/milestone-0/lab.sh verify-app` | 105 backend tests passed, including five new schedule tests and the five existing audit replay tests. API smoke, evidence generation, locked frontend build and the read-only scan passed. |

The final kind v1.34.3 run used the window 18:23:34.461183 to 18:24:04.149095 UTC. One Job matched the 18:24 UTC slot. The deliberately incomplete snapshot still retained both allowed audit events.

**Limits.** Schedule opportunities use the configuration captured in the snapshot. History, deleted Jobs, and whole-cluster audit completeness remain unknown. Schedule evaluation requires an explicit time zone and a supported expression within a window of up to seven days without an offset change. A Job start records controller processing. A permission-use count requires audit evidence. A shared account without Pod UID evidence remains uncertain at the workload level.

**Next after review.** Bring Falco observations into the baseline using verified workload identities. Dashboard work follows separately.

See the [brief](K8sGuard-Agent-Brief.md), [Module A verification record](../lab/verification.md), and [scheduling and replay commands](../lab/milestone-0/README.md#add-job-and-cronjob-context-to-audit-replay).
