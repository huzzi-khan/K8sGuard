# K8sGuard status

**Checkpoint · 2026-12-05 · `milestone-0-1-validation`**

**Current milestone.** Milestones 0 and 1 are verified. Module A passed its documented Milestone 2 acceptance checks at `356797e`. The acceptance record is ready for review into `main`. The local kind cluster `k8sguard-m0` is running for Milestone 3.

**Verified.** Kubernetes readiness, Calico ingress enforcement, metadata-only API audit, Gatekeeper admission and Falco process and TCP observations passed. The working tree passed 95 backend tests, API and fixture smoke checks, evidence generation and the production frontend build. Firefox verified upload recovery, the graph and inspector, JSON export and collection warnings. The read-only live scan returned zero collection errors with the default scope. The opt-in Operator check verified list-only collection and reference resolution with synthetic cert-manager and External Secrets objects. Denied lists appeared as partial coverage.

**Open blockers and limits.** Local Milestone 3 work can proceed. Supervisor approval of the FastAPI/React architecture remains unverified. Operator controller behavior and wider runtime signal coverage are outside the verified cases.

**Next task.** Start Module B with metadata-only Kubernetes audit ingestion. Normalize allowed and denied events with source and identity, deduplicate them, and verify attribution to a lab workload service account.

See the [project brief](K8sGuard-Agent-Brief.md), [verification record](../lab/verification.md), and [lab runbook](../lab/milestone-0/README.md).
