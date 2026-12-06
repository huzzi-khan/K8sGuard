# Resume K8sGuard

Read the [product brief](K8sGuard-Agent-Brief.md), [tested status](STATUS.md),
[backend API handoff](BACKEND-API.md) and [lab runbook](../lab/milestone-0/README.md).
Fetch GitHub first and inspect the PR states before creating a new branch.

## Verified backend checkpoint

Module A and the first Module B and C reviews landed through PRs #1–#3.
The verified existing-Role checkpoint is
`fbe89addf4d91e4625394a90afaaf8caddfdede3` in [PR #4](https://github.com/huzzi-khan/K8sGuard/pull/4).
The backend implementation continues from that checkpoint on
`backend-runtime-and-policy`. Use [the branch CI runs](https://github.com/huzzi-khan/K8sGuard/actions/workflows/ci.yml?query=branch%3Abackend-runtime-and-policy)
and the backend PR to identify the exact handoff revision.

The backend follows both supported kind sources, stores normalized evidence
and checkpoints, exposes baseline history and observed deviations, records
immutable reviews, and supports the single approved Role fixture's apply and
rollback. The scoped ingress recommendation has separate model, admission and
live Calico evidence. The tested outcomes and the research comparison are
recorded in [STATUS.md](STATUS.md).

## Frontend pass

Reuse the existing Runtime Baseline and Policy Review views. Wire the
version 1 endpoints and show source health, unknown coverage, historic
baselines and count deviations. Keep RBAC risk, confidence, review,
admission, approval, apply and rollback visible as distinct states. Render
NetworkPolicy modeled reachability and admission separately from the lab's
connectivity evidence. Preserve the read-only default and keep the lab
control token private. Frontend code and assets were left untouched in the
backend pass.

Retain the documented scope. The approval workflow is restricted to the
named local kind fixture. Falco coverage is limited to the configured
process and outbound IPv4 TCP rules. Capture completeness, wider network
semantics and broader RBAC enforcement require additional evidence before
expanding the supported surface.
