# Resume K8sGuard

This is the session handoff. Read [the product brief](K8sGuard-Agent-Brief.md) for approved scope, [STATUS.md](STATUS.md) for current evidence, and [the lab runbook](../lab/milestone-0/README.md) for exact commands. Check GitHub before starting because newer commits may supersede this checkpoint. Use the same repository in both sessions. The planning chat explains and reviews the next milestone. Ubuntu Codex implements and verifies it.

## Last verified checkpoint

- Module A passed its documented checks and [PR #1](https://github.com/huzzi-khan/K8sGuard/pull/1) was merged into main.
- Module B is in [draft PR #2](https://github.com/huzzi-khan/K8sGuard/pull/2) against main. The app displays audit, scheduling, process, and TCP evidence imported from a replay report. Continuous ingestion, durable checkpoints, and broader network coverage remain open.
- Module C is in [draft PR #3](https://github.com/huzzi-khan/K8sGuard/pull/3), stacked on Module B. Published checkpoint d8800524 contains implementation 9531e6b. The review UI showed retain, propose, and defer with separate risk and confidence. Offline reanalysis preserved two modeled grants and removed one. The lab API accepted a dry-run Role creation because the fixture Role was absent, rejected a deliberately invalid variant with 422, and left the Role inventory unchanged. See the [passing CI run](https://github.com/huzzi-khan/K8sGuard/actions/runs/47559139995). The Ubuntu run reported 123 passing backend tests, a clean build, and a passing Firefox demo.

## Next implementation checkpoint

Start by verifying the current branch, worktree, PR state, and CI. For Module C, extend lab validation to a seeded, existing fixture Role so the demo exercises a dry-run replacement as well as creation. Check that live rules match the reviewed snapshot, demonstrate rejection of drift or stale evidence, and compare the fixture inventory before and after. Keep this checkpoint review-only. Keep the supported grant scope explicit. After review, plan controlled lab approval, application and rollback, wider RBAC coverage, and NetworkPolicy evaluation. Module B durability is an independent remaining deliverable.

Keep commits small and preserve the original history. Review B first, then retarget C to main after B merges. Record results in STATUS.md and link the exact revision, CI run, and demo commands from the PR. Keep raw logs, kubeconfigs, and credentials out of shared notes.

## Paste into a fresh session

> Read docs/HANDOFF.md, docs/STATUS.md, and the relevant section of docs/K8sGuard-Agent-Brief.md from the latest milestone-4-rbac-review branch. Check GitHub and the local worktree for newer work. Briefly explain the next checkpoint and the evidence that will prove it. In the planning chat, review and provide the Ubuntu Codex prompt. In Ubuntu Codex, implement only that checkpoint, test it, update STATUS.md, and report the pushed commit and CI result.
