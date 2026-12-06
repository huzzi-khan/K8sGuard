# K8sGuard status

## Frontend prototype checkpoint

The browser and report screenshots use implementation
`1a5e63e640d8a5f7344d84f12f1e3fe2435641c0`, based on `main` at
`22d98f5` after [Policy Review PR #6](https://github.com/huzzi-khan/K8sGuard/pull/6).
The FastAPI backend and wire contracts are unchanged. The frontend reuses
the table and Radix tab patterns from PR #6 with the existing Sass theme.
Mobbin MCP remained signed out in Ubuntu, so the documented public
references from PR #6 guided this pass.

| Check | Result | Observed evidence |
| --- | --- | --- |
| Scans and findings | Pass | Firefox rejected invalid YAML and recovered on a valid upload. Keyboard navigation selected a finding, opened its Role in the graph and focused the evidence inspector. The scoped live scan succeeded. A separate Pod-only identity produced partial-collection warnings, which expanded with the keyboard. |
| Runtime Baseline | Pass | Firefox loaded replay evidence and retained history, preserved attribution gaps, displayed storage-disabled and empty states, and rejected an invalid comparison with HTTP 409. A valid comparison showed one fewer process alert in the second synthetic window. Live materialization read captured Falco evidence and displayed unconfigured audit status for that test source. |
| RBAC Policy Review | Pass | Firefox passed loading, empty and invalid-input states, keyboard filters and tabs, retain/propose/defer, accepted create and replace, HTTP 422 rejection, and live rules drift. Full Role rules stayed unchanged around each replacement attempt, with resource version `51704` for the accepted dry run and `51707` for the stale attempt. |
| NetworkPolicy Review | Pass | Firefox showed proposal and deferral, attributed flow evidence, the modeled before/after table, policy diff, accepted dry-run creation, HTTP 409 name conflict, and unavailable admission when disabled. Admission stayed separate from live connectivity. |
| Independent live lab | Pass | Kind readiness, Calico, audit replay, Gatekeeper, Falco process and TCP probes, and the scheduled Falco baseline passed. The generated ingress policy preserved required HTTP and DNS and blocked the unnecessary HTTP request by timeout. |
| Build and regressions | Pass | The locked Node 22 build, all 134 backend tests and API smoke passed. |

Run the [prototype verification commands](../lab/milestone-0/README.md#verify-the-frontend-prototype-and-capture-report-screenshots)
for the production Vite preview, Firefox, isolated API processes, and live
fixture setup. The workflow runs `python -m pytest tests -q`,
`evaluation/ci_smoke.py`, `verify_backend_lab.py network --browser-inputs`,
and `verify_frontend_prototype.py` with the prepared private directory.
See the [branch CI runs](https://github.com/huzzi-khan/K8sGuard/actions/workflows/ci.yml?query=branch%3Afrontend-prototype).

### FYP report screenshots

| View | Sanitized capture | Input |
| --- | --- | --- |
| Scan overview | [scan-overview.webp](screenshots/frontend-prototype/scan-overview.webp) | Committed synthetic manifest |
| Graph evidence | [graph-evidence.webp](screenshots/frontend-prototype/graph-evidence.webp) | Same scan, with the finding linked to `Role/demo/excessive` |
| Runtime comparison | [runtime-comparison.webp](screenshots/frontend-prototype/runtime-comparison.webp) | Two synthetic windows |
| RBAC decision and diff | [rbac-evidence.webp](screenshots/frontend-prototype/rbac-evidence.webp) · [rbac-diff.webp](screenshots/frontend-prototype/rbac-diff.webp) | RBAC review fixture |
| NetworkPolicy review and admission | [network-review.webp](screenshots/frontend-prototype/network-review.webp) · [network-admission.webp](screenshots/frontend-prototype/network-admission.webp) | Captured kind Falco flow and verified kind API |

The prototype covers the same-namespace IPv4 TCP 8080 ingress fixture with
an explicit peer inventory. Falco evidence does not establish complete
traffic capture, and the browser does not treat admission as a live
connectivity result. Runtime comparisons require equal-length, ordered,
nonoverlapping windows from the same sources. Live scan findings are bounded
by the scanner's read scope. Policy writes remain restricted to the backend's
disposable lab controls. The final PDF and LaTeX remain a separate pass.

## Verified backend checkpoint

**Backend checkpoint · 2026-12-06 · `backend-runtime-and-policy`**

The backend branch starts at the verified existing-Role checkpoint
`fbe89addf4d91e4625394a90afaaf8caddfdede3` from [PR #4](https://github.com/huzzi-khan/K8sGuard/pull/4).
Implementation `76c0d3c92a370c32663f0ebbd3efd4044ddd9a94` passed 134
backend tests, API smoke, and the backend kind checks below. See the
[branch CI runs](https://github.com/huzzi-khan/K8sGuard/actions/workflows/ci.yml?query=branch%3Abackend-runtime-and-policy),
[lab commands](../lab/milestone-0/README.md#verify-backend-acceptance-in-kind)
and [frontend API handoff](BACKEND-API.md).

| Area | Result | Evidence from the disposable lab and backend suite |
| --- | --- | --- |
| Module A contracts | Pass | Clean install, fixture smoke, upload HTTP 200 → 422 → 200 and unauthenticated live scan HTTP 403. The scoped scanner found echo with zero collection errors. It could list Pods and could neither create Deployments nor read Secrets. |
| Module B collection and restart | Pass | The direct kind collector found 98 audit and 34 Falco normalized records in one fixed window and preserved those counts on restart. The scoped live Falco rotation replay also preserved process and TCP counts. Tests covered interrupted transactions, delayed and duplicate delivery, retention, lost input and database schema checks. |
| Module B evidence limits | Pass within configured sources | Live audit equivalent replay had one allowed and one denied named ConfigMap GET. The live CronJob probe attributed one scheduled run, one API use, one process alert and one TCP connection. Audit, Falco and schedule completeness remain unknown outside their inputs. |
| Module C RBAC dry run | Pass | The matching replace left the full rules and resource version `47803` unchanged. The stale attempt gave the live-rules drift reason and left the drifted rules and version `47812` unchanged. |
| Module C approval and rollback | Pass in kind | The scoped writer applied after recorded approval. The required GET remained 200 and the removed GET returned 403. The retry returned the same record. Rollback restored the original rules and both reads returned 200. Changed resource version was blocked live. Admission rejection, concurrent updates and lost-response reconciliation passed targeted regressions. |
| Module C NetworkPolicy | Pass for scoped ingress | The model allowed the required peer and denied the unnecessary peer. Server-side admission accepted the generated policy. After installation, required TCP 8080 succeeded, cluster DNS resolved, and the unnecessary TCP 8080 attempt timed out. The pre-policy fixture let both clients reach echo. |

The RBAC comparison fixes two required grants and one unnecessary grant
before evaluation. Each table entry reports **required wrongly proposed,
unnecessary identified, unnecessary missed, deferred** across the three
grants for that case.

| Case | Evidence-aware review | Audit-only subtraction |
| --- | --- | --- |
| Routine 12:01–12:02 UTC | 0, 1, 0, 1 | 1, 1, 0, 0 |
| Maintenance 03:00–03:01 UTC | 0, 0, 1, 2 | 1, 1, 0, 0 |
| Routine window with an injected ingestion gap | 0, 0, 1, 2 | 1, 1, 0, 0 |

RBAC uses exact named ConfigMap GET scopes. Multiple names in one rule
require complete declared evidence for every name and are reviewed as
one removal. Ambiguous workloads, shared or overlapping grants and broad
rules defer when absence is the only evidence. Schedule and permission
coverage are exposed. This fixture has insufficient peer data for
corroboration or a calibrated confidence score. The write path supports
only the single disposable Role fixture. NetworkPolicy coverage is
same-namespace IPv4 TCP 8080 ingress with an explicit peer inventory.
Falco connect alerts lack a complete traffic inventory, and the lab
checks DNS preservation separately. Production application, broader
sensor/policy support and frontend integration remain outside this pass.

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

## First-review limits

The first review checkpoint covered one explicit named ConfigMap GET rule in a namespaced Role with a single ServiceAccount binding. A fixture or reviewer declares coverage for the exact source, window and read scope. Replay coverage by itself leaves live capture completeness unknown. The backend checkpoint above records the additional supported cases and live validation.
