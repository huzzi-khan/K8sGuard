# K8sGuard verification — 2026-12-05

## Cluster graph in Firefox

Open **Attack graph** to see the collected inventory grouped by namespace,
with a separate cluster-scoped group. Expand a namespace or find a resource
by name, kind, or stable ID. Select a workload and choose **Expand workload**
to follow its relationships. Switch to **Access** to inspect a grant, its
binding and role. Switch to **Coverage** to review per-resource-type
visibility with the same selection. The graph labels relationship targets
that were only referenced in the snapshot.

| Evidence | Check |
| --- | --- |
| [Visible inventory](../docs/screenshots/cluster-graph/overview.png) | The standard kind scan groups 257 objects. Cluster-scoped resources can be expanded and paged. |
| [Source inspector](../docs/screenshots/cluster-graph/source-inspector.png) | The offline `data-service` Deployment leads to its service account, RoleBinding, and the Role rule granting Secret reads. Coverage describes the submitted manifests. |
| [Partial scan](../docs/screenshots/cluster-graph/partial-scan.png) | The Pod-only scan still shows `Pod/k8sguard-m0/echo`. The NetworkPolicy list is denied, so the scan cannot determine the full set of policies that select echo. |

From the repository root, build the frontend and start the preview on
port 5174 and geckodriver on port 4445 in separate terminals:

```bash
npm --prefix k8sguard_initial/frontend ci --no-audit --no-fund
npm --prefix k8sguard_initial/frontend test
npm --prefix k8sguard_initial/frontend run build
(cd k8sguard_initial/frontend && npm exec -- vite preview --host 127.0.0.1 --port 5174 --strictPort)
geckodriver --host 127.0.0.1 --port 4445
```

With the backend Python environment active and the disposable kind lab
running, run the verifier from the repository root. It starts the API
on port 8000 and uses the same two read-only identities as the scan coverage
verifier. It also checks that the finding-to-graph shortcut focuses its
source object in the inspector.

```bash
export PATH="$PWD/lab/milestone-0/.tools/bin:$PATH"
export PYTHONPATH=k8sguard_initial/backend
python -u k8sguard_initial/evaluation/verify_cluster_graph.py --screenshots "$(mktemp -d)"
```

## Scan coverage in the disposable kind lab

The standard scanner is expected to read all 13 built-in resource types,
including a successful empty CronJob list and the `echo-ingress`
NetworkPolicy. The Pod-only scanner is expected to retain the echo Pod
and report 12 denied lists, including CronJobs and NetworkPolicies.

On baseline `2dc282faee714548521c7e2a39bf32d809998221`, the standard
scan returned 257 resources with zero collection errors. The Pod-only scan
returned 18 Pods and 12 HTTP 403 warnings. Both returned graph data. The
response lacked a positive record of which lists succeeded, so it could
not show that the standard scanner had read an empty CronJob list.

With the coverage change, the same lab reported 13 `read` types with
the standard identity and one `read` plus 12 `denied` types with the
Pod-only identity. Both CronJob counts were zero. Their statuses preserved
the difference between an empty list and a list the scanner could not
read. The network policy appeared in the standard scan and selected the
echo Pod. The Pod-only scan had no policy data for drawing conclusions
about the Pod's isolation.

Run from the repository root with the backend Python environment active,
port 8000 free, and the verified `k8sguard-m0` kind lab running with its
echo and ingress policy fixtures:

```bash
export PATH="$PWD/lab/milestone-0/.tools/bin:$PATH"
export PYTHONPATH=k8sguard_initial/backend
python k8sguard_initial/evaluation/verify_scan_coverage.py
```

The verifier starts a loopback API for each scanner and uses short-lived
tokens. It checks the saved result, the graph endpoint and the coverage
rows. The Pod-only ServiceAccount and RBAC fixtures are removed at exit.
The verifier accepts `--baseline` when run against the original API.

## Current Module A acceptance — 2026-12-05

**Pass within the documented scope.** The tested application revision is `356797e` on `milestone-0-1-validation`. The following evidence covers the offline analyzer, read-only collection on kind v1.34.3, and the documented dashboard and export workflow.

- `lab.sh verify`, `lab.sh verify-runtime` and `lab.sh verify-app` passed. The app run passed 95 backend tests, API and fixture smoke, evidence generation and the production frontend build. The live read-only scan reported zero collection errors. Firefox verified upload recovery, graph filtering and inspection, findings, JSON export and partial-collection warnings.
- The Operator check used six synthetic CRD endpoints for cert-manager and External Secrets. It verified list-only RBAC, the two reference fields, External Secrets v1beta1 fallback and partial visibility on denied lists. Controller reconciliation and broader Operator schemas were outside the exercise.
- The [support matrix](../k8sguard_initial/README.md) describes the supported RBAC subjects, NetworkPolicy cases and Operator scope. Supervisor approval of the FastAPI/React architecture remains unverified.

| Requirement | Verdict in documented scope | Acceptance evidence |
| --- | --- | --- |
| FR-A01 | Pass | HTTP YAML upload returned 200. |
| FR-A02 | Pass | Malformed input, an upload above 2 MiB and 101 documents all returned 422. A valid upload succeeded afterward. |
| FR-A03 | Pass | Both bundled valid fixtures returned resources, graph and findings. |
| FR-A04 | Pass | RBAC regression cases cover scope, resource names, wildcard, group and missing references for explicit ServiceAccount grants. |
| FR-A05 | Pass | Regression tests and fixture scans reported risky grants and workload settings. |
| FR-A06 | Pass | Same-kind, same-name resources across API groups stayed distinct, while references pointed at the correct group. |
| FR-A07 | Pass | Regression checks verified conditional evidence and uncertainty when credential prerequisites were missing. |
| FR-A08 | Pass | NetworkPolicy semantic tests and the Calico ingress fixture passed for their respective coverage. |
| FR-A09 | Pass | Live scanner resolved both synthetic Operator references using the list-only allowlist. |
| FR-A10 | Pass | Framework annotations and CIS-aligned local check regressions passed. |
| FR-A11 | Pass | Firefox displayed scan results, findings, and inspector evidence, and downloaded the JSON result. |
| FR-A12 | Pass | Firefox filtered the graph and opened the selected node's inspector. |
| FR-A13 | Pass | The explicitly scoped kind live scan completed with list-only credentials. |
| FR-A14 | Pass | The HTTP check returned 403 without the token, and regression checks cover wrong token and missing explicit context. |
| FR-A15 | Pass | Loopback health, scan, graph and findings endpoints were exercised. |
| FR-A16 | Pass | The partial Operator scan retained built-in results and disclosed denied lists and coverage limits in the API and dashboard. |

## Supporting lab and application evidence

The initial VM rerun was conducted from the import revision `9bddc02550efc18cc7fc291e7d7bec7d150f4206` with working-tree changes later committed in `356797e`. The historical hosted CI result below applies to the import revision.

- Docker Engine 29.10.1 responded from the session. HTTPS reached GitHub and its raw and release hosts, the Kubernetes and Helm download hosts, Docker Hub, Quay, GHCR, the Helm chart index, PyPI and npm. Registry probes accepted the authentication challenge as reachability evidence. kind, kubectl and Helm passed their published SHA-256 checks.
- The app runtimes were installed under `~/.local/k8sguard-runtimes/bin` using Python 3.11.18, Node 22.23.5 and npm 10.9.9. The [Python resolution](milestone-0/python-3.11-constraints.txt) records the clean Ubuntu amd64 install. `pip check` passed.
- The configured remote advertised the import SHA for `HEAD` and `main`. All three hosted CI jobs passed on that SHA, including the backend and frontend artifact upload steps. Local workflow commands against the original working tree passed 91 tests, compile, API/fixture smoke and production build. The current workflow uses `npm ci` to enforce the frontend lock. [GitHub Actions run 39826139809](https://github.com/huzzi-khan/K8sGuard/actions/runs/39826139809)
- The Kubernetes audit check initially found no file at `/var/log/k8sguard-audit/audit.jsonl`. The pinned kind node generated kubeadm v1beta3 input and skipped the versioned v1beta4 patch. The runbook now supplies a v1beta3 patch. The lab API server was updated in place and the metadata-only GET check passed. [kind v0.31.0 release](https://github.com/kubernetes-sigs/kind/releases/tag/v0.31.0)

### Live lab verdicts

| ID | Verdict | Observation |
| --- | --- | --- |
| M0-01 | Pass | Docker and pinned tools passed preflight. |
| M0-02 | Pass | The Kubernetes v1.34.3 node was Ready and Calico, CoreDNS and Gatekeeper rolled out. |
| M0-03 | Pass | Both BusyBox clients reached echo before the policy. Afterward the allowed client received the response and the blocked client timed out. |
| M0-04 | Pass | A fresh namespaced ConfigMap GET recorded the caller and HTTP 200 at Metadata level. |
| M0-05 | Pass | Gatekeeper denied the unlabeled ConfigMap with the fixture reason and accepted the labeled server-side dry-run. The script now waits for the generated constraint CRD under the exact name reported by Gatekeeper. |
| M0-06 | Pass | Falco recorded a fresh `cat` event attributed to the lab namespace, pod and container. |
| M0-07 | Pass | Falco recorded a fresh TCP connect from the allowed pod to the echo pod's IPv4 address on port 8080. |

The original Falco chart 9.1.0 started Falco 0.44.1, which failed to load the modern eBPF `signal_deliver` program with `R9 invalid mem access 'scalar'` and `failed to load: -13` on this VM. The runbook now pins chart 9.2.1 and Falco 0.45.1. The modern BPF probe opened successfully on kernel 7.0.0-44-generic and both lab observations passed. [Upstream verifier issue](https://github.com/falcosecurity/falco/issues/4017)

### Module A acceptance fixes

- FR-A06 passed the API-group isolation regressions. The scanner uses one identity for each object in the supported group, separates same-named objects from different groups, and avoids applying built-in workload rules to other groups with the same kind. The Operator fixture now has 9 nodes, 7 edges and 5 findings. The insecure fixture still has 7 nodes, 13 edges and 10 findings. Malformed fixture rejection and byte-identical fixture output at hash seeds 1 and 2 passed.
- FR-A09 passed the live collection check against six synthetic CRD endpoints for the two Operator families named in the proposal. The scanner listed only cert-manager and External Secrets allowlisted resources, resolved both cross-scope references, and used the served External Secrets v1beta1 API when v1 was unavailable. The fixture endpoints and supplementary RBAC were removed afterward. The exercise covered list and reference behavior with synthetic objects. Operator reconciliation was outside this check.
- FR-A11 and FR-A12 passed in Firefox 147.0.3. A malformed upload raised the UI error, a subsequent valid upload recovered, graph search reduced the visible graph to one node, and selecting it opened the evidence inspector. The findings view showed the Operator reference finding and the downloaded JSON matched the 9-node, 5-finding scan.
- FR-A16 passed the partial-visibility check. The list-only scanner kept the built-in snapshot and reported six HTTP 403 warnings with the optional Operator permissions absent. The scan API exposes `collection_partial` alongside the warnings. Firefox displayed the live context, partial status, the HTTP 403 warnings and the analysis limitations under Scans & sources. The support matrix is in the [application README](../k8sguard_initial/README.md).

### Application and CI rerun

The final `up → verify → falco → verify-runtime → verify-app` sequence exited successfully. The working tree passed 95 regression tests, compilation, API and fixture smoke, evidence generation, `npm ci` and the Vite production build. Pytest emitted a Starlette deprecation warning for the `httpx` test client. The read-only live scan found the echo pod and returned 254 resources, 281 graph nodes, 155 findings and zero collection errors. The scanner could list pods, and authorization denied Deployment creation and Secret reads. The lab remains running for the next milestone.

## Historical verification — superseded by the current verdict


The imported source revision is `9bddc02550efc18cc7fc291e7d7bec7d150f4206`. The test snapshot was taken with `git archive HEAD` before edits. The working branch is `milestone-0-1-validation` at that same commit. The offline rerun overlaid three working-tree edits on that revision. Tested Git blobs were `c66ddc9bee7687b60adb485224062275f243a42e` for the evidence generator, `64380a9a41eb8e5274239ed3cbd035a34fa788c6` for graph layout and `8cdb984601aeba2c9259a15a3d40b2839b167305` for its regression test. Lab assets are working-tree additions. No changes were committed or pushed.

### Historical milestone 0 — VM integration

The user reported successful checksum verification in the regular Ubuntu terminal. The managed session independently ran the installed kind v0.31.0, kubectl v1.34.3 and Helm v3.19.0. The lab targets cluster `k8sguard-m0`, context `kind-k8sguard-m0` and a loopback Kubernetes API.

| Check | Result from the managed session |
| --- | --- |
| Tool versions | Pass |
| Node readiness | Blocked. Docker socket permission denied before cluster creation. The private lab state was absent. |
| Calico NetworkPolicy enforcement | Blocked. The independent check stopped at missing lab state. |
| Metadata-only API audit | Blocked. The independent check stopped at missing lab state. |
| Gatekeeper admission | Blocked. The independent check stopped at missing lab state. |
| Falco process attribution | Blocked. Falco installation and the observation check require the lab cluster. |
| Falco TCP connect observation | Blocked. Falco installation and the observation check require the lab cluster. |

The managed session also failed DNS resolution for GitHub raw content and Docker Hub. The regular VM terminal has reported Docker and HTTPS access. Follow the [lab runbook](milestone-0/README.md) to collect live evidence there.

### Historical milestone 1 — imported project and CI

Git history and remote configuration were readable. Imported `main` and the local tracking ref `origin/main` both pointed to the tested commit. `origin` is the configured GitHub remote `huzzi-khan/K8sGuard`. The remote head and a workflow run for the revision could not be confirmed. Both `git ls-remote` and `gh run list` failed to connect, and the workflow and commit pages were inaccessible via search. The [workflow](../.github/workflows/ci.yml) uses Python 3.11 and Node 22, with separate regression, API smoke and frontend jobs and repository-content read permissions. The history filename check found no paths matching common token, kubeconfig, env, private-key or raw-audit filenames. That check only covers filenames.

| Check | Verdict and evidence |
| --- | --- |
| Python compilation and offline regression subset | Pass. `compileall` succeeded. 80 imported tests passed and 81 passed after adding the layout regression, using Python 3.12.3, imported pure-Python NetworkX 3.7, PyYAML 6.0.1 and NumPy 2.5.5. |
| CI-runtime dependency installs, full regression and API smoke | Blocked. Python 3.11 was unavailable, DNS blocked PyPI, and three API-dependent test files could not run without FastAPI. The offline regression subset used the dependencies listed above. |
| Evidence generation at imported revision | Fail. The bundled `k8sguard_invalid.yaml` caused the generator to abort before completing the manifest set. |
| Evidence generation with working-tree fix | Pass. The generator recorded the expected malformed fixture rejection. The two valid fixtures produced 7/13/10 and 10/7/5 nodes/edges/findings, matching the checked-in counts. Repeated runs at hash seeds 1 and 2 produced byte-identical fixture JSON. Before the layout fix, the Operator fixture coordinates varied across processes. The new test failed against the imported layout and passed with stable node ordering. |
| Production frontend build and browser interaction | Blocked. Node/npm were unavailable and DNS blocked the npm registry. |
| Running HTTP app, upload recovery and read-only live scan | Blocked. App dependencies and the lab cluster were unavailable. The [application check](milestone-0/verify-app.sh) prepares a scratch install, checks HTTP upload recovery, and uses a list-only identity for the lab scan. Offline inspection confirmed list-only RBAC for exactly the collector’s 13 resource types. The end-to-end command awaits a VM run. |

Reproduce the generator from `k8sguard_initial/` after installing backend requirements with `python evaluation/generate_evidence.py --output-dir "$(mktemp -d)"`. Verify that `invalid_fixture.status` is `rejected` and that the summary has two valid fixture rows.

### Historical milestone 2 — Module A acceptance

At the time, the verdict was **fail for the full Milestone 2 acceptance surface**, with further checks blocked. The scoped verdicts below use the FR-A identifiers in Table 4.2 of the [mid-evaluation report](../../F26_112_i236123_i232100.pdf), reconciled with the [final proposal file](../../../Defence/FYP_Proposal_Final.docx) and the [build brief](../docs/K8sGuard-Agent-Brief.md). The report documents the Streamlit-to-FastAPI/React change. Supervisor approval of that change remains unverified. The implementation evidence is from the imported revision above, with the layout and evidence-generator fixes identified above.

| ID | Requirement | Verdict | Evidence |
| --- | --- | --- | --- |
| FR-A01 | Accept Kubernetes YAML uploads | Blocked | The parser and valid fixture scans passed. HTTP upload requires the full API smoke check. |
| FR-A02 | Reject malformed YAML and enforce byte and document limits | Pass | Direct parser checks rejected malformed YAML, more than 2 MiB, and 101 documents. A valid scan succeeded afterward. HTTP 422 and recovery remain blocked under FR-A01. |
| FR-A03 | Parse supported resources into scan results | Pass | Both bundled valid fixtures produced resource counts, graph data and findings. |
| FR-A04 | Resolve supported effective RBAC access | Pass | RBAC and permission tests covered binding scope, names, wildcards, resource groups and unresolved references. Broader subject and aggregation semantics require coverage review. |
| FR-A05 | Flag supported risky grants and workload settings | Pass | Security assessment and framework tests passed. The synthetic fixture produced grant and privileged-container findings. |
| FR-A06 | Build a typed directed graph with distinct resource identities | Fail | Directed graph tests passed for the existing fixtures. A synthetic snapshot with two resources sharing kind, namespace and name across two API groups produced one node. The brief requires distinct identities. |
| FR-A07 | Explain conditional capabilities with evidence | Pass | Offline transition tests covered binding and credential prerequisites and preserved uncertainty when credentials were unresolved. |
| FR-A08 | Model supported NetworkPolicy flows and unknowns | Pass | Offline network tests covered ingress, both directions, ports, additive rules and an unknown selector case. Live enforcement is blocked and the engine's declared port coverage is limited. |
| FR-A09 | Recognize selected Operator references and unresolved targets | Fail | Offline reference and unresolved-target tests passed. The final proposal includes live discovery of selected Operator instances, and the collector lists built-in resources only. |
| FR-A10 | Annotate supported checks with MITRE and CIS references | Pass | Framework and CIS tests passed. CIS labels identify candidate mappings and locally aligned checks. |
| FR-A11 | Display findings, graph and evidence in the dashboard | Blocked | Frontend runtime and browser inspection pending. |
| FR-A12 | Filter graph data and inspect selected elements | Blocked | Layout regression passed with stable ordering. Browser interaction pending. |
| FR-A13 | Collect supported live objects using read-only access | Blocked | Resource normalization tests passed. Live Kubernetes collection with the list-only identity is pending. |
| FR-A14 | Require a local token and explicit cluster context | Blocked | The API code checks both. Endpoint regression and live HTTP evidence are pending. |
| FR-A15 | Return health, scan, findings and graph API data | Blocked | Endpoint regression and HTTP smoke checks are pending. |
| FR-A16 | Preserve unresolved evidence and expose limitations | Pass | Offline tests retained unresolved references, unknown network cases and unverified credential attribution. Disclosure of partial live collection remains pending. |

The initial review identified the following follow-up work.

1. Record the six VM lab verdicts and run the application and CI checks on the verified cluster.
2. Resolve graph identity across API groups and rerun reference and graph checks against same-named resources. Verify the approved live Operator allowlist, RBAC and partial-visibility reporting.
3. Confirm the approved scope for dashboard architecture and remaining Module A work, including the support matrix and export checks. Record browser and live read-only evidence tied to the revision.

Module B then joins observed API activity, workload events, network observations and schedule coverage with source and identity evidence. Module C uses those observations to make and validate conservative RBAC and NetworkPolicy recommendations. The present lab and static checks provide the inputs for those milestones.
