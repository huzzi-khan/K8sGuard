# Milestone 0 — disposable Kubernetes lab

Run `./lab.sh preflight` first. This lab uses kind to run one Kubernetes node as a Docker container. Calico decides which pods can connect. The API audit log records Kubernetes requests, Falco observes activity inside workloads, and Gatekeeper evaluates object changes at admission. Each source has its own acceptance check.

## Toolchain and scope

| Component | Lab baseline |
| --- | --- |
| Ubuntu | Ubuntu 24.04 amd64 VM, with a suggested starting allocation of 4 vCPUs, 8 GiB RAM and 20 GiB free disk |
| Docker | Local Docker Engine on `/var/run/docker.sock`, using an account with existing daemon access |
| kind and Kubernetes | kind v0.31.0 with the v1.34.3 node image pinned by digest in `kind.yaml`. Use kubectl v1.34.3. [kind release](https://github.com/kubernetes-sigs/kind/releases/tag/v0.31.0) |
| Networking | Calico v3.31.3, installed from the versioned manifest by `up`. [Manifest](https://raw.githubusercontent.com/projectcalico/calico/v3.31.3/manifests/calico.yaml) |
| Admission | Gatekeeper v3.21.1, installed from the versioned manifest by `up`. [Manifest](https://raw.githubusercontent.com/open-policy-agent/gatekeeper/v3.21.1/deploy/gatekeeper.yaml) |
| Runtime | Helm v3.19.0 and Falco chart 9.2.1 (Falco 0.45.1) with the modern eBPF driver. [Chart release](https://github.com/falcosecurity/charts/releases/tag/falco-9.2.1) |
| Applications | Python 3.11 and Node 22 with npm, matching [CI](../../.github/workflows/ci.yml). Use the existing frontend lock with `npm ci`. The imported Python requirements specify ranges. The clean Ubuntu amd64 resolution is recorded in `python-3.11-constraints.txt`. |
| Fixtures | BusyBox 1.37.0, Bash, curl, and jq |

Use the VM's normal installation method for Docker and the application runtimes. Run `./lab.sh install-tools` on Linux amd64 to download the listed kind, kubectl and Helm releases and verify their published SHA-256 checksums. That command installs under this directory in `.tools/bin`, which the lab script adds to its own PATH. The lab needs DNS and HTTPS to fetch the pinned manifests, charts and images. The base lab uses GitHub's raw content host and Docker Hub. Falco also uses `falcosecurity.github.io` and `ghcr.io`. App setup needs access to PyPI and the npm registry. [kind installation](https://kind.sigs.k8s.io/docs/user/quick-start/#installation) · [kubectl installation](https://kubernetes.io/docs/tasks/tools/install-kubectl-linux/) · [Helm release](https://github.com/helm/helm/releases/tag/v3.19.0)

The verified VM has Python 3.11 and Node 22 under `~/.local/k8sguard-runtimes/bin`. Add that directory to the session PATH when using those installations.

From the imported repository root, prepare the existing app environments using the CI runtime lines. Use a fresh Linux virtual environment, since the imported environment contains Windows binaries. Save the output of `pip freeze` privately until it has been checked and incorporated as a reproducible dependency record.

```bash
python3.11 -m venv .venv
.venv/bin/python -m pip install -r k8sguard_initial/backend/requirements.txt -c lab/milestone-0/python-3.11-constraints.txt
.venv/bin/python -m pip check
npm --prefix k8sguard_initial/frontend ci --no-audit --no-fund
```

## Run and verify

From this directory in the Ubuntu VM, run the commands in order. Stop at a failed step and use the recovery notes below.

```bash
./lab.sh install-tools
./lab.sh preflight
./lab.sh up
./lab.sh verify
./lab.sh falco
./lab.sh verify-runtime
```

`verify` runs all four core checks and returns a nonzero exit code if any fails. Rerun one check with `./lab.sh verify readiness`, `./lab.sh verify calico`, `./lab.sh verify audit`, or `./lab.sh verify gatekeeper`. `verify-runtime` uses the fixture pods created by the Calico check and reports the process and network observations separately.

`up` resumes an existing named cluster when its private kubeconfig matches the local kind cluster. It prints the verified context before applying the Calico and Gatekeeper manifests. If creation stopped before kind wrote the lab kubeconfig, inspect the partial lab before deciding whether to recreate it.

| ID | Acceptance check | Evidence |
| --- | --- | --- |
| M0-01 | Host and tools ready | Preflight lists versions and Docker server details. |
| M0-02 | Cluster and Calico ready | `up` completes with a Ready node and CoreDNS rollout. |
| M0-03 | Ingress enforcement | Both clients fetch the fixture HTTP response before policy. After policy, the allowed client still fetches it and the blocked client times out. |
| M0-04 | Audit request attribution | A fresh namespaced ConfigMap GET returns HTTP 200 and produces a matching Metadata event with a request identity and no bodies. |
| M0-05 | Gatekeeper admission | Server-side dry run accepts a labeled ConfigMap and the webhook denies an unlabeled one with the fixture's specific reason. |
| M0-06 | Falco process attribution | Falco starts with the selected driver and records a harmless `cat` process with the namespace, pod and container. |
| M0-07 | Falco network metadata | Falco independently records a fresh TCP connect event named for the client pod and the fixture server IPv4 address and port. |

The Calico check covers same-namespace IPv4 ingress for one TCP port. The Falco check covers one outbound TCP connect. UDP, ingress observations, packet counts, failed connections, missed events and complete traffic coverage require separate evaluation. A successful HTTP request and missing Falco connect event leave network observation unverified. The audit check covers one API request from the lab operator, with workload service-account attribution and wider verb coverage left to later work.

## Check the imported application

After the six live checks pass, load Python 3.11 and Node 22 with npm in the VM terminal and run `./lab.sh verify-app` from this directory. It runs clean installations, the backend regression suite, the API smoke check, the evidence generator, and the production build against the current tracked application files in a private scratch copy. It then serves both apps on loopback, checks HTTP 200 → 422 → 200 for uploads, checks that the live API requires its local token, and scans the lab using a temporary service-account token with list-only RBAC. Ports 8000 and 5173 need to be available.
Use `K8SGUARD_VERIFY_FRONTEND_PORT=5174 ./lab.sh verify-app` if an existing app is using port 5173.

The command stops its app processes and removes the temporary kubeconfig on exit. The cluster stays up for further checks. The command prints fixture counts and pass lines. Share those lines, the first error if a step fails, and the test and build summaries. Keep the evidence directory and its contents private. To check browser interaction separately, start the frontend and backend as described in the [application README](../../k8sguard_initial/README.md), upload the synthetic manifest, and select a node in the graph to open its evidence inspector.

In a VM terminal with authenticated GitHub access, `gh run list --commit "$(git rev-parse HEAD)" --limit 5` lists visible workflow runs for the current commit. A source review or a local reproduction of job commands provides separate evidence.

## Replay one workload's API audit evidence

With the existing kind lab ready and Python 3.11 on PATH, run this from
`lab/milestone-0/`.

```bash
./lab.sh verify-audit-replay
```

The probe creates a short-lived Pod with its own ServiceAccount and list of
allowed object names in RBAC. It reads two harmless ConfigMaps over the
Kubernetes API using the mounted service-account identity and cluster CA.
The first GET returns 200 and the second returns 403. The script filters the
private control-plane audit log to the probe's two completed requests, runs
replay with that input once and twice, and requires byte-identical reports.
It prints a short metadata report and cleans up the probe and temporary files.

To replay the committed synthetic example offline, run from
`k8sguard_initial/backend/`. Passing the same file again exercises deduplication.

```bash
python3.11 -m app.audit_replay --source synthetic-kind \
  --start 2026-12-05T12:00:00Z --end 2026-12-05T12:01:00Z \
  ../fixtures/audit_replay.jsonl ../fixtures/audit_replay.jsonl
```

Each run rebuilds a JSON report for one declared source and a half-open UTC
window over audit stage timestamps. It keeps distinct stages and deduplicates
by audit ID and stage within that source. Conflicting versions of the same
event stage are flagged and excluded from counts. A completed request with an
explicit authorization allow or successful HTTP status can count when the
principal and resource permission can be identified. An explicit forbid or
HTTP 401/403 is recorded as denied. The HTTP status stays separate from
authorization evidence, so an explicit allow can accompany a resource lookup
that returns 404. Impersonation, incomplete stages, and incomplete permission
fields remain visible. The empty API group means Kubernetes core.

The lab policy covers ConfigMap GETs in the fixture namespace. The verifier
narrows its input to two requests. A replay reports the supplied input, with
cluster capture completeness marked unknown. The collector follows the same
limited audit source. See [continuous collection](#collect-runtime-evidence-continuously).

## Add Job and CronJob context to audit replay

Run the scheduling probe from `lab/milestone-0/` with Python 3.11 and the
backend requirements installed. It waits for the next configured UTC minute.

```bash
./lab.sh verify-audit-schedule
```

The probe runs a scheduled Job and a manual Job under the same service account.
A second CronJob is suspended and supplies a nominal time with no observed run.
The script takes a read-only metadata snapshot, then deliberately omits the
manual Job from a copy. The complete snapshot verifies both Pod-to-Job links.
The partial snapshot retains both API requests and leaves the missing
ownership link uncertain. The probe compares one input replay with duplicate
input and cleans up all lab fixtures.

For offline use, append `--workload-snapshot /private/workloads.json` to the
existing replay command. The JSON object has a `source` matching `--source`,
a UTC `captured_at` at or after the observation window, and an `items` array
of v1 Pods and batch/v1 Jobs and CronJobs. Keep their metadata, including
creation times, UIDs and controller references. Also keep Pod
`spec.serviceAccountName`, Job `status.startTime` and the scheduled timestamp
annotation, and CronJob `spec.schedule`, `spec.timeZone` and `spec.suspend`.
Credentials, container specs and unrelated audit metadata are unnecessary.

`schedule_context` separates three observations:

- **Scheduled opportunities** are nominal times calculated from the captured
  CronJob specification, at or after creation. Suspension at capture is
  recorded separately. Evaluation requires an explicit IANA time zone, a
  supported five-field cron expression or common calendar alias, and a window
  of up to seven days without a time-zone offset transition.
- **Observed runs** are retained Jobs with a start time inside the replay
  window. An opportunity is matched to a run using the controller's scheduled
  timestamp annotation and verified CronJob ownership. A Job start records
  controller processing. A retained snapshot can miss deleted Jobs and
  cannot establish when historical schedule settings changed.
- **Observed API use** retains the original audit report and counts. The
  optional attribution joins the audit authentication Pod UID to the snapshot
  Pod and verifies both controller references by namespace, kind, name and
  UID. Shared identities without a Pod UID and missing owners remain
  uncertain. Each verified attribution records whether the event counted as
  permission use.

See [Kubernetes CronJob behavior](https://v1-34.docs.kubernetes.io/docs/concepts/workloads/controllers/cron-jobs/)
and [service-account credential metadata](https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/).

## Replay a Falco workload baseline

After loading Python 3.11 and installing the backend requirements, run from
`lab/milestone-0/` in the existing kind lab.

```bash
./lab.sh falco
./lab.sh verify-falco-baseline
```

The probe starts a CronJob and waits for its UTC schedule. Its API container
reads a fixture ConfigMap. Its runtime container starts `cat` and uses BusyBox
`wget` to fetch the echo Pod on port 8080. The verifier checks the expected
HTTP content, captures the two scoped Falco alerts, takes a workload snapshot,
and compares the baseline with audit-only replay. It then replays both inputs
twice and requires the same JSON result. The temporary files and probe resources
are removed at the end. The existing lab stays running.

For offline replay from `k8sguard_initial/backend/`:

```bash
python3.11 -m app.falco_baseline --source kind-k8sguard-m0/configmap-get \
  --falco-source kind-k8sguard-m0/falco \
  --start "$window_start" --end "$window_end" \
  --workload-snapshot "$private_snapshot" \
  --audit-file "$private_audit_jsonl" --falco-file "$private_falco_jsonl"
```

Use the same workload snapshot format as audit replay and include current Pod
container status names and IDs. Capture the snapshot after the window, from
the same cluster, before the Pods are deleted. Either file flag may be repeated.
The output reports audit use, scheduled opportunities and observed runs,
process observations, and TCP connections as separate evidence. Falco alerts
are attributed through a Pod UID or unique container ID or prefix, checked
against any other identity fields that are present. Pod names alone are
insufficient. Unmatched alerts and incomplete fields stay visible. Unknown
rules and malformed lines are counted separately, and normalized duplicate
alerts collapse without losing nanosecond distinctions.

The verified TCP case is one successful outbound IPv4 connect by BusyBox
`wget` to another Pod on TCP port 8080. This is rule-matched connect metadata.
Ingress, UDP, IPv6, failed connections, traffic volume and completeness are
outside this check. Likewise the process count covers the lab's `cat` rule.
Kubernetes audit remains the source of API permission-use counts.
[Falco supported fields](https://falco.org/docs/rules/supported-fields/)

## Inspect a replay report in Runtime Baseline

Generate a complete normalized report from the live demo. Keep the file in a
private local directory. The default verifier output remains a short summary.

```bash
umask 077
private_dir=$(mktemp -d)
./lab.sh verify-falco-baseline --report > "$private_dir/baseline.json"
```

Start the FastAPI API and React frontend on loopback as described in the
[application README](../../k8sguard_initial/README.md). Open **Runtime
Baseline**, import the JSON report, and select the CronJob ending in
`-active`. Compare the API permission-use count, the nominal slot and
matching Job start, the process alert, and the echo endpoint in the TCP
alert. The synthetic `k8sguard_initial/fixtures/runtime_baseline_synthetic.json`
report includes an API request without Pod UID evidence and a Falco alert
with insufficient identity metadata for the coverage section.

The repeatable browser check uses Firefox and geckodriver. Run it against a
fresh local API process so it can check the initial empty state.

```bash
geckodriver --host 127.0.0.1 --port 4445
# From k8sguard_initial/ in another terminal, with the backend environment active
python evaluation/verify_runtime_baseline_browser.py --live-report /private/baseline.json
```

With Snap Firefox, use a report path visible to the Snap. Keep imported
reports, browser profiles, API logs and any raw evidence out of the checkout.

## Inspect an RBAC Policy Review

From the repository root, with the backend environment and the lab tools on
PATH, generate the three synthetic inputs. This creates local files only.

```bash
umask 077
private_dir=$(mktemp -d)
PYTHONPATH=k8sguard_initial/backend python k8sguard_initial/evaluation/rbac_review_check.py --lab-inputs "$private_dir"
export PATH="$PWD/lab/milestone-0/.tools/bin:$PATH"
K8SGUARD_ENABLE_LAB_DRY_RUN=1 python -m uvicorn app.main:app --app-dir k8sguard_initial/backend --host 127.0.0.1 --port 8000
```

Start the existing React frontend on port 5173. Import `baseline.json` in
**Runtime Baseline**, then import `manifests.yaml` and `coverage.json` in
**Policy Review** and select **Generate review**. In the proposed removal,
select **Validate in kind lab**. The browser verification automates those
steps against a fresh API process:

```bash
geckodriver --host 127.0.0.1 --port 4445
# In another terminal with the same private input directory and Python environment
python k8sguard_initial/evaluation/verify_policy_review_browser.py "$private_dir"
```

For Snap Firefox, use a private directory visible to the browser and driver.
The verifier checks keyboard selection, tabs and decision filters through
Firefox. It exercises the real API's missing-baseline, invalid-coverage and
rejected-admission responses. Use `--frontend-url http://127.0.0.1:5174/` if
the verification frontend is on the alternate port. Pass
`--screenshots "$private_dir/screenshots"` to capture the test states.

Review generation uses the current baseline. Configure `K8SGUARD_STATE_DB`
for persistent reviews and historical IDs.
Only server-generated proposals for the `k8sguard-m0` namespace are sent to
the verified `kind-k8sguard-m0` API. The optional check uses
`dryRun=All`. A missing Role is checked with dry-run create. For an existing
Role the backend compares the current rules with the reviewed input and uses
the live resource version for dry-run replace. The browser shows the operation
and the admission result separately from Module A's offline grant reanalysis.
Keep the opt-in API bound to loopback.

### Check replacement and stale review handling

With a fresh API process, the same frontend, driver and synthetic inputs,
run from the repository root with the lab tools on PATH:

```bash
PYTHONPATH=k8sguard_initial/backend python k8sguard_initial/evaluation/verify_policy_review_browser.py "$private_dir" --replace
```

The verifier uses the existing lab kubeconfig checks and creates only the
`routine-reader` Role in `k8sguard-m0`. It requires that the Role be absent
at the start. It seeds both reviewed ConfigMap GET rules, generates the
review in Firefox and checks for **accepted · dry-run replace**. It then
removes the fixture's `routine-settings` rule and checks the same review.
Policy Review reports **unavailable · dry-run replace** with the reason
“The live Role rules differ from the reviewed input.”

The verifier reads the full stored rules and resource version immediately
before and after each validation and asserts that both values match. The
version must differ across the intentional fixture edit. Cleanup deletes
the fixture using the UID and version returned by the last fixture edit.
The review remains a dry run throughout.

## Collect runtime evidence continuously

From the repository root with the backend environment active, create a
private state directory and use the same SQLite file for the collector and
the API. Run the collector on the lab VM with access to the verified kind
node and local Docker socket.

```bash
umask 077
private_dir=$(mktemp -d)
export K8SGUARD_STATE_DB="$private_dir/evidence.db"
export PATH="$PWD/lab/milestone-0/.tools/bin:$PATH"
export PYTHONPATH=k8sguard_initial/backend
python -m app.live_ingest --kind --db "$K8SGUARD_STATE_DB" \
  --audit-source kind-k8sguard-m0/configmap-get --falco-source kind-k8sguard-m0/falco
```

The kind adapter polls the audit Metadata JSONL and the Falco container's
CRI logs, including available rotated files. It records only normalized
evidence. Use `--once` to make one pass, or supply `--audit` and `--falco`
with local append-only JSONL paths instead of `--kind`. Local rotation
patterns are supplied with `--audit-rotation` and `--falco-rotation`.
Use one collector per configured source. After an interruption, rerun the
same command with the same DB and source labels. The file offset and
normalized records commit together.

Run FastAPI in a second terminal with the same DB environment. Send the
window and a metadata snapshot captured at or after its end to
`POST /api/baselines/materialize`. The
[API handoff](../../docs/BACKEND-API.md#runtime-window-and-source-health)
shows the multipart JSON envelope. Check the current baseline, retention
indicators, and historical comparison endpoints for that window.

The collector retains seven days of normalized events by default. Use
`--retention-hours` to change it. The DB also retains the most recent 32
baseline snapshots and keeps review and action records for the lab session.
Re-materialize after delayed events arrive. A missing generation,
truncation, an incomplete CRI record, or a recognized sensor-drop report
can mark a capture gap. Rejected and unsupported inputs are counted.
Collector health cannot prove sensor completeness. Logs rotated away
before collection, deleted Kubernetes workload metadata, and request or
traffic classes outside the configured sensor rules remain coverage limits.

## Verify backend acceptance in kind

Run these commands from the repository root with the backend environment
active. They expect the named disposable cluster, its private kubeconfig,
the Falco lab rules, and the three network Pods from `verify calico`.

```bash
export PATH="$PWD/lab/milestone-0/.tools/bin:$PATH"
export PYTHONPATH=k8sguard_initial/backend
(cd k8sguard_initial/backend && PYTHONPATH=. python -m pytest tests -q)
python k8sguard_initial/evaluation/ci_smoke.py
python k8sguard_initial/evaluation/rbac_review_check.py --compare-windows
lab/milestone-0/lab.sh verify
lab/milestone-0/lab.sh verify-audit-replay
lab/milestone-0/lab.sh verify-falco-baseline
python k8sguard_initial/evaluation/verify_backend_lab.py rbac
python k8sguard_initial/evaluation/verify_backend_lab.py network
python k8sguard_initial/evaluation/verify_backend_lab.py collectors
```

The RBAC check provisions a fresh disposable Role and two harmless
ConfigMaps, a scoped writer and the fixture workload identity. It runs the
current dry-run replacement and drift checks, records approval of an
existing synthetic review, and exercises stale resource versions, apply,
retry and rollback. The reviewed sample's timestamps are rebased to a
recent synthetic window. The authorization checks perform real ConfigMap
GETs as the named workload identity. The writer can update only the
fixture Role, list namespace RoleBindings and read the two fixture
ConfigMaps to satisfy Kubernetes' role escalation guard. The local API
uses separate token files in the private lab directory, checks the
identities and leaves no credential files after the verifier exits.

For a dedicated local API session, enable writes only with
`K8SGUARD_ENABLE_LAB_WRITES=1`, a private `K8SGUARD_STATE_DB`, a trusted
`K8SGUARD_LAB_CONTROL_TOKEN` and an explicit `K8SGUARD_LAB_REVIEWER`.
The writer and workload token files are named
`k8sguard-policy-writer.token` and `routine.token` under
`/tmp/k8sguard-m0-$UID`. Use the verifier to create and test these
short-lived fixtures. The route checks the reviewed binding and live Role
UID, rules and resource version, and performs admission before write.
Kubernetes checks the version at replacement. The backend rechecks the
binding around the write and verifies both reads afterwards. Role and
RoleBinding guards are separate Kubernetes operations, so keep the fixture
namespace single-operator throughout the check. The approval age and
evidence window are bounded to one hour for apply. Rollback can recover
an applied write after that interval if the live state still matches.

The network check temporarily removes the known echo ingress fixture,
captures real Falco alerts and generates the policy from the declared
closed peer inventory. It reports the model, server-side dry-run and CNI
outcomes separately. Before the generated policy both clients reach echo.
Afterwards the required client reaches echo and resolves cluster DNS,
while the unnecessary client's HTTP attempt times out. The verifier
removes its generated policy and restores the original fixture. This
covers same-namespace IPv4 TCP 8080 ingress. Egress proposals, UDP,
IPv6, Services, cross-namespace coverage and production application
remain outside this fixture.

The collector check follows the live node logs twice with the same DB and
compares counts inside a fixed observation window. The network verifier
also replays captured Falco alerts across a local rotation with duplicate
delivery. The offline tests inject interruption during data persistence,
test delayed records and retention, and confirm that known missing data
blocks recommendations.

## Verify the frontend prototype and capture report screenshots

Run the Node 22 and Python 3.11 commands from the repository root with the
backend environment active. Ensure ports 8000, 5174 and 4445 are free before
starting. The Firefox verifier launches its own FastAPI processes on port
8000 and uses the same backend API contracts as the dashboard.

```bash
export PATH="$PWD/lab/milestone-0/.tools/bin:$PATH"
export PYTHONPATH=k8sguard_initial/backend
(cd k8sguard_initial/backend && PYTHONPATH=. python -m pytest tests -q)
python k8sguard_initial/evaluation/ci_smoke.py
lab/milestone-0/lab.sh verify
lab/milestone-0/lab.sh verify-runtime
lab/milestone-0/lab.sh verify-audit-replay
lab/milestone-0/lab.sh verify-falco-baseline

umask 077
private_dir=$(mktemp -d "$HOME/snap/firefox/common/k8sguard-report.XXXXXX")
python k8sguard_initial/evaluation/verify_backend_lab.py network --browser-inputs "$private_dir"
python k8sguard_initial/evaluation/rbac_review_check.py --lab-inputs "$private_dir"
npm --prefix k8sguard_initial/frontend ci --no-audit --no-fund
npm --prefix k8sguard_initial/frontend run build
```

Start the built frontend and geckodriver in separate terminals. A Firefox
installation outside Snap can use any private directory accessible to the
browser instead of the Snap path above.

```bash
(cd k8sguard_initial/frontend && npm exec -- vite preview --host 127.0.0.1 --port 5174 --strictPort)
geckodriver --host 127.0.0.1 --port 4445
```

Run the verifier in the first terminal with the same private directory and backend environment.

```bash
python -u k8sguard_initial/evaluation/verify_frontend_prototype.py "$private_dir" \
  --frontend-url http://127.0.0.1:5174/ --screenshots "$private_dir/screenshots"
```

The browser check uses a committed synthetic manifest for the scan and
graph screenshots. It uses two synthetic replay windows for comparison and
independently materializes the collected lab Falco events. It runs live
scans through a standard read-only identity and a temporary Pod-only
identity to show partial warnings. NetworkPolicy review uses the captured
kind Falco event and the same disposable Pod inventory as the independent
Calico probe. The browser checks accepted admission, an existing-name
rejection, and unavailable admission with dry run disabled. It runs the
existing RBAC Firefox checks on fresh API processes, including drift.
Keep the input reports, SQLite files, tokens, kubeconfigs, API logs and raw
events private. Only the sanitized screenshots belong in Git.

## Boundaries, recovery and cleanup

The API binds to `127.0.0.1` on a kind-assigned port. The pinned kind release generates kubeadm v1beta3 input, so `kind.yaml` uses a v1beta3 patch for the audit settings. The fixture HTTP server uses port 8080 inside its pod. The existing API and frontend use `127.0.0.1:8000` and `127.0.0.1:5173` for local development.

The script uses a dedicated admin kubeconfig in the private directory `/tmp/k8sguard-m0-$UID` and selects `kind-k8sguard-m0` explicitly. Its Docker connection uses the local Unix socket. Use the admin kubeconfig for lab setup and verification only. Keep app credentials separate and use scoped read-only credentials when verifying live scans in Milestone 1. Treat kubeconfigs and runtime logs as private, and record only sanitized verdicts. Audit logs stay in the control-plane container, with a 10 MB rotation limit, two backups and a one-day maximum age for rotated files. Cluster deletion removes the fixture resources and node-local audit and runtime logs.

- If Docker is unavailable, run preflight in the regular Ubuntu VM terminal with an account that already has local Docker access. Check the daemon and DNS there before pulling images. A missing `/dev/kvm` is compatible with kind's container-based setup.
- If the node stays unready or the HTTP baseline fails, inspect Calico and CoreDNS rollout status and events with the dedicated kubeconfig. Ensure the VM can pull images and that `10.244.0.0/16` does not overlap the VM's networks. If both clients keep succeeding after the policy, mark ingress enforcement failed.
- If Falco fails to attach, check for BTF and BPF ring-buffer support on the VM and inspect the Falco startup logs. If it attaches but pod fields are missing, check the runtime socket and the container metadata plugin. Record process attribution and network observation separately. The network enforcement check remains independently runnable. [Falco kernel requirements](https://falco.org/docs/concepts/event-sources/kernel/)
- Run `./lab.sh down` when retiring the lab or when partial creation requires a fresh cluster. It deletes the named test cluster and its private kubeconfig. Then rerun `up` for a fresh cluster. Keep this lab single-user on the VM while it is running.

A small exercise is to trace `client: allowed` from `workloads.yaml` to the ingress selector in `network-policy.yaml`, then run `verify` and compare reachability before and after the policy.

## Initial evidence — 2026-12-05

Recorded from the managed session against imported revision `9bddc02`.

| Check | Observed result |
| --- | --- |
| Host | Ubuntu 24.04.5 LTS, x86_64, kernel 7.0.0-44-generic, VMware, 4 logical CPUs, 11 GiB RAM, 4 GiB swap, 25 GiB free. No `vmx`/`svm` CPU flag exposed and no `/dev/kvm`. Kernel BTF readable. BPF attach and ring-buffer support unverified. |
| Tools | Docker CLI 29.10.1, Python 3.12.3, jq 1.7. A disposable Python 3.12 venv was created successfully. Python 3.11, Node/npm, kind, kubectl and Helm were absent from PATH. |
| Offline validation | Bash syntax and ShellCheck passed. All seven YAML files parsed, including embedded kind and Falco YAML. Audit and Falco filters accepted matching synthetic events and rejected mismatches. |
| Blockers | Local Docker socket returned permission denied. DNS failed for GitHub raw and Docker Hub. M0-02 through M0-07 await a VM run. The clean dependency install and Python dependency resolution are pending. |
| Source decisions | The proposal specifies kind and Calico. The mid-evaluation report describes the FastAPI/React prototype and earlier runtime experiments. The lab retains that app stack and uses the CI runtime versions. Live PoC claims in the report and defence notes are historical evidence. |

Codex authored the lab fixtures, commands, and initial environment record. Student execution and sign-off against M0-01 through M0-07 are pending.
