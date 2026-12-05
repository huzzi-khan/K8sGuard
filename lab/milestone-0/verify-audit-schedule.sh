#!/usr/bin/env bash
set -euo pipefail
umask 077
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

context=${1:?Run through ./lab.sh verify-audit-schedule}
namespace=${2:?Run through ./lab.sh verify-audit-schedule}
[[ "$context" == kind-k8sguard-m0 && "$namespace" == k8sguard-m0 &&
   ${KUBECONFIG:-} == "/tmp/k8sguard-m0-${UID}/kubeconfig" ]] || exit 1
command -v python3.11 >/dev/null
export PYTHONPATH="$PWD/../../k8sguard_initial/backend"
python3.11 -c 'import app.audit_schedule' # Fail before creating any fixtures if dependencies are missing.
scratch=$(mktemp -d /tmp/k8sguard-audit-schedule.XXXXXX)
probe="audit-sched-$(date +%s)-$RANDOM"
actor="system:serviceaccount:$namespace:$probe"
source="$context/configmap-get"
k() { kubectl --kubeconfig "$KUBECONFIG" --context "$context" -n "$namespace" "$@"; }

cleanup() {
  k delete cronjob,job,serviceaccount,role,rolebinding,configmap -l "k8sguard-probe=$probe" --ignore-not-found >&2 || true
  for file in "$scratch"/*; do
    if [[ -f "$file" ]]; then unlink "$file"; fi
  done
  rmdir "$scratch"
}
trap cleanup EXIT
create_fixture() {
  k label --local -f - "k8sguard-probe=$probe" -o yaml | k create -f - >&2
}

k create configmap "$probe" --from-literal=demo=schedule --dry-run=client -o yaml |
  k label --local -f - k8sguard-lab=true -o yaml | create_fixture
k create serviceaccount "$probe" --dry-run=client -o yaml | create_fixture
k create role "$probe" --verb=get --resource=configmaps --resource-name="$probe" --dry-run=client -o yaml | create_fixture
k create rolebinding "$probe" --role="$probe" --serviceaccount="$namespace:$probe" --dry-run=client -o yaml | create_fixture

start=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)
schedule="$(date -u -d '+70 seconds' '+%-M %-H') * * *"
jq -n --arg probe "$probe" --arg schedule "$schedule" '
  {template: {spec: {serviceAccountName: $probe, restartPolicy: "Never", containers: [{
    name: "audit-client", image: "curlimages/curl:8.18.0", command: ["/bin/sh","-ec"],
    args: [
      "mount=/var/run/secrets/kubernetes.io/serviceaccount
       printf \"header = \\\"Authorization: Bearer %s\\\"\\n\" \"$(cat \"$mount/token\")\" |
         curl --config - --silent --show-error --fail --cacert \"$mount/ca.crt\" --max-time 10 -o /dev/null \"https://kubernetes.default.svc/api/v1/namespaces/$(cat \"$mount/namespace\")/configmaps/$1\"",
      "audit-client", $probe
    ]
  }]}}, backoffLimit: 0, activeDeadlineSeconds: 60} as $job
  | {apiVersion:"v1",kind:"List",items:[
      {apiVersion:"batch/v1",kind:"Job",metadata:{name:($probe+"-manual"),labels:{"k8sguard-probe":$probe}},spec:$job},
      ([{suffix:"-active",suspend:false},{suffix:"-idle",suspend:true}][] |
        {apiVersion:"batch/v1",kind:"CronJob",metadata:{name:($probe+.suffix),labels:{"k8sguard-probe":$probe}},
         spec:{schedule:$schedule,timeZone:"Etc/UTC",suspend:.suspend,startingDeadlineSeconds:45,
          jobTemplate:{metadata:{labels:{"k8sguard-probe":$probe}},spec:$job}}})
    ]}' | k create -f - >&2

scheduled=''
for (( attempt=0; attempt<70; attempt++ )); do
  scheduled=$(k get jobs -l "k8sguard-probe=$probe" -o json |
    jq -r --arg name "$probe-active" '.items[] | select(any(.metadata.ownerReferences[]?; .name == $name and .kind == "CronJob")) | .metadata.name')
  if [[ -n "$scheduled" ]]; then break; fi
  sleep 2
done
[[ -n "$scheduled" ]] || { printf 'CronJob did not create its scheduled Job.\n' >&2; exit 1; }
k wait --for=condition=Complete "job/$scheduled" "job/$probe-manual" --timeout=90s >&2
end=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)

# Read only the fields used for correlation. Persist them outside the repository.
k get pods,jobs,cronjobs -o json |
  jq --arg probe "$probe" --arg source "$source" --arg captured "$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)" '
  {source:$source, captured_at:$captured, items:[.items[] |
    select(.metadata.name | startswith($probe)) |
    {apiVersion,kind,
     metadata:(.metadata | {name,namespace,uid,creationTimestamp,ownerReferences:(.ownerReferences // []),
       annotations:{"batch.kubernetes.io/cronjob-scheduled-timestamp":.annotations["batch.kubernetes.io/cronjob-scheduled-timestamp"]}}),
     spec:(.spec | {serviceAccountName,schedule,timeZone,suspend}),status:(.status | {startTime})}]}
' >"$scratch/snapshot.json"
jq --arg missing "$probe-manual" '.items |= map(select(.kind != "Job" or .metadata.name != $missing))'   "$scratch/snapshot.json" >"$scratch/partial.json"
for (( attempt=0; attempt<15; attempt++ )); do
  docker exec k8sguard-m0-control-plane cat /var/log/k8sguard-audit/audit.jsonl |
    jq -c --arg actor "$actor" --arg object "$probe" '
      select(.user.username == $actor and .stage == "ResponseComplete" and .objectRef.name == $object)
    ' >"$scratch/records.jsonl"
  if [[ $(wc -l <"$scratch/records.jsonl") -ge 2 ]]; then break; fi
  sleep 1
done

replay=(python3.11 -m app.audit_replay --source "$source" --start "$start" --end "$end")
"${replay[@]}" --workload-snapshot "$scratch/snapshot.json" "$scratch/records.jsonl" >"$scratch/full.json"
"${replay[@]}" --workload-snapshot "$scratch/partial.json" "$scratch/records.jsonl" >"$scratch/report.json"
"${replay[@]}" --workload-snapshot "$scratch/partial.json" "$scratch/records.jsonl" "$scratch/records.jsonl" >"$scratch/replayed.json"
cmp "$scratch/report.json" "$scratch/replayed.json"
jq -e 'select(.observed_permission_uses == 2 and .denied_requests == 0 and
  ([.schedule_context.event_attribution[].status] == ["verified","verified"])) | true' "$scratch/full.json" >&2
jq -e --arg active "$probe-active" --arg idle "$probe-idle" --arg actor "$actor" '
  select(.observed_permission_uses == 2 and all(.events[]; .username == $actor and .status_code == 200)
    and (.schedule_context.observed_runs | length) == 1
    and any(.schedule_context.event_attribution[]; .status == "verified" and .cronjob.name == $active)
    and any(.schedule_context.event_attribution[]; .status == "uncertain" and .reason == "job_missing_from_snapshot")
    and any(.schedule_context.schedules[]; .cronjob.name == $active and any(.scheduled_opportunities[]; .run_observed))
    and any(.schedule_context.schedules[]; .cronjob.name == $idle and .suspended_at_capture
      and (.scheduled_opportunities | length) == 1 and all(.scheduled_opportunities[]; .run_observed == false)))
  | {source, observation_window, service_account: $actor, observed_permission_uses,
     replayed_permission_uses: .observed_permission_uses,
     schedules: [.schedule_context.schedules[] | {cronjob: .cronjob.name,suspended_at_capture,scheduled_opportunities}],
     observed_runs: [.schedule_context.observed_runs[] | {job: .job.name,started_at,scheduled_at}],
     attribution: [.schedule_context.event_attribution[] | {status,reason,pod: .pod.name,job: .job.name,cronjob: .cronjob.name}]}
' "$scratch/report.json"
