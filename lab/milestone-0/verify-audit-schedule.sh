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
prefix=audit-sched
if [[ ${3:-} == falco ]]; then prefix=audit-falco; fi
case ${4:-} in
  ''|--report) ;;
  *) printf 'Usage: ./lab.sh verify-falco-baseline [--report]\n' >&2; exit 1 ;;
esac
probe="$prefix-$(date +%s)-$RANDOM"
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

echo_ip=''
if [[ "$prefix" == audit-falco ]]; then
  echo_ip=$(k get pod echo -o jsonpath='{.status.podIP}')
  [[ -n "$echo_ip" ]] || { printf 'Run ./lab.sh verify calico to prepare the echo fixture.\n' >&2; exit 1; }
fi
start=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)
schedule="$(date -u -d '+70 seconds' '+%-M %-H') * * *"
jq -n --arg probe "$probe" --arg schedule "$schedule" --arg echo "$echo_ip" '
  {template: {spec: {serviceAccountName: $probe, restartPolicy: "Never", containers: [{
    name: "audit-client", image: "curlimages/curl:8.18.0", command: ["/bin/sh","-ec"],
    args: [
      "mount=/var/run/secrets/kubernetes.io/serviceaccount
       printf \"header = \\\"Authorization: Bearer %s\\\"\\n\" \"$(cat \"$mount/token\")\" |
         curl --config - --silent --show-error --fail --cacert \"$mount/ca.crt\" --max-time 10 -o /dev/null \"https://kubernetes.default.svc/api/v1/namespaces/$(cat \"$mount/namespace\")/configmaps/$1\"",
      "audit-client", $probe
    ]
  }]}}, backoffLimit: 0, activeDeadlineSeconds: 60} as $job
  | ($job | if $echo == "" then . else
      .template.metadata.labels.client = "allowed" |
      .template.spec.containers += [{
        name:"runtime-client", image:"busybox:1.37.0", command:["sh","-ec"],
        args:["sleep 2; cat /etc/hostname >/dev/null; reply=$(wget -qO- -T 5 http://$1:8080/); [ \"$reply\" = k8sguard-ok ]",
              "runtime-client",$echo]
      }] end) as $scheduled_job
  | {apiVersion:"v1",kind:"List",items:[
      {apiVersion:"batch/v1",kind:"Job",metadata:{name:($probe+"-manual"),labels:{"k8sguard-probe":$probe}},spec:$job},
      ([{suffix:"-active",suspend:false},{suffix:"-idle",suspend:true}][] |
        {apiVersion:"batch/v1",kind:"CronJob",metadata:{name:($probe+.suffix),labels:{"k8sguard-probe":$probe}},
         spec:{schedule:$schedule,timeZone:"Etc/UTC",suspend:.suspend,startingDeadlineSeconds:45,
          jobTemplate:{metadata:{labels:{"k8sguard-probe":$probe}},spec:$scheduled_job}}})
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
     spec:(.spec | {serviceAccountName,schedule,timeZone,suspend}),status:(.status | {startTime,containerStatuses:[.containerStatuses[]? | {name,containerID}]})}]}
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

if [[ "$prefix" == audit-falco ]]; then
  for (( attempt=0; attempt<15; attempt++ )); do
    kubectl --kubeconfig "$KUBECONFIG" --context "$context" -n falco logs daemonset/falco -c falco --since-time="$start" |
      jq -Rc --arg pod "$scheduled-" --arg namespace "$namespace" '
        fromjson? | select(.output_fields["k8s.ns.name"] == $namespace
          and ((.output_fields["k8s.pod.name"] // "") | startswith($pod))
          and (.rule == "K8sGuard benign process probe" or .rule == "K8sGuard benign HTTP connect"))
      ' >"$scratch/falco.jsonl"
    if [[ $(wc -l <"$scratch/falco.jsonl") -ge 2 ]]; then break; fi
    sleep 1
  done

  baseline=(python3.11 -m app.falco_baseline --source "$source" --falco-source "$context/falco"
    --start "$start" --end "$end" --workload-snapshot "$scratch/snapshot.json"
    --audit-file "$scratch/records.jsonl" --falco-file "$scratch/falco.jsonl")
  "${baseline[@]}" >"$scratch/full.json"
  "${baseline[@]}" --audit-file "$scratch/records.jsonl" --falco-file "$scratch/falco.jsonl" >"$scratch/replayed.json"
  cmp "$scratch/full.json" "$scratch/replayed.json"
  python3.11 -m app.audit_replay --source "$source" --start "$start" --end "$end" \
    --workload-snapshot "$scratch/snapshot.json" "$scratch/records.jsonl" >"$scratch/audit.json"
  jq -e --slurpfile audit "$scratch/audit.json" '.audit == $audit[0]' "$scratch/full.json" >/dev/null

  jq -e --arg active "$probe-active" --arg echo "$echo_ip" '
    . as $report
    | (.workloads[] | select(.workload.name == $active and .workload.kind == "CronJob")) as $workload
    | select(.audit.observed_permission_uses == 2 and $workload.api_permission_uses == 1
        and $workload.process_observations == 1 and $workload.tcp_connect_observations == 1
        and any($workload.scheduling.configuration.scheduled_opportunities[]; .run_observed))
    | (.falco.events[] | select(.type == "process_exec" and .process_name == "cat")) as $process
    | (.falco.events[] | select(.type == "tcp_connect" and .destination_ip == $echo
        and .destination_port == 8080 and .result == "SUCCESS")) as $connect
    | select($process.attribution.workload == $workload.workload
        and $connect.attribution.workload == $workload.workload
        and $connect.attribution.pod == $process.attribution.pod)
    | (.audit.schedule_context.event_attribution[] | select(.status == "verified"
        and .pod == $process.attribution.pod and .cronjob == $workload.workload and .counted_permission_use)) as $link
    | (.audit.events[] | select(.audit_id == $link.audit_id and .stage == $link.stage and .status_code == 200)) as $api
    | {observation_window, source:.audit.source,
       api_request:($api | {timestamp,username,verb,resource,namespace,name,status_code}),
       observed_permission_uses:.audit.observed_permission_uses,
       workload:($workload | {name:.workload.name,service_accounts,api_permission_uses,
         process_observations,tcp_connect_observations,
         observed_scheduled_runs:(.scheduling.observed_runs | length)}),
       runtime:[[$process,$connect][] | {timestamp,type,container_id,pod:.attribution.pod.name,
         attribution:.attribution.reason,process_name,destination_ip,destination_port,protocol,result}],
       coverage:$report.falco.coverage}
  ' "$scratch/full.json" >"$scratch/summary.json" || {
    jq '{workloads, falco: {coverage: .falco.coverage, events: .falco.events}}' "$scratch/full.json" >&2
    exit 1
  }
  if [[ ${4:-} == --report ]]; then
    cat "$scratch/full.json"
  else
    cat "$scratch/summary.json"
  fi
  exit 0
fi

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
