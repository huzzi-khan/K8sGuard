#!/usr/bin/env bash
set -euo pipefail
umask 077
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

context=${1:?Run through ./lab.sh verify-audit-replay}
namespace=${2:?Run through ./lab.sh verify-audit-replay}
[[ "$context" == kind-k8sguard-m0 && "$namespace" == k8sguard-m0 &&
   ${KUBECONFIG:-} == "/tmp/k8sguard-m0-${UID}/kubeconfig" ]] || exit 1
command -v python3.11 >/dev/null
scratch=$(mktemp -d /tmp/k8sguard-audit-replay.XXXXXX)
probe="audit-replay-$(date +%s)-$RANDOM"
actor="system:serviceaccount:$namespace:$probe"
allowed="$probe-allowed"
denied="$probe-denied"
k() { kubectl --kubeconfig "$KUBECONFIG" --context "$context" -n "$namespace" "$@"; }

cleanup() {
  k delete pod,serviceaccount,role,rolebinding "$probe" --ignore-not-found --wait=false >&2 || true
  k delete configmap "$allowed" "$denied" --ignore-not-found >&2 || true
  for file in "$scratch/records.jsonl" "$scratch/report.json" "$scratch/replayed.json"; do
    if [[ -f "$file" ]]; then unlink "$file"; fi
  done
  rmdir "$scratch"
}
trap cleanup EXIT

# Both objects exist. The Role allows GET on exactly one of them.
for name in "$allowed" "$denied"; do
  k create configmap "$name" --from-literal=demo=audit --dry-run=client -o yaml |
    k label --local -f - k8sguard-lab=true -o yaml |
    k create -f - >&2
done
k create serviceaccount "$probe" >&2
k create role "$probe" --verb=get --resource=configmaps --resource-name="$allowed" >&2
k create rolebinding "$probe" --role="$probe" --serviceaccount="$namespace:$probe" >&2
start=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)

jq -n --arg name "$probe" --arg allowed "$allowed" --arg denied "$denied" '
{
  apiVersion: "v1", kind: "Pod", metadata: {name: $name},
  spec: {serviceAccountName: $name, restartPolicy: "Never", activeDeadlineSeconds: 180,
    containers: [{
      name: "audit-client", image: "curlimages/curl:8.18.0",
      command: ["/bin/sh", "-ec"],
      args: [
        "mounted=/var/run/secrets/kubernetes.io/serviceaccount
         request() {
           printf \"header = \\\"Authorization: Bearer %s\\\"\\n\" \"$(cat \"$mounted/token\")\" |
             curl --config - --silent --show-error --max-time 10 --cacert \"$mounted/ca.crt\" -o /dev/null -w \"%{http_code}\" \"https://kubernetes.default.svc/api/v1/namespaces/$(cat \"$mounted/namespace\")/configmaps/$1\"
         }
         allowed=$(request \"$1\")
         denied=$(request \"$2\")
         printf \"Allowed HTTP %s; denied HTTP %s\\n\" \"$allowed\" \"$denied\"
         [ \"$allowed\" = 200 ] && [ \"$denied\" = 403 ]",
        "audit-client", $allowed, $denied
      ]
    }]
  }
}' | k create -f - >&2
if ! k wait --for=jsonpath='{.status.phase}'=Succeeded "pod/$probe" --timeout=3m >&2; then
  k get "pod/$probe" >&2
  k logs "pod/$probe" --tail=5 >&2 || true
  exit 1
fi
k logs "pod/$probe" >&2
end=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)

for (( attempt=0; attempt<15; attempt++ )); do
  docker exec k8sguard-m0-control-plane cat /var/log/k8sguard-audit/audit.jsonl |
    jq -c --arg actor "$actor" --arg allowed "$allowed" --arg denied "$denied" '
      select(.user.username == $actor and .stage == "ResponseComplete"
        and (.objectRef.name == $allowed or .objectRef.name == $denied))
    ' >"$scratch/records.jsonl"
  if [[ $(wc -l <"$scratch/records.jsonl") -ge 2 ]]; then break; fi
  sleep 1
done

export PYTHONPATH="$PWD/../../k8sguard_initial/backend"
replay=(python3.11 -m app.audit_replay --source "$context/configmap-get" --start "$start" --end "$end")
"${replay[@]}" "$scratch/records.jsonl" >"$scratch/report.json"
"${replay[@]}" "$scratch/records.jsonl" "$scratch/records.jsonl" >"$scratch/replayed.json"
cmp "$scratch/report.json" "$scratch/replayed.json"
jq -e --arg actor "$actor" --arg allowed "$allowed" --arg denied "$denied" '
  select(.observed_permission_uses == 1 and .denied_requests == 1 and (.events | length) == 2
    and .coverage.rejected_input_records == 0 and .coverage.uncertain_attribution == 0
    and all(.events[]; .username == $actor and .attribution == "service_account")
    and any(.events[]; .name == $allowed and .status_code == 200 and .outcome == "allowed")
    and any(.events[]; .name == $denied and .status_code == 403 and .outcome == "denied")
    and .permission_usage[0].name == $allowed and .permission_usage[0].count == 1)
  | {source, observation_window, coverage,
     events: [.events[] | {timestamp, username, api_group, resource, subresource, namespace, name, verb, stage, status_code, outcome}],
     observed_permission_uses, denied_requests, replayed_permission_uses: .observed_permission_uses}
' "$scratch/report.json"
