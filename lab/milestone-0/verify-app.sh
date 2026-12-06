#!/usr/bin/env bash
set -euo pipefail
umask 077
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
lab_dir=$PWD
context=${1:?Run through ./lab.sh verify-app}
namespace=${2:?Run through ./lab.sh verify-app}
admin_config=${KUBECONFIG:?Run through ./lab.sh verify-app}
[[ "$context" == kind-k8sguard-m0 && "$namespace" == k8sguard-m0 &&
   "$admin_config" == "/tmp/k8sguard-m0-${UID}/kubeconfig" ]] || exit 1

for tool in git python3.11 node npm curl jq; do
  command -v "$tool" >/dev/null || { printf 'Missing application prerequisite %s\n' "$tool" >&2; exit 1; }
done
[[ $(node --version) == v22.* ]] || { printf 'Load Node 22 before running this check.\n' >&2; exit 1; }

repo=$(git rev-parse --show-toplevel)
revision=$(git rev-parse HEAD)
printf 'Application checkout %s (%s)\n' "$(git branch --show-current)" "$revision"
git diff --name-only HEAD -- k8sguard_initial
run=$(mktemp -d /tmp/k8sguard-app.XXXXXX)
api_pid=''
frontend_pid=''
cleanup() {
  [[ -z "$api_pid" ]] || kill "$api_pid" 2>/dev/null || true
  [[ -z "$frontend_pid" ]] || kill "$frontend_pid" 2>/dev/null || true
  rm -f -- "$run/scanner.kubeconfig" "$run/scanner.token"
  printf 'Private application evidence directory %s\n' "$run"
}
trap cleanup EXIT
git -C "$repo" ls-files -z -- k8sguard_initial |
  tar -C "$repo" --null -T - -cf - | tar -xf - -C "$run"
app=$run/k8sguard_initial
python3.11 -m venv "$run/venv"
py=$run/venv/bin/python
"$py" -m pip install -r "$app/backend/requirements.txt"
"$py" -m pip check
"$py" -m pip freeze > "$run/python-resolved.txt"
(
  cd "$app/backend"
  "$py" -m compileall -q app
  "$py" -m pytest tests -q --junitxml="$run/pytest-results.xml"
)
PYTHONPATH="$app/backend" "$py" "$app/evaluation/ci_smoke.py"
"$py" "$app/evaluation/generate_evidence.py" --output-dir "$run/fixture-results"
npm --prefix "$app/frontend" ci --no-audit --no-fund
npm --prefix "$app/frontend" run build

k() { kubectl --kubeconfig "$admin_config" --context "$context" "$@"; }
k apply -f "$lab_dir/scanner-rbac.yaml"
k -n "$namespace" create token k8sguard-m0-scanner --duration=30m > "$run/scanner.token"
k config view --minify --raw -o json |
  jq --rawfile token "$run/scanner.token" '
    .users = [{name: .contexts[0].context.user, user: {token: ($token | rtrimstr("\n"))}}]
  ' > "$run/scanner.kubeconfig"
rm -f -- "$run/scanner.token"
scanner() { kubectl --kubeconfig "$run/scanner.kubeconfig" --context "$context" "$@"; }
[[ $(scanner auth can-i list pods --all-namespaces) == yes ]]
[[ $(scanner auth can-i create deployments -n "$namespace") == no ]]
[[ $(scanner auth can-i get secrets -n "$namespace") == no ]]
printf 'PASS Read-only identity can list pods; deployment creation and Secret reads denied.\n'

frontend_port=${K8SGUARD_VERIFY_FRONTEND_PORT:-5173}
[[ "$frontend_port" == 5173 || "$frontend_port" == 5174 ]] || {
  printf 'Use 5173 or 5174 for K8SGUARD_VERIFY_FRONTEND_PORT.\n' >&2
  exit 1
}
frontend_url="http://127.0.0.1:$frontend_port/"
for url in http://127.0.0.1:8000/health "$frontend_url"; do
  if curl -s --max-time 2 -o /dev/null "$url"; then
    printf 'Stop the existing server listening at %s before running this check.\n' "$url" >&2
    exit 1
  fi
done
export K8SGUARD_LOCAL_SCAN_TOKEN
K8SGUARD_LOCAL_SCAN_TOKEN=$("$py" -c 'import secrets; print(secrets.token_urlsafe(32))')
KUBECONFIG="$run/scanner.kubeconfig" K8SGUARD_CONTEXT="$context" \
  "$py" -m uvicorn app.main:app --app-dir "$app/backend" --host 127.0.0.1 --port 8000 > "$run/api.log" 2>&1 &
api_pid=$!
(
  cd "$app/frontend"
  exec node node_modules/vite/bin/vite.js --host 127.0.0.1 --port "$frontend_port" --strictPort
) > "$run/frontend.log" 2>&1 &
frontend_pid=$!

for ((attempt=0; attempt<25; attempt++)); do
  kill -0 "$api_pid" "$frontend_pid"
  if curl -fsS -o /dev/null http://127.0.0.1:8000/health &&
     curl -fsS -o /dev/null "$frontend_url"; then break; fi
  sleep 1
done
curl -fsS http://127.0.0.1:8000/health | jq -e '.status == "ok"' >/dev/null
curl -fsS -o /dev/null "$frontend_url"
printf 'PASS Local API and frontend respond on loopback.\n'

api=http://127.0.0.1:8000/api/scans
for fixture in insecure k8sguard_invalid insecure; do
  status=$(curl -sS -o "$run/upload.json" -w '%{http_code}' -F "file=@$app/fixtures/$fixture.yaml" "$api/manifests")
  if [[ "$fixture" == k8sguard_invalid ]]; then
    [[ "$status" == 422 ]]
    jq -e '.detail | type == "string"' "$run/upload.json" >/dev/null
  else
    [[ "$status" == 200 ]]
    scan_id=$(jq -er '.scan_id' "$run/upload.json")
    curl -fsS "$api/$scan_id/graph" | jq -e '.nodes | length > 0' >/dev/null
    curl -fsS "$api/$scan_id/findings" | jq -e 'type == "array" and length > 0' >/dev/null
  fi
  printf 'PASS Offline upload %s returned HTTP %s\n' "$fixture" "$status"
done

status=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$api/live")
[[ "$status" == 403 ]]
printf 'PASS Live scan without the application token returned HTTP 403.\n'
printf 'header = "X-Local-Scan-Token: %s"\n' "$K8SGUARD_LOCAL_SCAN_TOKEN" |
  curl --max-time 300 --fail --silent --show-error --config - -X POST "$api/live" |
  jq -e --arg context "$context" --arg namespace "$namespace" '
    select(.cluster_context == $context and .source == "live_cluster")
    | select(.collection_errors == [] and any(.nodes[]; .id == ("Pod/" + $namespace + "/echo")))
    | {resources, nodes: (.nodes | length), findings: (.findings | length), collection_errors: (.collection_errors | length)}
  '
printf 'PASS Read-only live scan found the echo fixture.\n'
