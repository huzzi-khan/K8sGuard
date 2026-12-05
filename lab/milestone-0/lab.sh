#!/usr/bin/env bash
set -euo pipefail
umask 077
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

tools_dir=$PWD/.tools/bin
export PATH="$tools_dir:$PATH"
cluster=k8sguard-m0
context=kind-${cluster}
state=/tmp/k8sguard-m0-${UID}
config=${state}/kubeconfig
namespace=k8sguard-m0
calico=https://raw.githubusercontent.com/projectcalico/calico/v3.31.3/manifests/calico.yaml
gatekeeper=https://raw.githubusercontent.com/open-policy-agent/gatekeeper/v3.21.1/deploy/gatekeeper.yaml

unset DOCKER_CONTEXT
export DOCKER_HOST=unix:///var/run/docker.sock
export KIND_EXPERIMENTAL_PROVIDER=docker
export KUBECONFIG="$config"

fail() { printf '%s\n' "$*" >&2; exit 1; }

require() {
  local tool
  for tool in "$@"; do
    command -v "$tool" >/dev/null || fail "Missing tool: $tool"
  done
}

download_verified() {
  local url=$1 checksum_url=$2 file=$3 digest
  curl -fLsS --max-time 120 -o "$file" "$url"
  curl -fLsS --max-time 30 -o "$file.sha256" "$checksum_url"
  read -r digest _ < <(cat "$file.sha256"; printf '\n')
  [[ "$digest" =~ ^[0-9a-fA-F]{64}$ ]] || fail "Invalid published checksum for $file."
  printf '%s  %s\n' "$digest" "$file" | sha256sum --check -
}

install_tools() (
  require curl sha256sum tar install
  [[ $(uname -sm) == "Linux x86_64" ]] || fail "The lab tool installer targets Linux amd64."
  local download_dir kind_url kubectl_url helm_url
  download_dir=$(mktemp -d)
  trap 'rm -rf -- "$download_dir"' EXIT
  cd -- "$download_dir"
  kind_url=https://kind.sigs.k8s.io/dl/v0.31.0/kind-linux-amd64
  kubectl_url=https://dl.k8s.io/release/v1.34.3/bin/linux/amd64/kubectl
  helm_url=https://get.helm.sh/helm-v3.19.0-linux-amd64.tar.gz
  download_verified "$kind_url" https://github.com/kubernetes-sigs/kind/releases/download/v0.31.0/kind-linux-amd64.sha256sum kind
  download_verified "$kubectl_url" "$kubectl_url.sha256" kubectl
  download_verified "$helm_url" "$helm_url.sha256sum" helm.tar.gz
  tar -xzf helm.tar.gz linux-amd64/helm
  install -d "$tools_dir"
  install -m 0755 kind kubectl linux-amd64/helm "$tools_dir/"
  kind version
  kubectl version --client
  helm version --short
)

preflight() {
  local tool endpoint
  # shellcheck source=/dev/null
  . /etc/os-release
  printf '%s\n' "$PRETTY_NAME"
  uname -rm
  printf 'Logical CPUs: '; nproc
  free -h
  df -h .
  printf 'Virtualization: '; systemd-detect-virt || true
  if [[ -e /dev/kvm ]]; then printf 'KVM device present\n'; else printf 'No KVM device\n'; fi
  if [[ -r /sys/kernel/btf/vmlinux ]]; then printf 'Kernel BTF readable\n'; else printf 'Kernel BTF unavailable\n'; fi
  for tool in docker kind kubectl python3 python3.11 node npm helm jq; do
    if command -v "$tool" >/dev/null; then
      case "$tool" in
        kind|helm) "$tool" version ;;
        kubectl) kubectl version --client ;;
        *) "$tool" --version ;;
      esac
    else
      printf '%s missing\n' "$tool"
    fi
  done
  if command -v curl >/dev/null; then
    for endpoint in https://raw.githubusercontent.com https://registry-1.docker.io/v2/; do
      if curl --silent --show-error --head --max-time 8 --output /dev/null "$endpoint"; then
        printf 'HTTPS reachable: %s\n' "$endpoint"
      else
        printf 'HTTPS unavailable: %s\n' "$endpoint"
      fi
    done
  fi
  require docker
  docker info --format 'Docker Engine {{.ServerVersion}} / cgroup v{{.CgroupVersion}} / security={{json .SecurityOptions}}'
}

k() { kubectl --kubeconfig "$config" --context "$context" --request-timeout=20s "$@"; }
fixture() { k --namespace "$namespace" "$@"; }
fixture_namespace() { k create namespace "$namespace" --dry-run=client -o yaml | k apply -f - >/dev/null; }

owned_state() {
  [[ ! -L "$state" && -d "$state" && -O "$state" && $(stat -c %a "$state") == 700 ]] ||
    fail "Private lab state missing at $state. Run up to create the lab."
}

local_cluster() {
  owned_state
  [[ -f "$config" && ! -L "$config" ]] || fail "Missing lab kubeconfig: $config"
  local fresh_config
  fresh_config=$(kind get kubeconfig --name "$cluster")
  [[ "$fresh_config" == "$(<"$config")" ]] || fail "Lab kubeconfig differs from the named local kind cluster."
  [[ $(k config view --minify -o jsonpath='{.clusters[0].cluster.server}') =~ ^https://127\.0\.0\.1:[0-9]+$ ]] ||
    fail "Expected a loopback Kubernetes API."
}

up() {
  require docker kind kubectl jq
  docker info --format '{{.ServerVersion}}' >/dev/null
  local clusters
  clusters=$(kind get clusters)
  if grep -Fxq "$cluster" <<<"$clusters"; then
    printf 'Resuming named lab %s after kubeconfig verification.\n' "$cluster"
  else
    mkdir -m 700 -- "$state" || fail "Lab state already exists at $state. Use down to clear your lab."
    kind create cluster --name "$cluster" --kubeconfig "$config" --config kind.yaml
    kind get kubeconfig --name "$cluster" >"$config"
  fi
  local_cluster
  printf 'Verified local context %s\n' "$context"
  k apply -f "$calico"
  k -n kube-system rollout status daemonset/calico-node --timeout=5m
  k wait node/"${cluster}-control-plane" --for=condition=Ready --timeout=5m
  k -n kube-system rollout status deployment/coredns --timeout=5m
  k apply -f "$gatekeeper"
  k -n gatekeeper-system rollout status deployment/gatekeeper-controller-manager --timeout=5m
}

http_probe() {
  fixture exec "$1" -- wget -T 3 -qO- "http://$2:8080/"
}

verify_network() {
  # Remove the previous policy so repeated runs have a fresh baseline.
  fixture delete -f network-policy.yaml --ignore-not-found >/dev/null
  fixture apply -f workloads.yaml
  fixture wait --for=condition=Ready pods/echo pods/allowed pods/blocked --timeout=3m
  local ip attempt result converged=false
  ip=$(fixture get pod echo -o jsonpath='{.status.podIP}')
  for ((attempt=0; attempt<15; attempt++)); do
    if [[ $(http_probe allowed "$ip" 2>/dev/null) == k8sguard-ok &&
          $(http_probe blocked "$ip" 2>/dev/null) == k8sguard-ok ]]; then
      converged=true
      break
    fi
    sleep 2
  done
  [[ "$converged" == true ]] || fail "Network baseline failed: both clients should reach echo before applying policy."
  fixture apply -f network-policy.yaml
  for ((attempt=0; attempt<15; attempt++)); do
    # A kubectl/exec failure cannot count as a denied connection.
    # shellcheck disable=SC2016
    result=$(fixture exec blocked -- sh -c '
      if wget -T 3 -O /dev/null "$1" >/tmp/m0-wget.log 2>&1; then
        echo reachable
      elif grep -qi "timed out" /tmp/m0-wget.log; then
        echo timed-out
      else
        cat /tmp/m0-wget.log >&2
        exit 1
      fi
    ' sh "http://$ip:8080/")
    if [[ "$result" == timed-out && $(http_probe allowed "$ip") == k8sguard-ok ]]; then
      printf 'PASS NetworkPolicy: both clients reached echo before policy; allowed succeeds and blocked times out after policy.\n'
      return
    fi
    sleep 2
  done
  fail "Ingress policy did not converge."
}

verify_gatekeeper() {
  fixture_namespace
  k apply -f gatekeeper-template.yaml
  k wait --for=create --for=condition=Established crd/k8sguardfixturelabel.constraints.gatekeeper.sh --timeout=2m
  k apply -f gatekeeper-constraint.yaml
  local attempt denial
  for ((attempt=0; attempt<20; attempt++)); do
    if denial=$(fixture create configmap gatekeeper-denied --from-literal=demo=lab --dry-run=server 2>&1); then
      sleep 2
    elif [[ "$denial" == *validation.gatekeeper.sh* && "$denial" == *"k8sguard-lab label required"* ]]; then
      fixture create configmap gatekeeper-allowed --from-literal=demo=lab --dry-run=client -o yaml |
        k label --local -f - k8sguard-lab=true -o yaml |
        fixture apply --dry-run=server -f -
      printf 'PASS Gatekeeper: label required for a fixture ConfigMap and labeled server-side dry-run accepted.\n'
      return
    else
      printf '%s\n' "$denial" >&2
      sleep 2
    fi
  done
  fail "Gatekeeper did not deny the unlabeled server-side dry-run."
}

verify_audit() {
  fixture_namespace
  local name attempt
  name="audit-probe-$(cat /proc/sys/kernel/random/uuid)"
  fixture create configmap "$name" --from-literal=demo=lab --dry-run=client -o yaml |
    k label --local -f - k8sguard-lab=true -o yaml |
    fixture apply -f -
  fixture get configmap "$name" -o name
  fixture delete configmap "$name" >/dev/null

  for ((attempt=0; attempt<10; attempt++)); do
    if docker exec "${cluster}-control-plane" cat /var/log/k8sguard-audit/audit.jsonl |
      jq -e -s --arg name "$name" --arg ns "$namespace" '
        any(.[]; .level == "Metadata" and .stage == "ResponseComplete" and .verb == "get"
          and .objectRef.namespace == $ns and .objectRef.resource == "configmaps"
          and .objectRef.name == $name and .responseStatus.code == 200
          and (.user.username | type == "string")
          and (has("requestObject") or has("responseObject") | not))
      ' >/dev/null; then
      printf 'PASS Audit: fresh ConfigMap GET recorded at Metadata level with identity and HTTP 200.\n'
      return
    fi
    sleep 2
  done
  fail "Fresh fixture GET missing from the audit log."
}

install_falco() {
  require helm
  local_cluster
  helm upgrade --install falco falco --repo https://falcosecurity.github.io/charts \
    --version 9.2.1 --kubeconfig "$config" --kube-context "$context" \
    --namespace falco --create-namespace --values falco-values.yaml --wait --timeout 5m
  k -n falco rollout status daemonset/falco --timeout=5m
}

verify_runtime() {
  local start ip attempt events process_ok=false connect_ok=false
  ip=$(fixture get pod echo -o jsonpath='{.status.podIP}')
  start=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)
  fixture exec allowed -- cat /etc/hostname >/dev/null
  [[ $(http_probe allowed "$ip") == k8sguard-ok ]] || fail "Runtime probe could not reach echo."

  for ((attempt=0; attempt<10; attempt++)); do
    events=$(k -n falco logs daemonset/falco -c falco --since-time="$start")
    if jq -R -e -s 'split("\n") | any(.[]; fromjson? |
       .rule == "K8sGuard benign process probe" and
       (.output_fields | .["k8s.ns.name"] == "k8sguard-m0" and .["k8s.pod.name"] == "allowed"
        and .["proc.name"] == "cat" and ((.["container.id"] // "") | length > 0)))' <<<"$events" >/dev/null; then
      process_ok=true
    fi
    if jq -R -e -s --arg ip "$ip" 'split("\n") | any(.[]; fromjson? |
       .rule == "K8sGuard benign HTTP connect" and
       (.output_fields | .["k8s.ns.name"] == "k8sguard-m0" and .["k8s.pod.name"] == "allowed"
        and .["fd.rip"] == $ip and (.["fd.rport"] | tostring) == "8080"))' <<<"$events" >/dev/null; then
      connect_ok=true
    fi
    if [[ "$process_ok" == true && "$connect_ok" == true ]]; then break; fi
    sleep 2
  done
  printf 'Falco attributed process observed: %s\n' "$process_ok"
  printf 'Falco lab HTTP connect metadata observed: %s\n' "$connect_ok"
  [[ "$process_ok" == true && "$connect_ok" == true ]]
}

verify_cluster() {
  local check failed=0
  if [[ -z ${1:-} ]]; then
    for check in readiness calico audit gatekeeper; do
      if ./lab.sh verify "$check"; then
        continue
      fi
      printf 'FAIL %s\n' "$check" >&2
      failed=1
    done
    return "$failed"
  fi

  require docker kind kubectl jq
  local_cluster
  case "$1" in
    readiness)
      k wait node/"${cluster}-control-plane" --for=condition=Ready --timeout=30s
      printf 'PASS Cluster readiness\n'
      ;;
    calico) verify_network ;;
    audit) verify_audit ;;
    gatekeeper) verify_gatekeeper ;;
    *) fail "Usage: $0 verify [readiness|calico|audit|gatekeeper]" ;;
  esac
}

case "${1:-}" in
  install-tools) install_tools ;;
  preflight) preflight ;;
  up) up ;;
  verify) verify_cluster "${2:-}" ;;
  falco) require kind kubectl; install_falco ;;
  verify-runtime) require kind kubectl jq; local_cluster; verify_runtime ;;
  verify-falco-baseline) require docker kind kubectl jq; local_cluster; ./verify-audit-schedule.sh "$context" "$namespace" falco "${2:-}" ;;
  verify-audit-schedule) require docker kind kubectl jq; local_cluster; ./verify-audit-schedule.sh "$context" "$namespace" ;;
  verify-audit-replay) require docker kind kubectl jq; local_cluster; ./verify-audit-replay.sh "$context" "$namespace" ;;
  verify-app) require kind kubectl jq; local_cluster; ./verify-app.sh "$context" "$namespace" ;;
  down)
    require kind
    owned_state
    kind delete cluster --name "$cluster" --kubeconfig "$config"
    rm -f -- "$config"
    rmdir -- "$state"
    ;;
  *) fail "Usage: $0 {install-tools|preflight|up|verify|falco|verify-runtime|verify-audit-replay|verify-audit-schedule|verify-falco-baseline|verify-app|down}" ;;
esac
