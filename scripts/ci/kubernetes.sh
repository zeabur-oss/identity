#!/usr/bin/env bash
# k3s with cert-manager, whose kube-apiserver reads its AuthenticationConfiguration from
# $work/authn so that the end-to-end test can install Zeabur Identity's (and remove it after): the
# integration tests, the upgrade tests, then passkey sign-in and `kubectl auth whoami`. The cluster
# `zeabur-identity` and its directory (kubeconfig, authentication configuration, measurements) are deleted at the end;
# ZEABUR_CI_KEEP=1 keeps both. K3S_IMAGE picks the k3s release.
set -euo pipefail
cd "$(dirname "$0")/../.."
source scripts/lib.sh

k3s_image="${K3S_IMAGE:-rancher/k3s:v1.37.4-k3s1}"
cluster=zeabur-identity
work="$(mktemp -d -p "${RUNNER_TEMP:-${TMPDIR:-/tmp}}" zeabur-identity-ci.XXXXXX)"

# The image size and the pod's memory after a sign-in, from the end-to-end test.
report() {
  local size working_set
  size=$(docker image inspect --format '{{.Size}}' zeabur-identity:e2e 2>/dev/null || echo n/a)
  working_set=$(jq -r .pod_working_set_bytes "$work/measurements.json" 2>/dev/null || echo n/a)
  {
    echo "### Image size and memory ($k3s_image)"
    echo "| Measure | Bytes |"
    echo "|---|---|"
    echo "| Image \`zeabur-identity:e2e\` | $size |"
    echo "| Pod working set after a sign-in | $working_set |"
  } | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
  if [[ -n "${CI_ARTIFACTS:-}" && -f "$work/measurements.json" ]]; then
    mkdir -p "$CI_ARTIFACTS"
    cp "$work/measurements.json" "$CI_ARTIFACTS/"
  fi
}

end() {
  local status=$?
  report || true
  if [[ -z "${ZEABUR_CI_KEEP:-}" ]]; then
    k3d cluster delete "$cluster" >/dev/null 2>&1 || true
    rm -rf "$work" || true
  else
    echo "kept: k3d cluster $cluster, KUBECONFIG=$work/kubeconfig" >&2
  fi
  exit "$status"
}

k3d cluster delete "$cluster" >/dev/null 2>&1 || true
trap end EXIT
CLUSTER="$cluster" K3S_IMAGE="$k3s_image" ./scripts/k3d-up.sh "$work"
export KUBECONFIG="$work/kubeconfig"
cargo nextest run --locked --run-ignored only -E 'binary(kubernetes)'
# Both upgrade tests apply CRDs, so run them one at a time.
cargo nextest run --locked --test-threads 1 --run-ignored only -E 'binary(upgrade)'
./scripts/build-image.sh zeabur-identity:e2e
image=$(k3d_push zeabur-identity:e2e "$cluster" "zeabur-identity:e2e-${work##*.}")
export ZEABUR_IDENTITY_E2E_IMAGE="$image"
# The chart test signs in after upgrade and clean install. It replaces the CRDs and runs alone.
cargo nextest run --locked --run-ignored only -E 'binary(chart)'
ZEABUR_IDENTITY_E2E_AUTHN_DIR="$work/authn" \
  ZEABUR_IDENTITY_E2E_MEASUREMENTS="$work/measurements.json" \
  cargo nextest run --locked --run-ignored only -E 'binary(e2e) and not test(keycloak) and not test(signing_rehearsal)'
