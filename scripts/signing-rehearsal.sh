#!/usr/bin/env bash
# Rehearses a change of signing key and algorithm against kube-apiserver and oauth2-proxy: the
# scenario in crates/zeabur-identity-e2e/tests/e2e.rs (`signing_rehearsal`), described in
# docs/internal/signing-rehearsal.md. Creates a k3d cluster, builds the image and pushes it to the
# cluster's registry. The cluster and the temporary directory are deleted at the end;
# ZEABUR_CI_KEEP=1 keeps them. K3S_IMAGE picks the k3s release.
# Run inside `nix develop` on Linux with Docker. It pulls the oauth2-proxy image
# and waits out kube-apiserver's key cache. ZEABUR_IDENTITY_E2E_PREVIOUS_IMAGE upgrades from that
# image first; CI does so in the merge queue for each version in ci.yml.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lib.sh

k3s_image="${K3S_IMAGE:-rancher/k3s:v1.37.4-k3s1}"
cluster=zeabur-identity-rehearsal
work="$(mktemp -d -p "${TMPDIR:-/tmp}" zeabur-identity-rehearsal.XXXXXX)"

end() {
  local status=$?
  if [[ -z "${ZEABUR_CI_KEEP:-}" ]]; then
    k3d cluster delete "$cluster" > /dev/null 2>&1 || true
    rm -rf "$work" || true
  else
    echo "kept: k3d cluster $cluster, KUBECONFIG=$work/kubeconfig" >&2
  fi
  exit "$status"
}

k3d cluster delete "$cluster" > /dev/null 2>&1 || true
trap end EXIT
CLUSTER="$cluster" K3S_IMAGE="$k3s_image" ./scripts/k3d-up.sh "$work"
export KUBECONFIG="$work/kubeconfig"
./scripts/build-image.sh zeabur-identity:e2e
image=$(k3d_push zeabur-identity:e2e "$cluster" "zeabur-identity:e2e-${work##*.}")
ZEABUR_IDENTITY_E2E_IMAGE="$image" \
  ZEABUR_IDENTITY_E2E_AUTHN_DIR="$work/authn" \
  cargo nextest run --locked --run-ignored only --no-capture \
  -E 'binary(e2e) and test(signing_rehearsal)'
