#!/usr/bin/env bash
# The short checks: each needs about a minute to set up a runner and its dev shell but much less
# to run. `lint.sh` runs both groups one after another; CI runs them side by side. The cargo group
# stays in one process because its steps share the target/ lock.
set -euo pipefail
cd "$(dirname "$0")/../.."
source scripts/lib.sh

fmt() {
  cargo fmt --all --check
  nixfmt --check flake.nix
  if [[ -d ui/node_modules ]]; then
    (cd ui && bun run fmt:check)
  else
    echo "lint.sh: ui/node_modules is missing, skipping the ui format check (run bun ci in ui/)" >&2
  fi
}

static() {
  fmt
  shellcheck scripts/*.sh scripts/ci/*.sh
  ./scripts/ci/patterns.sh
  ./scripts/ci/ledger.sh
  jactionlint
  bash scripts/ci/chart.sh
  helm lint --strict deploy/chart/identity --set global.domain=203.0.113.1.sslip.io
  # helm lint lets a failed `required` pass; template fails on it.
  local sessions
  sessions=$(helm template deploy/chart/identity --set issuer=https://identity.example.com)
  grep -A1 'name: ZEABUR_IDENTITY_REFRESH_IDLE$' <<<"$sessions" | grep -q 'value: 1h$'
  grep -A1 'name: ZEABUR_IDENTITY_REFRESH_ABSOLUTE$' <<<"$sessions" | grep -q 'value: 12h$'
  sessions=$(helm template deploy/chart/identity --set issuer=https://identity.example.com \
    --set global.session.idle=30d,global.session.absolute=60d --show-only templates/deployment.yaml)
  grep -A1 'name: ZEABUR_IDENTITY_REFRESH_IDLE$' <<<"$sessions" | grep -q 'value: 30d$'
  grep -A1 'name: ZEABUR_IDENTITY_REFRESH_ABSOLUTE$' <<<"$sessions" | grep -q 'value: 60d$'
}

cargo_checks() {
  cargo lint
  RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --document-private-items --locked
  cargo deny --locked check
  bun install --frozen-lockfile
  # Writes target/unsafe-report.md, which the workflow uploads.
  node_modules/.bin/zeabur-oss-unsafe-report zeabur-identity zeabur-identityctl
  node_modules/.bin/zeabur-oss-levels
}

case "${1:-all}" in
  fmt) fmt ;;
  static) static ;;
  cargo) cargo_checks ;;
  all) static; cargo_checks ;;
  *) echo "usage: lint.sh [fmt|static|cargo]" >&2; exit 2 ;;
esac
