# Contributing

## Developer Certificate of Origin

This project uses the [Developer Certificate of Origin 1.1](DCO), not a CLA. Sign off every
commit to certify that you wrote it or otherwise have the right to submit it under the project
licence:

```sh
git commit -s
```

CI rejects pull requests whose commits lack a `Signed-off-by` line matching the author. Commit
messages follow [Conventional Commits](https://www.conventionalcommits.org/).

## Building from source

Use a Linux machine matching your cluster's architecture, with Docker running and Nix
flakes enabled:

```sh
git clone https://github.com/zeabur-oss/identity.git
cd zeabur-identity
nix develop
cargo build --release --locked -p zeabur-identityctl
alias zeabur-identityctl="$PWD/target/release/zeabur-identityctl"
./scripts/build-image.sh zeabur-identity:dev
```

For a local k3s cluster, import the image and choose it for the installation:

```sh
docker save zeabur-identity:dev | sudo k3s ctr images import -
export ZEABUR_IDENTITY_IMAGE=docker.io/library/zeabur-identity:dev
```

Continue at [Install Zeabur Identity](docs/get-started/quickstart.mdx), with the cluster-admin
kubeconfig from the guide. For a k3d test cluster, use the [test setup](#disposable-k3d-cluster)
below.

## Before you open a pull request

Run what CI runs. Each job in `.github/workflows/ci.yml` runs `scripts/ci/<job>.sh` in
`nix develop`, so a job runs the same on your machine:

```sh
nix develop -c scripts/ci/lint.sh         # format, clippy, docs, cargo-deny, unsafe-report, levels
nix develop -c scripts/ci/test.sh
nix develop -c scripts/ci/ui.sh
nix develop -c scripts/ci/kubernetes.sh   # k3s with Docker: see "Disposable k3d cluster" below
```

The dev shell installs a git pre-commit hook (`scripts/hooks/pre-commit`) that checks formatting
before each commit; CI runs the other checks.

A pull request runs every job but `kubernetes`. The merge queue runs all of them on the commit that
is about to land, so a pull request waits for the cluster test only once, when it is queued.

The `ui` job's `fallow audit --base HEAD^` compares with the previous commit; on a branch, run
`(cd ui && bun run fallow audit --base main)` inside `nix develop` instead.

A comment says only what the code cannot: a quirk and its cause, a workaround, or the specification
section, paper or prior art behind behaviour that must not change, cited in rustdoc. It holds no
design rationale. Cite only what you have read. Do not cite an unread source; if it matters, note it
in internal docs or an issue. Code that implements a MUST or SHOULD of a specification updates
[docs/reference/conformance.mdx](docs/reference/conformance.mdx). Write documentation first in
English, Traditional Chinese or Simplified Chinese.

## Toolchain

- `rust-toolchain.toml` sets the compiler: the nightly (by date), components and targets. `nix develop`
  builds exactly that toolchain, and rustup, which reads the same file, installs it outside Nix.
- The pinned nightly enables the parallel front end (`-Zthreads`), current clippy lints and
  rustfmt's import ordering. No `#![feature]` is used. Moving to stable is a configuration
  change: set `channel = "stable"` in `rust-toolchain.toml`, drop `-Zthreads` from `.cargo/config.toml`
  and the nightly-only `rustfmt.toml` options.
- Renovate proposes the new nightly date in `rust-toolchain.toml` (its `rust-toolchain` manager, after the preset's seven-day wait). On that pull request, check that `nix flake update rust-overlay` resolves the date and fix any new clippy lints.
  The date is the same in every zeabur-oss Rust repository, so the four bump pull requests merge together.

Release binaries are built with `trim-paths = "all"`, so they carry no build-host paths.

## Change files

A pull request that changes what users of the server, the CLI or the chart see adds a change
file. `nix develop -c knope document-change` asks for its level and summary and writes it to
`.changeset/`; add paragraphs under the summary when it needs them:

```md
---
default: patch
---

# Passkey sign-in works again after the browser restarts
```

Choose the level by the effect on users: `major` when they have to change something, `minor` for
something new, `patch` for a fix (before 1.0, a `major` change makes the next minor
version, such as 0.2.0 after 0.1.2, and a `minor` change the next patch). Use `security` for a security fix
(listed under `### Security` and released as a patch). A change only to CI or tooling needs
none; label the pull request `changelog: none` when its title is `feat`, `fix` or `perf` and users
see no difference. The Changeset check enforces this. Keep each paragraph on one line: the section
becomes the release body as it is. Releasing is in [docs/internal/releasing.md](docs/internal/releasing.md).

## Compiler cache (optional)

The repository sets up no compiler cache. To share compiled crates between checkouts and
worktrees on your machine, install [kache](https://ninja.kunobi.com/docs/kache/getting-started/c-cpp)
and set `RUSTC_WRAPPER=kache` in your shell profile; `nix develop` keeps it. The C code that build
scripts compile (aws-lc-sys) goes through kache too, with no further setup.
`scripts/release-build.sh` unsets `RUSTC_WRAPPER`, so release binaries are always compiled.

## Lints and formatting

Lints are set once for the workspace in `Cargo.toml`. All are `warn`, so unfinished work still
compiles locally, and `cargo lint` turns every warning into an error in CI.

- `unsafe_code` and `non_ascii_idents` are forbidden.
- clippy `pedantic`, `cargo` and `nursery` are on.
- A selection of `restriction` lints targets what matters in an internet-facing authentication
  server: no panics on input (`unwrap_used`, `expect_used`, `indexing_slicing`, …; tests may
  unwrap), exhaustive matches in security logic (`wildcard_enum_match_arm`), no silently dropped
  errors (`map_err_ignore`, `let_underscore_must_use`, …), and no unexplained suppressions:
  use `#[expect(lint, reason = "…")]`, which also fails once it is no longer needed.
- Only the binaries' `output` modules write to stdout or stderr; everything else logs through
  `tracing`.

`rustfmt.toml` groups and orders imports, wraps comments at 100 columns and fails on code it
cannot format.

## Dependencies

`cargo deny check` enforces the policy in `deny.toml`:

- Licences must be OSI-approved ([SPDX list](https://spdx.org/licenses/),
  [OSI](https://opensource.org/licenses)); crates come from crates.io only; no `*` versions.
- TLS uses rustls with [aws-lc-rs](https://aws.github.io/aws-lc-rs/) as the only cryptographic
  backend. `ring`, OpenSSL, `native-tls`, the FIPS build of aws-lc and `webpki-roots` (whose
  CDLA licence is not OSI-approved; the image ships a CA bundle instead) are banned.
- [RustSec](https://rustsec.org/) advisories and yanked versions fail the check. Every ignored
  advisory carries its reason in `deny.toml`.

Cargo does not pick a release younger than seven days unless it is already in the lock file
(`registry.global-min-publish-age` in `.cargo/config.toml`), which gives the community time to
catch a compromised release. An urgent security update overrides it for one command:
`CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE="0 days" cargo update -p <crate>`.

The sign-in pages' build tools (`ui/package.json`) follow the same rules: exact versions in a
committed `bun.lock`, no release younger than seven days (`ui/bunfig.toml`), OSI-approved
licences and no install scripts. Add them with `bun add -d <pkg>` from `ui/`. TypeScript,
Tailwind CSS, oxlint, oxfmt and fallow are at the versions the Zeabur OSS web interface uses: move one
here when web moves it. Only the built assets ship. `bun pm untrusted` lists `@parcel/watcher`,
through the Tailwind CLI, whose prebuilt binary is used. The design system is
`@zeabur-oss/design-system` from npm at an exact version, exempt from the seven-day wait; its
React peers are not installed (`peer = false`), since the build uses only its variants and styles.

[Renovate](https://docs.renovatebot.com/) (`renovate.json`) opens the crate, `ui/` package and
action digest updates under the same seven-day delay; compatible crate updates share one pull
request, and so do compatible `ui/` updates. The design system, our own, and K3s, which follows
its stable channel, move without the delay.
A crate update that brings in new `unsafe` or native code fails `unsafe-report` until the
allowlist entry below is added and reviewed, so those pull requests are never merged unread.

A dependency that reaches the shipped binaries and contains `unsafe` code or builds native code
needs an entry in `supply-chain/unsafe-allowlist.toml` with a reason and the date a maintainer
approved it. `zeabur-oss-unsafe-report` (from zeabur-oss/.github, run by
`scripts/ci/lint.sh`) scans the shipped dependency graph (normal and build dependencies of
`zeabur-identity` and `zeabur-identityctl` for the image target), lists every such crate and fails
on one that is not approved; an entry marked `pending` is a proposal awaiting review. The count is a
review signal, not an audit.

## Tests

- **Unit and integration tests** run anywhere: `cargo nextest run --workspace`.
- **Cluster tests** and **end-to-end tests** are `#[ignore]`d and require a disposable cluster
  where you are cluster admin. The setup below is what `scripts/ci/kubernetes.sh` runs, in CI and
  locally.
- **JSON in tests** is written with `serde_json::json!`, not raw strings. Compare whole objects
  (`assert_eq!(serde_json::to_value(&typed)?, json!({ … }))`) or deserialize one
  (`serde_json::from_value::<Typed>(json!({ … }))`); do not index into a `Value`. Keep a raw
  string only where the exact bytes are the subject (malformed or byte-exact parser input, a
  signature over a body, a golden file, NDJSON), with a one-line comment that says why.
  Production code reads and writes a known shape through a typed struct, not `json!`.

### Disposable k3d cluster

Run from the Zeabur Identity checkout on a Linux machine or VM with Docker running, Nix with flakes,
and permission to use Docker. Enter `nix develop` for the tools, including k3d and kubectl.
Do not use a production cluster: the tests create and delete resources and replace the
API server's authentication configuration.

`scripts/k3d-up.sh` creates the cluster, as CI does. Give it a fresh disposable directory:

```sh
nix develop
dir=$(mktemp -d)
./scripts/k3d-up.sh "$dir"
export KUBECONFIG="$dir/kubeconfig"
kubectl get nodes                         # Ready
cargo nextest run --locked --run-ignored only -E 'binary(kubernetes)'
```

The script's header says what it sets up: the API server reads its authentication configuration
from `$dir/authn/authn.yaml`, which starts with no issuer, and the kubeconfig stays in `$dir`.

`k3d-up.sh` also gives the cluster a registry of its own, `zeabur-identity-registry`. Build the
image and push it there, then run the end-to-end scenario against the same cluster. `k3d_push`
prints the reference the nodes pull the image by: `zeabur-identity-registry:5000/` and the tag
you gave. Use a new tag for every run; the kubelet does not pull a tag it already has.

```sh
./scripts/build-image.sh zeabur-identity:e2e
image=$(source scripts/lib.sh; k3d_push zeabur-identity:e2e zeabur-identity "zeabur-identity:e2e-$(date +%s)")
ZEABUR_IDENTITY_E2E_IMAGE="$image" \
ZEABUR_IDENTITY_E2E_AUTHN_DIR="$dir/authn" \
ZEABUR_IDENTITY_E2E_MEASUREMENTS="$dir/measurements.json" \
  cargo nextest run --locked --run-ignored only -E 'binary(e2e) and not test(keycloak)'
```

The scenario installs Zeabur Identity, enrols a software passkey, signs in, and checks
`kubectl auth whoami`, the admin account's rights across a refresh and the pod's memory. See the
[zeabur-identity-e2e README](crates/zeabur-identity-e2e/README.md) for its assertions and reload timing.

The Keycloak scenario, sign-in through an OpenID provider with its own CA, needs Docker and pulls
the Keycloak image, so CI does not run it. `./scripts/keycloak-e2e.sh` creates its own cluster and
runs it.

When finished:

```sh
k3d cluster delete zeabur-identity
```

The temporary directory holds the authentication configuration and optional measurements;
remove it when you no longer need those results.
