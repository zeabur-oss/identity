<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/cover-dark.avif">
  <img alt="Zeabur Identity: everyone signs in with their own account. No shared admin file. Sign in with a passkey, GitHub, Google or a password." src="docs/images/cover-light.avif">
</picture>

**English** · [繁體中文](README.zh-TW.md) · [简体中文](README.zh-CN.md)

# Zeabur Identity

**Everyone on your team signs in to Zeabur OSS with their own account, and no one shares an admin
password or file.** Zeabur Identity is the part of Zeabur OSS that knows who is signing in. It shows
the sign-in page, checks each person's passkey, password, or GitHub or Google account, and gives them
only the access you assigned.

## Using Zeabur OSS?

The sign-in page of Zeabur OSS is Zeabur Identity, so a cluster that runs Zeabur OSS already has it. You
manage people in Zeabur OSS, not here:

- **Invite people and choose their projects** in **Members**:
  [Invite members and assign project permissions](https://oss.zeabur.com/docs/zeabur/cluster/members/).
- **Setting up Zeabur OSS on a cluster?** One `helm install` installs Zeabur OSS and Zeabur Identity
  together. See
  [Install Zeabur OSS in an existing cluster](https://oss.zeabur.com/docs/zeabur/install/existing-cluster/).

To move from Zeabur to your own server, or for anything else about Zeabur OSS, see the
[Zeabur OSS documentation](https://oss.zeabur.com/docs/zeabur/).

## What it does for you

- **An account for each person.** Nobody copies one admin file to every laptop. When someone
  leaves, disable their account and end their Identity sessions. Existing Kubernetes access
  tokens expire within 10 minutes by default.
- **Sign in the way you already do.** A passkey (Touch ID, Windows Hello, or a security key),
  GitHub, Google, your company's sign-in, or a password.
- **Admin sign-in.** By default, admins can use a passkey or a password plus an authenticator
  or recovery code. You can also allow linked OpenID accounts by setting `spec.openid.mfa` to
  `Enforced` for the provider.
- **Runs on your server.** One small program in your cluster, with no database and no outside
  service. Accounts are stored in the cluster itself.

## Use it on its own

Zeabur Identity also works without Zeabur OSS, on a self-managed Kubernetes cluster that supports `apiserver.config.k8s.io/v1` authentication configuration. It replaces the
one admin kubeconfig that never expires and gets copied to every laptop: `kubectl` opens your
browser, each person signs in with their own account, and the token they get lasts minutes, not
years.

https://github.com/user-attachments/assets/ddb72043-07fc-4a30-b39c-a1e749c33361

*Alice signs in with a password. She can list pods, but restarting a deployment returns 403. The
admin signs in with a password and an authenticator code, and the restart goes through.*

### How it works

1. You run `kubectl get pods`. Your browser opens Zeabur Identity's sign-in page.
2. You sign in. `kubectl` gets a token and renews it quietly while you work. By default, refresh sessions end no later than 12
   hours after sign-in.
3. kube-apiserver checks the token itself. Zeabur Identity never sits in the path of your requests.

<table>
  <tr>
    <td width="50%"><picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/images/sign-in-dark.avif">
      <img alt="Sign-in page with username and password, Sign in with a passkey and Continue with GitHub" src="docs/images/sign-in-light.avif">
    </picture></td>
    <td width="50%"><picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/images/setup-dark.avif">
      <img alt="Setup page from a one-time link, with a passkey, a password and GitHub to choose from" src="docs/images/setup-light.avif">
    </picture></td>
  </tr>
  <tr>
    <td align="center"><b>Sign-in</b><br>password, passkey or GitHub</td>
    <td align="center"><b>Joining</b><br>a one-time link to set up a passkey or a password</td>
  </tr>
</table>

- **Rights come from your RBAC.** Each person is `zeabur:<username>` with groups
  `zeabur:<group>`, so bind roles to groups as usual. Their tokens last 10 minutes.
- **Admin accounts are separate.** They are in `zeabur:admins` with `cluster-admin`. By
  default, admins can use a passkey or a password plus an authenticator or recovery code. You
  can also allow linked OpenID accounts by setting `spec.openid.mfa` to `Enforced` for the
  provider. Their tokens last 5 minutes by default. To require device-bound passkeys only, see
  [Admin accounts and sessions](docs/users/admin-sessions.mdx).
- **Revoke access.** [Disable the account and end its Identity sessions](docs/users/offboarding.mdx).
  Existing Kubernetes access tokens expire within 10 minutes by default. End separate
  application sessions in those applications.
- **Runs inside the cluster it protects.** One small pod, no database, no extra servers. Users,
  credentials and clients are Kubernetes objects. Tested in CI on k3s; RKE2 uses the same
  configuration. OpenID Connect apps such as Argo CD or Grafana can use the same issuer.

### Get started

Follow the [step-by-step guide](docs/get-started/quickstart.mdx) to install k3s on an Ubuntu server,
download and verify Zeabur Identity, and sign in from your computer (macOS, Linux or Windows).

For an existing cluster, first [download and verify Zeabur Identity](docs/reference/releases.mdx).
Use your cluster-admin kubeconfig for the steps below. The default discovery mode requires cert-manager. Before opening the setup link, follow the existing-cluster guide to route the issuer's HTTPS traffic to Zeabur Identity.

```sh
export ZEABUR_IDENTITY_ISSUER=https://login.example.com  # Issuer URL
zeabur-identityctl crds | kubectl apply --server-side -f -
# Use the verified release image.
zeabur-identityctl manifests --image "${ZEABUR_IDENTITY_IMAGE:?}" --serve-arg=--invitations | kubectl apply --server-side -f -
kubectl -n zeabur-identity rollout status deploy/zeabur-identity --timeout=180s
# Prints kube-apiserver's configuration and how to install it for your distribution:
DISTRO=k3s  # k3s for k3s and RKE2, generic for other distributions
zeabur-identityctl kube-config --distro "$DISTRO" > authn.yaml
# A one-time link: open it and set up the first admin's sign-in.
zeabur-identityctl setup-link --username admin
```

Follow [Install on an existing cluster](docs/get-started/existing-cluster.mdx) to configure HTTPS,
register `kubectl` and verify admin access. For development builds, see
[Building from source](CONTRIBUTING.md#building-from-source).

Then:

- Sign in with [GitHub, Google or your own OpenID provider](docs/users/upstream-sign-in.mdx), such as Keycloak.
- [Register clients](docs/users/clients.mdx) such as Grafana or Argo CD, with
  `zeabur-identityctl client create`.
- [Manage users](docs/users/manage-users.mdx): groups, admin rights, lost passkeys, removing people;
  [provision them from a directory](docs/users/provisioning.mdx) with a small sync script.
- `zeabur-identityctl invite --username alice` to generate a one-time link for you to send. It needs the server
  started with `--invitations`, as above; without it the link cannot be redeemed.
  If you create a `User` yourself, `metadata.name` must match `spec.username`.

### Let an agent do it

Add the `zeabur-oss` skill to your agent:

```sh
npx skills add zeabur-oss/zeabur
```

The skill has the agent read these docs as Markdown, starting from [llms.txt](https://oss.zeabur.com/llms.txt). See [Install with an agent](https://oss.zeabur.com/docs/zeabur/install/agent). If you added the old `zeabur` and `zeabur-install` skills, remove them with `npx skills remove zeabur zeabur-install`.

## Documentation

For Zeabur OSS users:

- [Invite members and assign project permissions](https://oss.zeabur.com/docs/zeabur/cluster/members/)
- [Install Zeabur OSS in an existing cluster](https://oss.zeabur.com/docs/zeabur/install/existing-cluster/)

Using Zeabur Identity on its own:

- [Install on k3s on Ubuntu](docs/get-started/quickstart.mdx) and [install on an existing cluster](docs/get-started/existing-cluster.mdx)
- [Manage users](docs/users/manage-users.mdx), [admin accounts and sessions](docs/users/admin-sessions.mdx), [sign out and remove users](docs/users/offboarding.mdx), [sign in with GitHub, Google or an OpenID provider](docs/users/upstream-sign-in.mdx), [sync users from a directory](docs/users/provisioning.mdx) and [register clients](docs/users/clients.mdx)
- [Emergency access](docs/operations/emergency-access.mdx), [backup and restore](docs/operations/backup-restore.mdx) and [upgrade](docs/operations/upgrade.mdx)
- [Architecture](docs/reference/architecture.mdx): how the pieces fit, security properties, the crates.
- [Conformance](docs/reference/conformance.mdx): implemented requirements and limitations. See the [code and test mapping](docs/internal/conformance.md).
- [Releases](docs/reference/releases.mdx): supported platforms, tag workflow, signatures, checksums and SBOMs.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md): development setup, the checks CI runs, dependency policy.
Report security issues as described in [SECURITY.md](SECURITY.md).

## Licence and credits

Apache-2.0. Contributions are accepted under the [Developer Certificate of Origin](DCO).

The sign-in pages take their styles and component classes from the Zeabur Design System
(Apache-2.0, built on [shadcn/ui](https://ui.shadcn.com), MIT) and ship the
[Geist](https://github.com/vercel/geist-font) font (SIL Open Font License 1.1,
`vendor/geist/LICENSE.txt` in the design system). The container image includes
Mozilla's CA certificate bundle as packaged by nixpkgs (MPL-2.0).
