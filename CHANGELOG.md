# Changelog

All notable changes to Zeabur Identity. Versions follow [Semantic Versioning](https://semver.org/); each section comes from the change files in `.changeset/` (docs/internal/releasing.md).

## 0.5.0 (2027-01-02)

### Breaking Changes

#### Allow ES384 before upgrading Zeabur Identity

New installations sign access tokens and default ID tokens with ES384. Before upgrading, allow both ES256 and ES384 in your applications and remove explicit `idTokenSigningAlg: ES256` settings. The server publishes the new key for 24 hours before switching. Keep accepting ES256 until the old tokens expire. Clients that request RS256 still get RS256 ID tokens.

Within 24 hours after the upgrade, restart applications that sign in through Zeabur Identity and read their settings from discovery.

To roll back, stop the Deployment and remove the ES384 keys as described in the upgrade guide. If no ES256 key remains, delete the signing Secret and recreate it empty before starting the earlier version. Sessions survive. Applications must refresh access tokens signed by removed keys.

### Fixes

#### Removing an audience from a client ends its sessions at the next token refresh

If you remove an audience from a client, for example `kubernetes`, sessions that use it end at their next token refresh and the users need to sign in again. Access tokens issued before that keep working until they expire, after 10 minutes at most by default.

Adding the first audience to a client that had none ends its earlier sessions in the same way.

#### Deleting a user ends their access at once, even when a finalizer keeps the `User`

A `User` with a finalizer stays in the cluster for a while after you delete it. Zeabur Identity now treats it as removed from the moment you delete it. The user can't sign in, use a setup or invitation link, or refresh a session. Tokens already issued still work until they expire.

#### A setup link stays valid when your new sign-in method can't be saved

If Zeabur Identity can't save your new passkey, password or linked account, you can try again with the same setup link. If the cluster stops answering just after the link was used, ask an administrator for a new one.

The account page keeps your last passkey that works, and your last way to sign in that works. A passkey or linked account that can't sign you in any more doesn't count, so you can always remove it.

#### Correct a password or code without starting over

On a small screen, or with the on-screen keyboard open, the fields of a dialog on the account page scroll and its buttons stay in view. If a password or code is refused, the dialog stays open and says what to fix, next to the field.

Before you remove a password, the account page tells you where you'll be signed out and how to get back in. If the password is your only way to sign in, the page explains why you can't remove it.

If your browser can't use passkeys or your setup link no longer works, the page explains what to do next.

#### Resets stop before deleting sign-in methods on a disabled account

Check why the account was disabled before enabling it and trying again.

A shorter idle limit applies at the next refresh, measured from sign-in or the last refresh. After this upgrade, people who signed in longer ago than the idle limit sign in once more.

When a renewal of the internal discovery certificate fails or does not cover the discovery host, the server keeps the working pair and reports the problem once.

#### Consistent sign-in and account pages

The sign-in, setup, device and account pages now use the same buttons, fields and cards.

The account page hides Remove for your last working passkey and for your password when it is your only working way to sign in.

#### Each username belongs to one person

New accounts use the username as the `User` object name, and existing users can keep signing in unless their username conflicts with another account.

#### Identity checks restored keys before starting

Identity initializes empty key Secrets. If a Secret is missing or its data lacks the expected field, startup stops and names the Secret to check. Signing key updates preserve other fields and reload the stored keys after a write conflict.

Setup links and invitations are issued only for enabled users. After adding a passkey, you can open your account page to add a backup. Device approval announces when it loads the details and offers a retry if loading fails.

`zeabur-identityctl manifests` reports settings that conflict with the Deployment. The CLI reports output failures and treats HTTP 401 as a reason to check your kubeconfig. The chart keeps the public port in the issuer and uses the hostname in Ingress rules and TLS settings.

#### The server's Role lists only the operations it uses

The Helm chart and `zeabur-identityctl rbac` write a shorter Role for the server. Apply it with the upgrade, as usual.

#### Everyone signs in again once after this update

Sessions from earlier versions end with this update. Everyone signs in again once, in each app, on the account page, and for `kubectl`.

A session now also ends in these cases:

- An app sends a refresh token it already used, however long ago.
- You remove the grant type (`grantTypes`) that the session started with, or you delete the client and create it again under the same name. The session ends at its next token refresh.
- You set a stricter sign-in rule for administrators (`admin-sign-in`), and it no longer allows the method an administrator used. An open account page then asks them to sign in again.

#### Shorter session limits take effect at the next refresh

If you shorten the session limit, sessions that have reached the new limit end at their next refresh. Apps stay signed in if token signing fails briefly, and a certificate that does not match its private key no longer replaces the one in use.

#### Using a setup link turns off the person's other setup links

When someone uses a setup link or an invitation, all their other ones stop working, whether they came from `setup-link`, `invite` or the **Members** page of Zeabur OSS. To add a backup passkey later, sign in at `/account` with the first passkey and select **Add a passkey**.

A link adds a way to sign in. If the person already has a password, it stays as it is, and they can use the link to add a passkey or link an account. To change the password, they use the account page. If they can't sign in, an administrator resets their sign-in methods with `--reset`.

#### Sign in to two applications in separate tabs

Each sign-in returns to the application that started it, even when you use an outside provider or choose a passkey while the browser offers autofill. If the device approval page cannot load the request, you can try again without entering the code again.

The CLI reports invalid server settings before it prints manifests. Unusable client names, ports and requests too large for the browser are refused before you sign in.

Helm installs and upgrades keep sign-in traffic on the server pods. The setup Job follows the same placement rules as the server.

#### The account page warns people when only one way to sign in still works

If you require passkeys for administrators, an administrator with one passkey and an old password now sees a reminder to add another passkey. If you remove a sign-in provider, the account page still lists linked accounts from that provider but no longer treats them as a way to sign in.

## 0.4.0 (2026-12-25)

### Breaking Changes

#### New sign-in, setup and account pages

Every page has a new layout. Sign-in and setup show what the page is for on the left and what to do on the right. The account page lists your passkeys, password, linked accounts and signed-in apps in one place. If you can’t sign in, **Can’t sign in?** shows how to get back in, and the language menu is now in the top right corner.

Everyone signs in with the same accounts, passwords and passkeys as before. You don’t need to do anything by hand to upgrade.

### Features

#### Helm upgrades update the CRDs

`helm upgrade` now updates the CRDs of Zeabur Identity before it changes any other resource, so you no longer apply them by hand. `helm rollback` keeps the newer CRDs. To keep updating them yourself, set `crds.upgrade` to `false` (`identity.crds.upgrade` in the Zeabur OSS chart).

#### A password changes in one step

Changing a password, replacing the authenticator app and making new recovery codes are each stored completely or not at all. If the server can't store the change, the old password and codes keep working.

The Helm chart updates the CRDs for you. If you apply the manifests yourself, apply the new CRDs before the new Deployment, as the upgrade guide says. With the CRDs of v0.3, changing a password fails.

#### Removing a sign-in method ends its sessions at once

A session now depends on the passkey, linked account or password that signed it in. When that is removed or changed, the session is over with that same step, and its refresh token no longer works. This also holds if you delete the `Credential` with `kubectl`. Access tokens that are already out keep working until they expire, at most 10 minutes later.

- After you remove your password, a session that signed in with it ends too, also the one you removed it from.
- New recovery codes are always shown once they are stored.
- If some of your other sessions can't be ended after a password change, the account page says so.

### Fixes

#### A reset removes the credentials of exactly one person

`setup-link --reset` and `invite --reset` remove the passkeys, password and linked accounts of the user you name. If an earlier user had the same name, that user's credentials stay until Kubernetes collects them.

The event on the user is now written before the link is stored. If a step fails, the command reports the error, and you can run it again.

#### Resetting an account also ends its unused setup link

`zeabur-identityctl invite --reset` now deletes a setup link of that account that nobody has used yet, as it already did with pending invitations. Links for other accounts stay.

#### A reset works only for a user who exists

`setup-link --reset` and `invite --reset` stop when no user has the name you give, and nothing changes in the cluster. To create a user, run the command without `--reset`. `setup-link` creates an administrator.

## 0.3.17 (2026-12-25)

### Fixes

#### The account page says when you have only one way to sign in

Someone whose only way to sign in is a password or a linked account now sees that on the account page, with how to add a passkey as a second one. Someone with one passkey still sees the advice to add another, but no longer if they also have a password or a linked account.

## 0.3.16 (2026-12-22)

### Fixes

#### Stop deleting expired objects when shutdown begins

The collector finishes the current deletion and leaves the remaining objects for the next collector. It checks the watch between batches of up to 32 objects.

#### Bound shutdown and report unexpected worker exits

Identity stops accepting requests and exits for a Kubernetes restart if the directory, provider watch, signing key rotation or internal TLS service stops. Transient watch errors still retry. If a collector stops, Identity logs the failure and continues serving sign-ins. The next process lists expired objects again.

HTTP requests and background tasks share 20 seconds to finish within the Pod's 30-second grace period. The server logs any tasks still running at the deadline.

## 0.3.15 (2026-12-21)

### Fixes

#### zeabur-identityctl no longer has a guide command

`zeabur-identityctl guide` is removed. Agents read the documentation as Markdown from [llms.txt](https://oss.zeabur.com/llms.txt) instead. The `next` field of a JSON error now holds the URL of the page that covers the command, and the new reference page "zeabur-identityctl output and exit codes" describes the JSON errors and exit codes.

## 0.3.14 (2026-12-19)

### Fixes

#### zeabur-identityctl guide explains itself and reports errors as JSON

`zeabur-identityctl guide [topic]` prints the steps for installing, inviting users, setup links and clients from the binary itself. `--output json` is now global: an error is one JSON object on stderr with `kind`, `detail` and `next`. Exit codes are 2 for a failure or invalid command line, 3 when the cluster cannot be reached and 4 when a required value is missing. A failure used to exit 1. `client create --output manifest` is now `--output text`.

## 0.3.13 (2026-12-16)

### Security

- Zeabur Identity asks search engines to exclude sign-in and account pages from search results

## 0.3.12 (2026-12-14)

### Fixes

#### Configure session timeouts in Helm

Set `global.session.idle` and `global.session.absolute` to change how long clients can refresh tokens. Defaults remain 1 hour idle and 12 hours from sign-in. Longer sessions increase the risk from stolen credentials, including for administrators. Applications can still end sessions sooner.

## 0.3.11 (2026-12-12)

### Fixes

#### Release signatures go to Rekor v2

The signatures of Zeabur Identity's release files, images and chart are now recorded in Sigstore's Rekor v2 log, with a timestamp from Sigstore's timestamp authority. To verify them, use cosign 3.0.5 or later. The verification commands do not change, and earlier releases still verify.

#### Revoking one session reads only that session

The account page can revoke a session without listing every session you have. It still checks that the session belongs to your current account.

## 0.3.10 (2026-12-10)

### Fixes

#### The sign-in pages have a favicon and a title for each page

The browser tab of every page Zeabur Identity serves now shows the Zeabur mark. Each page's title names the page in your language, followed by Zeabur Identity.

## 0.3.9 (2026-12-09)

### Fixes

#### Access tokens carry the display name, and Kubernetes sees it

An access token now carries `name`, the user's display name, when the user has one. `zeabur-identityctl kube-config` maps it into the user's `extra` as `identity.zeabur.com/name`, so `kubectl auth whoami` and applications that ask the cluster who you are can show it. A user without a display name gets no `name` and no key.

Run `zeabur-identityctl kube-config` again and install its output to add the mapping to an existing cluster. Until then, applications show the user name.

## 0.3.8 (2026-12-06)

### Fixes

#### Switching language on the device page keeps the code

The language links on `/device?user_code=…` kept only `lang` and dropped the code, so the form came back empty. They now keep every other query parameter.

## 0.3.7 (2026-12-06)

### Fixes

#### zeabur-identity-api no longer pulls in kube's client and runtime

The crate depends on `kube` with the `derive` feature only. A program that uses it for the custom resource types no longer gets `kube-client`, `kube-runtime` and their dependencies.

#### The sign-in pages read like a localized product in all three languages

- Traditional and Simplified Chinese use the phrasing of a localized product instead of casual speech: 「此通行密鑰」 rather than 「這個通行密鑰」, 「請再試一次」／「请重试」 after a failure, and 「正在用通行密鑰確認身分…」 while a passkey confirms.
- A passkey that stays on one device is labeled 「不會同步」／「不会同步」, the term Zeabur OSS uses.
- After a password, authenticator app or recovery code change, the Chinese pages say that the other sessions are signed out (「其他工作階段都已登出」), not "everywhere else".
- A few English sentences are tighter, such as "Incorrect username or password, or too many attempts", and the list of authenticator apps takes a serial comma.

## 0.3.6 (2026-12-02)

### Features

#### Add a password, replace the authenticator app and get new recovery codes on the account page

A user with a passkey and no password can add a password on the account page after a passkey confirmation. An admin who needs an authenticator app sets one up in the same step and gets recovery codes. An admin with a password can replace the authenticator app or get new recovery codes there, confirmed with a passkey or with the password and a code. The old app and the old codes stop working, and the user's other sessions end after each change. Admins no longer need a setup link with `--reset` for these cases.

#### Use resource routes for the account page and type its requests

The account page now changes a credential or session with the HTTP method that fits it. `PATCH /account/passkeys/{name}` renames a passkey. `DELETE` on `/account/passkeys/{name}`, `/account/links/{name}` and `/account/sessions/{name}` removes one. `DELETE /account/sessions` ends every other session, and `DELETE /account/session` signs out. `POST`, `PUT` and `DELETE /account/password` add, change and remove the password, and `PUT /account/authenticator` replaces the authenticator app. The old paths, such as `/account/passkeys/remove` and `/account/sign-out`, are gone. Only the server's own pages called them.

`ui/src/contract.ts` now also holds the request types and a table of every route the pages call, with its method and path. The server writes it from its own types, a test fails when it is stale, and the pages call the server only through it.

#### Sign in on devices without a browser with the device authorization grant

Zeabur Identity now supports the OAuth 2.0 device authorization grant (RFC 8628), so `kubectl` with kubelogin `--grant-type=device-code` can sign in on a remote machine. kubelogin shows an address and a code. The user opens `/device` in any browser, enters the code, signs in with the same methods and admin rules as in the browser, checks the client, the audience and the code, and approves or denies.

A client uses the grant only when it is registered for it: `zeabur-identityctl client create ... --grant-type device_code`, which sets `spec.grantTypes` on the `OAuthClient`. Existing clients do not change. Discovery now lists `device_authorization_endpoint` and the `urn:ietf:params:oauth:grant-type:device_code` grant type.

A device code issues tokens once. Each address can try 10 wrong codes per 10 minutes. Pending device sign-ins are kept in memory, so a restart ends them, and the device must start again.

## 0.3.5 (2026-11-26)

### Fixes

#### Password forms no longer put the password in the address bar

The sign-in, setup and account forms are sent with `POST`. Before, a browser that did not run the page script sent them as `GET`, and the username and password ended up in the URL.

## 0.3.4 (2026-11-24)

### Fixes

#### Duration flags accept jiff's friendly format

`--token-lifetime`, `--refresh-idle`, `--valid-for` and the other duration flags of `zeabur-identity` and `zeabur-identityctl` now also accept compound and ISO 8601 values, such as `1h30m`, `1w` or `PT10M`. Every value they accepted before keeps its meaning, up to about 20,000 years. A value of zero, a negative value, or one in months or years is refused with the name of the flag.

#### The Identity URL opens the account page

Opening the bare Identity URL, such as `https://identity.<ip>.sslip.io/`, now redirects to `/account`, which offers sign-in when there is no session. Before, the browser downloaded an empty file. An unknown path now answers `404` with a short plain-text page instead of an empty, untyped response.

#### url 2.5.9 for RUSTSEC-2026-0592

The `url` crate is now 2.5.9, which fixes [RUSTSEC-2026-0592](https://rustsec.org/advisories/RUSTSEC-2026-0592.html).

## 0.3.3 (2026-11-22)

### Fixes

#### Saving signing keys no longer breaks helm upgrade

Zeabur Identity now changes only the keys in the Secret `zeabur-identity-signing-keys` and keeps the labels and annotations the installer set. Before, it replaced them with its own label, so a later server-side `helm upgrade` failed with a conflict on `app.kubernetes.io/managed-by`, and `helm.sh/resource-policy: keep` was lost. Its writes to the Kubernetes API now have the field manager `zeabur-identity` instead of `unknown`.

## 0.3.2 (2026-11-20)

### Features

#### A Helm chart: `oci://ghcr.io/zeabur-oss/charts/identity`

`helm install identity oci://ghcr.io/zeabur-oss/charts/identity` installs the CRDs, the server, an Ingress with a Let's Encrypt certificate at `identity.<ip>.sslip.io` by default, and prints the first administrator's setup link. Each release publishes the chart with the image pinned by digest. The committed CRDs moved to `deploy/chart/identity/crds/crds.yaml` and the RBAC to `deploy/chart/identity/files/rbac.json`.

#### `zeabur-identity setup-link` stores a setup token made elsewhere

`zeabur-identity setup-link --token-hash sha256:<hex>` runs in the cluster with the pod's service account and stores the first administrator's setup token from its hash, as `zeabur-identityctl setup-link` does. A Helm chart can make the token, print the link in its notes, and run this in a hook Job, which never sees the token. If the user can already sign in, it changes nothing.

### Fixes

#### `zeabur-identityctl kube-config` writes the kube-apiserver configuration as JSON

The file still starts with a comment line and still goes to `authn.yaml`: kube-apiserver reads JSON as YAML. The certificate authority is now one string with `\n` line breaks instead of a block.

#### Refusals from the sign-in endpoints say why in the page language

Each RFC 9457 problem now carries `detail`, its message in the language of the request's `Accept-Language`, and, where they apply, `refresh` (the page shows a list that changed) and `next` (`code`, `ended`, `new-link` or `reauth`). The sign-in pages show `detail` instead of keeping their own message for each problem.

#### The server starts one worker thread per CPU

The server used to start two Tokio worker threads. It now starts one per CPU that the container can use, which is Tokio's default.

#### Text buttons on the sign-in pages are easier to hit

The "other ways" and "use another account" buttons and the disclosure summaries are at least 24 px high. The passkey dialogs on the account page take their element ids from the passkey name instead of its position in the list.

## 0.3.1 (2026-11-19)

### Features

#### A shorter account page

The account page lists passkeys, the password and each upstream provider as rows under one **Sign-in methods** heading. Each row shows its state and its actions; adding a passkey and changing the password open in a dialog. Other sessions are behind a disclosure. A provider that already has a linked account no longer offers **Link**; to link another account from it, unlink the current one first.

#### Change or remove a password on the account page

Users can sign in to the account page with their username and password, and change or remove the password there. Both need the current password. A change keeps the authenticator app and the unused recovery codes. A removal also removes the authenticator app, and is refused when the password is the user's only way to sign in. After either one, the user's other sessions end.

#### Choose how admin accounts sign in

The new `admin-sign-in` key in the ConfigMap `zeabur-identity-settings` replaces `admin-aal3`. It takes `any`, `two-factor`, `passkey` or `device-bound-passkey`. The default, `two-factor`, lets admins sign in with a passkey, or with a password and a code from an authenticator app. An admin who sets a password scans a QR code on the setup page, enters a code, and gets 10 recovery codes. Each code and each recovery code works once, and wrong codes count as wrong passwords.

Zeabur Identity no longer reads `admin-aal3`. If you set it to `"true"`, set `admin-sign-in` to `device-bound-passkey` before you upgrade, or admins can sign in with any passkey or a password and code. To keep admins on passkeys only, set `admin-sign-in` to `passkey`.

#### Admins sign in through an OpenID provider that enforces a second factor

An `UpstreamProvider` with `openid` takes `mfa: Enforced` for a provider you run that asks every sign-in for a second factor, such as Microsoft Entra ID or Keycloak. Under the default `admin-sign-in: two-factor`, admin accounts can sign in with and link accounts from such a provider; its tokens carry `amr: ["mfa"]`. Zeabur Identity does not check the setting. Providers without it, GitHub and Google included, still sign admins in only under `any`. The account page now offers admins the providers they may link.

#### Releases are signed by identity's own release workflow

From this release on, the signing certificate of the image, its SBOM attestations and `SHA256SUMS` names `zeabur-oss/identity/.github/workflows/release.yml`, not `zeabur-oss/.github/.github/workflows/release.yml`. Verify with `--certificate-identity-regexp '^https://github\.com/zeabur-oss/identity/\.github/workflows/release\.yml@'` and `gh attestation verify --signer-workflow zeabur-oss/identity/.github/workflows/release.yml`. Releases up to v0.3.0 keep the old identity.

#### Regular users can sign in with a password

The setup page leads with **Create passkey** and offers **Use a password** among the other ways; it no longer asks for a passkey name, which users can set on the account page. The sign-in page asks for a username and password, with the passkey and the providers below. Passwords have at least 15 characters and are checked against a list of common passwords. Each browser where the user has signed in keeps its own count of wrong guesses, so guesses from elsewhere can't lock the user out.

Zeabur Identity keeps the key it mixes into password hashes in the new Secret `zeabur-identity-password-key`. The installer creates it empty, Zeabur Identity fills it at startup, and the Role lets Zeabur Identity read and update it. Back it up with the signing keys.

## 0.3.0 (2026-11-16)

### Breaking Changes

#### A `Credential` is a passkey or a linked account by the field it has

A `Credential` has `passkey` or `external`, exactly one, and no longer has `type` or `provider`. Credentials stored by v0.1 and v0.2.0 keep working after you apply this version's CRDs: they sign in and can be unlinked as before, with no migration. A `Credential` manifest of your own that sets `type` or `provider` fails `kubectl apply` until you remove them.

The account page names a linked account after the `UpstreamProvider` with the account's issuer.

Zeabur Identity no longer changes linked accounts when it starts, and its Role no longer has `patch` on `credentials`. The server no longer accepts `--github-client-id`, `--github-client-secret-file`, `--google-client-id` or `--google-client-secret-file`, which v0.2.0 already refused with a message. If one is still in the Deployment's `args`, the server stops with an unknown-argument error. Their `ZEABUR_IDENTITY_*` variables are ignored.

#### An `UpstreamProvider` is OpenID or GitHub by the field it has

An `UpstreamProvider` has `clientId` and exactly one of `openid` or `github`. It no longer has `type` or `clientSecretKey`, and `issuer`, `displayName` and `scopes` move into `openid`:

```yaml
spec:
  clientId: 1234-abc.apps.googleusercontent.com
  openid:
    issuer: https://accounts.google.com
    displayName: Google
---
spec:
  clientId: Ov23li...
  github: {}
```

The client secret is the key with the object name in the Secret `zeabur-identity-upstream`. `displayName` is optional and defaults to the object name.

The server does not start while an `UpstreamProvider` written for v0.2.0 is stored. After you apply this version's CRDs, apply each provider again in the new form; the upgrade notes have the commands. If a key in `zeabur-identity-upstream` differs from its provider's name, copy the secret to a key with that name.

## 0.2.0 (2026-11-11)

### Breaking Changes

#### The server no longer has flags for key timings, metadata caching, worker threads or the key Secret's name

`--key-rotation-period`, `--key-publish-ahead`, `--key-retain-after`, `--metadata-max-age`, `--worker-threads` and `--key-secret`, and their `ZEABUR_IDENTITY_*` environment variables, are removed. The server always uses the former defaults: keys sign for 7 days, are published 24 hours ahead and kept 24 hours after, discovery documents are cached for 5 minutes, there are 2 worker threads, and the signing keys are in the Secret `zeabur-identity-signing-keys`. The server refuses to start when it is given one of the removed flags. If your deployment passes one, delete it from the Deployment's `args` and `env`; the chart sets none of them.

#### Google sign-in reads Google's endpoints from its discovery document

Before Zeabur Identity sends a user to Google, it reads `https://accounts.google.com/.well-known/openid-configuration` and then uses the sign-in, token and key addresses listed there. If your cluster limits outgoing traffic, also allow HTTPS to `accounts.google.com`, in addition to `oauth2.googleapis.com` and `www.googleapis.com`. If the document cannot be read or names a different issuer, **Continue with Google** shows an error and the server log records `provider_unavailable`. Zeabur Identity never falls back to built-in addresses.

#### The server no longer has `--store`

`--store` and `ZEABUR_IDENTITY_STORE` are removed, with the in-memory store that could not sign anyone in. The server always keeps its state in Kubernetes objects. The server refuses to start when it is given `--store`, so delete `--store kubernetes` from the Deployment's `args` if you set it; the chart does not.

#### The server no longer has `--upstream-ca-file`

`--upstream-ca-file` and `ZEABUR_IDENTITY_UPSTREAM_CA_FILE` are removed. GitHub and Google use public CAs, which the image's CA bundle already trusts. If your cluster reaches them through a proxy that re-signs TLS with its own CA, mount that CA into a directory and set both `SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt` (the image's bundle) and `SSL_CERT_DIR=<that directory>` on the Deployment. Setting `SSL_CERT_DIR` alone replaces the image's bundle.

#### Sign-in providers are `UpstreamProvider` objects

GitHub, Google and any other OpenID provider are now `UpstreamProvider` objects in Zeabur Identity's namespace, with their client secrets in the Secret `zeabur-identity-upstream`, one key for each provider. Zeabur Identity applies a new, changed or deleted provider and a changed secret at the next sign-in, without a restart. Deleting a provider keeps its linked accounts. Any provider with the same issuer signs them in again.

The server no longer has `--github-client-id`, `--github-client-secret-file`, `--google-client-id` or `--google-client-secret-file`, or their `ZEABUR_IDENTITY_*` variables. If one is still set, the server does not start, and the log names the option and what replaces it.

To upgrade with GitHub or Google sign-in set up (the upgrade notes in "Upgrade and roll back Zeabur Identity" have the commands):

1. Save the current CRDs with the old `zeabur-identityctl crds`. A rollback needs them.
2. Apply this version's CRDs.
3. Copy each client secret into the Secret `zeabur-identity-upstream`, under the key `github` or `google`.
4. Create an `UpstreamProvider` named `github` (`type: GitHub`) or `google` (`type: OpenID`, `issuer: https://accounts.google.com`, `displayName: Google`). With these names, the callback URLs registered at GitHub and Google stay the same.
5. Regenerate the manifests with `zeabur-identityctl manifests` without the four removed options, and apply them.

When it starts, Zeabur Identity turns each linked GitHub or Google account into a `Credential` of `type: Upstream` with `provider: github` or `provider: google`. Names, owners and labels stay, so linked accounts sign in as before. A `Credential` you create for a linked account now needs `type: Upstream` and `provider`.

This change can't be undone in place: the previous version can't read `type: Upstream`, and neither version's CRD lets a credential change back. To roll back, restore the pre-upgrade backup, or, with Zeabur Identity stopped, export the `Upstream` credentials with their old type, delete them, apply the saved CRDs and create them again. Accounts linked through providers other than `github` and `google` are lost in a rollback.

### Features

#### `zeabur-identityctl client create --output json` prints the client ID, the secret and the manifest as one JSON object

A script can read the new client's secret and its `OAuthClient` from stdout in one step. A confidential client's secret is in `secret`, and the command prints nothing on stderr in this mode. A public client has no `secret` field. Without `--output json`, the command prints the `OAuthClient` as before.

#### Programs that write Zeabur Identity's objects can use the zeabur-identity-api crate

The crate holds the `identity.zeabur.com` custom resources, the API group, the labels and annotations, the admin group and `token_hash`, the stored form of invitation tokens and client secrets. Depend on it with Cargo at the tag of the release you install: `zeabur-identity-api = { git = "https://github.com/zeabur-oss/identity", tag = "vX.Y.Z" }`. Its README says which objects another program may create, change or only delete.

### Fixes

#### Sign-in buttons show each provider by its display name

The sign-in and setup pages show a **Continue with** button for each `UpstreamProvider`, under the passkey option, in the order of the provider names. A provider that is neither GitHub nor Google has a sign-in icon instead of the passkey icon. A long display name is shortened with an ellipsis and no longer makes the page wider than the screen. The same applies to the link buttons on the account page.

#### The account page no longer uses a per-session CSRF token

Changes on `/account` are refused unless the request is same-origin (`Sec-Fetch-Site: same-origin`, or an `Origin` equal to the issuer when the header is missing) and has a JSON body. A request with neither header, with `Sec-Fetch-Site: cross-site` or `same-site`, or without a JSON content type is refused as before. The `csrf` field is no longer sent or read, and the `csrf` problem type is gone.

#### Upstream sign-in refuses a return from the provider whose `iss` names another issuer

When GitHub or Google sends the browser back with an `iss` parameter, Zeabur Identity compares it with the issuer it sent the user to. If the value differs, is empty or appears twice, the sign-in or account linking ends with an error before the code is used. The audit log records `issuer_mismatch`. If `iss` is missing, sign-in and account linking work as before. A sign-in that was in progress during the upgrade ends with an error. Start it again.

#### One guide for every upstream sign-in

"Add an upstream sign-in" replaces the GitHub and Google pages. It covers GitHub, Google and any OpenID provider such as Keycloak, providers behind a private CA, changing and removing a provider, and linking an account for a user. The old addresses lead to the new page.

## 0.1.2 (2026-11-04)

### Changed

- The server image's version tag has no `v`, as with every zeabur-oss image and chart. Pull `ghcr.io/zeabur-oss/identity:0.1.2`, not `:v0.1.2`. The 0.1.1 image is also tagged `0.1.1`, and its `v0.1.1` tag stays on the same digest.
- The release file `image-digests.txt` is now `digests.txt`. Pin a deployment to its `index` line, as before. It also lists the `linux/amd64` and `linux/arm64` images ([release files](https://oss.zeabur.com/docs/identity/reference/releases/)).
- Release notes are this changelog section and a link to the documentation. The image digests are in the signed `digests.txt`.
- Zeabur Identity asks for 24Mi of memory instead of 32Mi. It used about 6Mi in a cluster with 35 pods. The limit stays at 128Mi.
- On the account page, removing a passkey, removing a linked account and renaming a passkey open a dialog instead of expanding the row. Escape or **Cancel** closes it, and focus goes back to the button that opened it.
- The sign-in pages' styles and scripts are stored and sent brotli-compressed, so a browser far away loads them in fewer round trips. A browser without brotli gets a copy decoded once.
- The sign-in pages, the docs and `zeabur-identityctl` output are reworded in English, Traditional Chinese and Simplified Chinese. Nothing they say has changed.

![The account page asks before removing a linked account](https://github.com/zeabur-oss/identity/raw/v0.1.2/docs/images/changelog/0.1.2-remove-linked-account.png)

### Added

- Each release has `resources.json`, the total memory request of the default install (`{"requestMemoryMiB": 24}`), covered by the signed `SHA256SUMS`. An installer can read it to check a server has room before it downloads anything else. `zeabur-identityctl resources` prints the same.

### Fixed

- A passkey sign-in no longer ends on "This sign-in expired" when autofill and the **Sign in with a passkey** button both answered. Only the first answer is sent.
- Images are pushed by digest, so a release leaves no `candidate-*` tags in GHCR.

## 0.1.2-beta.1 (2026-11-03)

### Fixes

- Images are pushed by digest with no `candidate-*` tags left in GHCR

#### The sign-in pages' styles and scripts are stored brotli-compressed only

A browser that accepts brotli gets them as they are stored, and others get a copy decoded once.

#### The release file `image-digests.txt` is now `digests.txt`

It has a line per image kind (`linux/amd64`, `linux/arm64`, `index`), as in every zeabur-oss release ([release files](docs/reference/releases.mdx)). The `index` line is unchanged.

#### Release notes are the changelog section and a link to the documentation

The digests are in the signed `digests.txt`.

#### Zeabur Identity asks for 24Mi of memory instead of 32Mi

Zeabur Identity used about 6Mi in a cluster with 35 pods, so its request drops to 24Mi. The limit stays at 128Mi.

#### The server image's version tag drops the `v`

As every zeabur-oss image and chart does: `ghcr.io/zeabur-oss/identity:0.1.2`, not `:v0.1.2`. The 0.1.1 image is also tagged `0.1.1`; its `v0.1.1` tag stays and names the same digest.

## 0.1.2-beta.0 (2026-11-01)

### Fixes

- Images are pushed by digest with no `candidate-*` tags left in GHCR

#### The sign-in pages' styles and scripts are stored brotli-compressed only

A browser that accepts brotli gets them as they are stored, and others get a copy decoded once.

#### The release file `image-digests.txt` is now `digests.txt`

It has a line per image kind (`linux/amd64`, `linux/arm64`, `index`), as in every zeabur-oss release ([release files](docs/reference/releases.mdx)). The `index` line is unchanged.

#### Release notes are the changelog section and a link to the documentation

The digests are in the signed `digests.txt`.

#### The server image's version tag drops the `v`

As every zeabur-oss image and chart does: `ghcr.io/zeabur-oss/identity:0.1.2`, not `:v0.1.2`. The 0.1.1 image is also tagged `0.1.1`; its `v0.1.1` tag stays and names the same digest.

## 0.1.1 (2026-10-28)

First published alpha, for evaluating passkey-based access to self-managed Kubernetes clusters. Use a disposable cluster and keep an independent cluster-admin kubeconfig.

### Added

- Passkey enrollment and sign-in, with optional linked GitHub and Google accounts for everyday access.
- Kubernetes-backed users, credentials, invitations and grants; no separate database.
- Static Linux amd64 and arm64 CLI archives and a multi-platform server image, with signed checksums, image signatures, CycloneDX SBOMs and source/build provenance.
- Admin accounts. A `User` with `accountType: Admin` signs in with a passkey only, and its tokens carry `zeabur:admins`, bound to `cluster-admin` by the ClusterRoleBinding `zeabur-identity-cluster-admins`. `zeabur-identityctl setup-link` creates the first user as an admin account; `zeabur-identityctl invite --admin` and `zeabur-identityctl account-type <name> <admin|regular>` make or change others.
- Sessions follow NIST SP 800-63B-4: regular accounts' tokens last 10 minutes, admin accounts' 5 minutes; sessions end after 1 hour idle (15 minutes for admins with several teams or AAL3) and 12 hours after sign-in. Server options: `--refresh-idle`, `--refresh-absolute`, `--admin-token-lifetime`, `--admin-refresh-idle`.
- The ConfigMap `zeabur-identity-settings` holds install-wide settings: `teams` (`single` or `multiple`) and `admin-aal3`, which limits admin accounts to device-bound passkeys.
- Internal discovery uses cert-manager. `zeabur-identityctl kube-config` has cert-manager issue a root CA (10 years) and the internal listener's certificate (90 days, renewed automatically) in Zeabur Identity's namespace. The printed configuration changes only if the root CA or the ClusterIP changes. Without cert-manager, use `--discovery public`. The root CA's private key lives in Secret `zeabur-identity-internal-ca`: anyone who can read Secrets in Zeabur Identity's namespace can issue a certificate for the internal address.
- The account page links and unlinks GitHub or Google accounts. Both need a passkey confirmation from the last five minutes. The provider's callback links the account only to the session that started it. An account already linked to a user is refused, admin accounts cannot link, and the last way to sign in cannot be unlinked. The `User` gets `AccountLinked` or `AccountUnlinked` events.
- The setup page explains a disabled account, an expired confirmation and an already registered passkey.
- `zeabur-identityctl invite` refuses a user who already has a passkey or a linked account, as `setup-link` does. `invite --reset` deletes them, the user's sessions and pending invitations first.
- Setup links and invitations stay valid for 7 days at most (`--valid-for`).
- Issuing and redeeming a setup link or invitation each record a core `Event` on the `User` (`SetupLinkIssued`, `InvitationIssued`, `SetupLinkRedeemed`, `InvitationRedeemed`). If `zeabur-identityctl` cannot record the `Event`, it does not print the link.
- A disabled user (`spec.disabled: true`) cannot redeem a setup link or an invitation.
- A new passkey without a name shows on the account page as "Passkey added" with its creation date.

### Installation and platform scope

Follow [Get started](https://github.com/zeabur-oss/identity/blob/main/docs/get-started/quickstart.mdx) for installation and signature verification. Pin the image by the digest in the release's `image-digests.txt` asset. Signatures and build provenance name the shared release workflow of [zeabur-oss/.github](https://github.com/zeabur-oss/.github), which this repository's release workflow calls, not a workflow of zeabur-oss/identity.

| Surface | Scope | |---|---| | CLI archives and server images | Linux amd64 and arm64 | | Installation guide | Ubuntu 24.04 or later; k3s v1.36.5+k3s1 | | Automated cluster integration and E2E | k3s v1.36.5-k3s1 | | `kube-config --distro` | `k3s` on K3s/RKE2, `generic` elsewhere | | macOS, Windows and other CLI targets | No prebuilt archives; source builds are outside the release artifact matrix |

CI coverage does not establish successful installation of these release artifacts. Before making the draft public, maintainers must record clean-install, browser sign-in, permission, expiry and account-recovery results using the [release installation checklist](https://github.com/zeabur-oss/identity/blob/main/docs/internal/release-check.md) in [issue #43](https://github.com/zeabur-oss/identity/issues/43).

### Known limitations and security boundaries

- Alpha releases can break configuration and resource schemas. There are no migration, upgrade or rollback guarantees for the `v1alpha1` Kubernetes resources.
- No browser SSO sessions, RP-Initiated Logout or Back-Channel Logout. Each authorization request requires sign-in.
- DPoP is not implemented; kube-apiserver accepts bearer tokens. Zeabur Identity is not OpenID Foundation certified, and the certification suite has not been run.
- Disabling a user, resetting passkeys or revoking a grant prevents session renewal; an already issued access token remains usable until expiry, up to ten minutes with default settings.
- Keep SSH/console access, an independent cluster-admin credential and tested backups. See [operations](https://github.com/zeabur-oss/identity/blob/main/docs/operations/emergency-access.mdx).
- Only the latest published alpha is eligible for security fixes; older alphas receive no backports. See the [security policy](https://github.com/zeabur-oss/identity/blob/main/SECURITY.md).

## 0.1.0 (2026-10-28)

Withdrawn: the tag `v0.1.0` exists, but its release workflow failed and nothing was published (no GitHub release, image or signatures). Its changes are released as 0.1.1.
