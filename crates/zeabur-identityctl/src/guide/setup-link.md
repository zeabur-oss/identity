# Setup link

A setup link enrolls a passkey for the first admin, or recovers an account. It works once and
expires after 60 minutes by default, at most 7 days.

The link is for the person to open in their own browser, on the device that keeps the passkey.
Never open it yourself. Never paste it anywhere except to the person. Never put it in a log, a file
or a commit.

```sh
zeabur-identityctl setup-link --username admin
zeabur-identityctl setup-link --username admin --valid-for 2h
```

stdout is the link; stderr is a message. The user is created as an admin account if it does not
exist. `--issuer` defaults to `ZEABUR_IDENTITY_ISSUER`.

`--reset` first deletes the user's pending invitations, passkeys, linked accounts and sessions. Use
it only to recover an account, and only when the person asks. Do not use it to debug a Pod, an
Ingress or kube-apiserver.

```sh
zeabur-identityctl setup-link --username admin --reset
```

The command needs `create` on `events` in the Zeabur Identity namespace. When the event fails, no
link is printed.

After the person opens the link, check that the admin has a sign-in method. One `Credential` with
the user in the `USER` column is enough.

```sh
kubectl -n zeabur-identity get credentials
```
