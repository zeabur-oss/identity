# Invite a user

`invite` creates the `User` if it does not exist and prints a one-time enrollment link. The server
must run with `--invitations` (see topic `install`).

The link is for the person to open on their own device. Hand it to the invited person through a
channel the admin trusts. Never open it yourself. Never paste it anywhere except to the person
who asked. Whoever holds it can become that user until it is used or expires.

```sh
zeabur-identityctl invite --username alice --display-name "Alice Chen" --group dev
zeabur-identityctl invite --username alice --valid-for 1d
```

- `--username` is a lowercase DNS subdomain of at most 63 characters. Kubernetes sees
  `zeabur:<username>`.
- `--group` is repeatable. `--group`, `--display-name` and `--admin` apply only to a new user.
  Inviting an existing user changes none of them; use `account-type` or edit the `User`.
- `--admin` makes a new user an admin account: passkey sign-in only, and its tokens carry
  `zeabur:admins`.
- `--valid-for` is at most `7d`, the default.
- A user who already has a passkey, a password or a linked account gets no link. `--reset` deletes
  those credentials and sessions first. Use it only to recover an account and only when the person
  asks.

```sh
zeabur-identityctl invite --username alice --reset
```

Change an account type. It applies at the user's next sign-in or refresh.

```sh
zeabur-identityctl account-type alice admin
zeabur-identityctl account-type alice regular
```

Check who used a link. Events are `InvitationIssued` and `InvitationRedeemed`.

```sh
kubectl -n zeabur-identity get events --field-selector involvedObject.name=alice
```
