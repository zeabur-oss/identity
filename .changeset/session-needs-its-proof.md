---
default: minor
---

# Removing a sign-in method ends its sessions at once

A session now depends on the passkey, linked account or password that signed it in. When that is removed or changed, the session is over with that same step, and its refresh token no longer works. This also holds if you delete the `Credential` with `kubectl`. Access tokens that are already out keep working until they expire, at most 10 minutes later.

- After you remove your password, a session that signed in with it ends too, also the one you removed it from.
- New recovery codes are always shown once they are stored.
- If some of your other sessions can't be ended after a password change, the account page says so.
