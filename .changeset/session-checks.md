---
default: patch
---

# Everyone signs in again once after this update

Sessions from earlier versions end with this update. Everyone signs in again once, in each app, on the account page, and for `kubectl`.

A session now also ends in these cases:

- An app sends a refresh token it already used, however long ago.
- You remove the grant type (`grantTypes`) that the session started with, or you delete the client and create it again under the same name. The session ends at its next token refresh.
- You set a stricter sign-in rule for administrators (`admin-sign-in`), and it no longer allows the method an administrator used. An open account page then asks them to sign in again.
