---
default: patch
---

# A client's audiences are checked at every token refresh

When a session refreshes its token, Zeabur Identity checks that the client still has the audience the user signed in for. If you remove that audience, for example `kubernetes`, the session ends at its next refresh and the user signs in again. Access tokens that are already out keep working until they expire, at most 10 minutes later by default.

A client without audiences gets tokens for its own client ID. If you add its first audience, sessions from before that also end at their next refresh.
