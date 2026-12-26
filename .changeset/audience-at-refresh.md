---
default: patch
---

# Removing an audience from a client ends its sessions at the next token refresh

If you remove an audience from a client, for example `kubernetes`, sessions that use it end at their next token refresh and the users need to sign in again. Access tokens issued before that keep working until they expire, after 10 minutes at most by default.

Adding the first audience to a client that had none ends its earlier sessions in the same way.
