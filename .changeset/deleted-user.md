---
default: patch
---

# Deleting a user ends their access at once, even when a finalizer keeps the `User`

A `User` with a finalizer stays in the cluster for a while after you delete it. Zeabur Identity now treats it as removed from the moment you delete it. The user can't sign in, use a setup or invitation link, or refresh a session. Tokens already issued still work until they expire.
