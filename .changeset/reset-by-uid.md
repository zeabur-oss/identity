---
default: patch
---

# A reset removes the credentials of exactly one person

`setup-link --reset` and `invite --reset` remove the passkeys, password and linked accounts of the user you name. If an earlier user had the same name, that user's credentials stay until Kubernetes collects them.

The event on the user is now written before the link is stored. If a step fails, the command reports the error, and you can run it again.
