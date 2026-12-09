---
default: patch
---

# Access tokens carry the display name, and Kubernetes sees it

An access token now carries `name`, the user's display name, when the user has one. `zeabur-identityctl kube-config` maps it into the user's `extra` as `identity.zeabur.com/name`, so `kubectl auth whoami` and applications that ask the cluster who you are can show it. A user without a display name gets no `name` and no key.

Run `zeabur-identityctl kube-config` again and install its output to add the mapping to an existing cluster. Until then, applications show the user name.
