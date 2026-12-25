---
default: patch
---

# A reset works only for a user who exists

`setup-link --reset` and `invite --reset` stop when no user has the name you give, and nothing changes in the cluster. To create a user, run the command without `--reset`. `setup-link` creates an administrator.
