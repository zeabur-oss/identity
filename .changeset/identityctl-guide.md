---
default: patch
---

# zeabur-identityctl guide explains itself and reports errors as JSON

`zeabur-identityctl guide [topic]` prints the steps for installing, inviting users, setup links and clients from the binary itself. `--output json` is now global: an error is one JSON object on stderr with `kind`, `detail` and `next`. Exit codes are 2 for a failure or invalid command line, 3 when the cluster cannot be reached and 4 when a required value is missing. A failure used to exit 1. `client create --output manifest` is now `--output text`.
