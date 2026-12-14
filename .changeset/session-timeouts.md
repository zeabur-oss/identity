---
default: patch
---

# Configure session timeouts in Helm

Set `global.session.idle` and `global.session.absolute` to change how long clients can refresh tokens. Defaults remain 1 hour idle and 12 hours from sign-in. Longer sessions increase the risk from stolen credentials, including for administrators. Applications can still end sessions sooner.
