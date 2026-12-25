---
default: minor
---

# Helm upgrades update the CRDs

`helm upgrade` now updates the CRDs of Zeabur Identity before it changes any other resource, so you no longer apply them by hand. `helm rollback` keeps the newer CRDs. To keep updating them yourself, set `crds.upgrade` to `false` (`identity.crds.upgrade` in the Zeabur OSS chart).
