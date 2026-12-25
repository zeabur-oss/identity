---
default: minor
---

# A password changes in one step

Changing a password, replacing the authenticator app and making new recovery codes are each stored completely or not at all. If the server can't store the change, the old password and codes keep working.

The Helm chart updates the CRDs for you. If you apply the manifests yourself, apply the new CRDs before the new Deployment, as the upgrade guide says. With the CRDs of v0.3, changing a password fails.
