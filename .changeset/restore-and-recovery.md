---
default: patch
---

# Identity checks restored keys before starting

Identity initializes empty key Secrets. If a Secret is missing or its data lacks the expected field, startup stops and names the Secret to check. Signing key updates preserve other fields and reload the stored keys after a write conflict.

Setup links and invitations are issued only for enabled users. After adding a passkey, you can open your account page to add a backup. Device approval announces when it loads the details and offers a retry if loading fails.

`zeabur-identityctl manifests` reports settings that conflict with the Deployment. The CLI reports output failures and treats HTTP 401 as a reason to check your kubeconfig. The chart keeps the public port in the issuer and uses the hostname in Ingress rules and TLS settings.
