---
default: minor
---

# Sign in on devices without a browser with the device authorization grant

Zeabur Identity now supports the OAuth 2.0 device authorization grant (RFC 8628), so `kubectl` with kubelogin `--grant-type=device-code` can sign in on a remote machine. kubelogin shows an address and a code. The user opens `/device` in any browser, enters the code, signs in with the same methods and admin rules as in the browser, checks the client, the audience and the code, and approves or denies.

A client uses the grant only when it is registered for it: `zeabur-identityctl client create ... --grant-type device_code`, which sets `spec.grantTypes` on the `OAuthClient`. Existing clients do not change. Discovery now lists `device_authorization_endpoint` and the `urn:ietf:params:oauth:grant-type:device_code` grant type.

A device code issues tokens once. Each address can try 10 wrong codes per 10 minutes. Pending device sign-ins are kept in memory, so a restart ends them, and the device must start again.
