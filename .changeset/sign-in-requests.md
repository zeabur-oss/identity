---
default: patch
---

# Sign in to two applications in separate tabs

Each sign-in returns to the application that started it, even when you use an outside provider or choose a passkey while the browser offers autofill. If the device approval page cannot load the request, you can try again without entering the code again.

The CLI reports invalid server settings before it prints manifests. Unusable client names, ports and requests too large for the browser are refused before you sign in.

Helm installs and upgrades keep sign-in traffic on the server pods. The setup Job follows the same placement rules as the server.
