---
default: patch
---

# Shorter session limits take effect at the next refresh

If you shorten the session limit, sessions that have reached the new limit end at their next refresh. Apps stay signed in if token signing fails briefly, and a certificate that does not match its private key no longer replaces the one in use.
