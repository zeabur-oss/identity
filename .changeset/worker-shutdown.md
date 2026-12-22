---
default: patch
---

# Bound shutdown and report unexpected worker exits

Identity stops accepting requests and exits for a Kubernetes restart if the directory, provider watch, signing key rotation or internal TLS service stops. Transient watch errors still retry. If a collector stops, Identity logs the failure and continues serving sign-ins. The next process lists expired objects again.

HTTP requests and background tasks share 20 seconds to finish within the Pod's 30-second grace period. The server logs any tasks still running at the deadline.
