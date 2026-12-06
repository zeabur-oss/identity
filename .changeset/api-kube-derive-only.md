---
default: patch
---

# zeabur-identity-api no longer pulls in kube's client and runtime

The crate depends on `kube` with the `derive` feature only. A program that uses it for the custom resource types no longer gets `kube-client`, `kube-runtime` and their dependencies.
