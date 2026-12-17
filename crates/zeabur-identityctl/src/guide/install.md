# Install Zeabur Identity

Needs a kubeconfig with cluster-admin rights and an HTTPS issuer URL that people's browsers reach.
Show the person each object before you run `kubectl apply`.

1. Set the issuer. Use the person's own URL.

```sh
export ZEABUR_IDENTITY_ISSUER=https://login.example.com
```

2. Check that the server has room. This prints the memory the default install requests.

```sh
zeabur-identityctl resources
```

3. Install the custom resource definitions, then everything else. `--serve-arg=--invitations` lets
   people redeem the links that `invite` prints. `--image` is the container image of the release,
   preferably by digest.

```sh
zeabur-identityctl crds | kubectl apply --server-side -f -
zeabur-identityctl manifests --image "$ZEABUR_IDENTITY_IMAGE" --serve-arg=--invitations | kubectl apply --server-side -f -
```

`manifests` forgets earlier options. When you run it again, repeat every option of the first run.
`rbac` prints only the namespace, service account, roles and the empty key Secret.

```sh
zeabur-identityctl rbac
```

4. Configure kube-apiserver to accept Zeabur Identity's tokens. `--distro` is `k3s` (K3s and
   RKE2) or `generic`. The internal discovery mode needs cert-manager; without it, add
   `--discovery public`. stdout is the `AuthenticationConfiguration`; stderr says how to install
   it. Merge it into an existing configuration; never overwrite one.

```sh
zeabur-identityctl kube-config --distro k3s > authn.yaml
zeabur-identityctl kube-config --distro generic --discovery public > authn.yaml
```

kube-apiserver restarts once on K3s and RKE2. Keep an access path that does not use Zeabur Identity
(an admin kubeconfig with client certificates, and SSH to every control plane node).

5. Create the first admin: topic `setup-link`. Register `kubectl` as a client: topic `client`.
