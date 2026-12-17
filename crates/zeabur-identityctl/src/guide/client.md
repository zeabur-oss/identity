# Register an OAuth client

Every application that signs in through Zeabur Identity is a client. `client create` checks the
input against the CRD rules and prints an `OAuthClient`. Show the person the object before you
apply it. A client with an existing name is replaced, so repeat every option each time.

```sh
zeabur-identityctl client create kubectl --type public --redirect-uri http://127.0.0.1:8000/ --audience kubernetes | kubectl apply -f -
```

- `--type public`: kubectl, desktop and browser-only apps. `--type confidential`: server-side
  apps such as Grafana or Argo CD.
- `--redirect-uri` is repeatable and exact. `https://` with a host and at least `/` as path, or
  `http://127.0.0.1/…` or `http://[::1]/…` (any port). It is required with `authorization_code`,
  the default grant type.
- `--grant-type device_code` signs in on another device (RFC 8628). Add
  `--grant-type authorization_code` as well to keep browser sign-in.
- `--audience` is repeatable. Use `kubernetes` for clients that call the Kubernetes API as the
  signed-in user.
- `--display-name`, `--home-url` (`https://` only) and `--id-token-signing-alg RS256` (for apps
  that cannot verify ES256) are optional.

```sh
zeabur-identityctl client create kubectl-remote --type public --grant-type device_code --audience kubernetes | kubectl apply -f -
```

A confidential client gets a generated secret. It is printed once and the cluster keeps only its
hash. Hand it to the application's configuration and to nobody else. Never echo it again, never
write it to a file you commit, never repeat it in a reply. A lost secret cannot be read back; run
`client create` again to replace it.

With `--output json`, stdout is one JSON object with `clientId`, `secret` (confidential clients
only) and `manifest` (the `OAuthClient`), and stderr stays empty. Read `secret`, give it to the
application, and drop it.

```sh
zeabur-identityctl client create grafana --type confidential --redirect-uri https://grafana.example.com/login/generic_oauth --output json
```
