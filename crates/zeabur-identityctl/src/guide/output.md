# Output and errors

Results go to stdout. Messages and progress go to stderr. `crds`, `rbac`, `manifests`, `resources`
and `client create` print JSON that `kubectl apply -f -` reads. `setup-link` and `invite` print a
one-time link on stdout; do not put it anywhere except to the person. `kube-config` prints the
`AuthenticationConfiguration` on stdout and install steps on stderr.

The command never prompts. A missing value is an error that names the flag.

## `--output json|text`

`--output` is global and defaults to `text`. In text mode an error is one line `error: <detail>`
on stderr. In JSON mode an error is one JSON object on stderr, and stdout stays empty:

```json
{"kind": "needs_input", "detail": "the following required arguments were not provided: --image <IMAGE>", "next": ["zeabur-identityctl guide install"]}
```

`kind` is one of:

- `failed`: the command ran and failed. Read `detail`.
- `invalid_command_line`: a flag or value is wrong. Read `detail`, fix the command line.
- `unreachable`: the cluster cannot be reached. Ask the person to check `kubectl cluster-info`.
- `cannot_check`: the kubeconfig cannot be read or names no usable context, or the cluster forbids
  a read. Ask the person to fix the kubeconfig or the rights.
- `needs_input`: a required value is missing. Ask the person for it. Do not guess one.

`next` lists commands to run next. It never holds a secret, a token or a one-time link.

```sh
zeabur-identityctl client create kubectl --type public --redirect-uri http://127.0.0.1:8000/ --output json
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | It worked. |
| 2 | It failed, or the command line is invalid. |
| 3 | The cluster cannot be reached, or the kubeconfig or the rights do not allow the check. |
| 4 | The person must decide: a required value is missing. |
