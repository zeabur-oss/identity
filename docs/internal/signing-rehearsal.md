# Signing keys and algorithms: inventory, rehearsal and recovery

This page lists what Zeabur Identity signs and who verifies it. It also records a rehearsal of
key and algorithm changes against kube-apiserver and one OIDC client, and the recovery path.

Classes: **configured** is Zeabur Identity's own code or defaults. **Upstream-controlled** is the
behaviour of a dependency or peer, read from its source at the cited tag. **Observed** is what the
rehearsal saw. Code links point to commit
[`41145ac`](https://github.com/zeabur-oss/identity/tree/41145ac3266f3feafabc3ab09bd08caf69177068).

## Inventory

### Tokens Zeabur Identity signs

Zeabur Identity signs two kinds of JWT. Refresh tokens, authorization codes, PAR request URIs,
device codes and cookies are not JWTs. There is no logout token.

| | Access token | ID token |
|---|---|---|
| Format | JWS compact, header `alg`, `kid`, `typ` ([jws.rs]) | the same |
| `typ` | `at+jwt` ([tokens.rs#L110-L137]) | `JWT` ([tokens.rs#L147-L185]) |
| Algorithm | always ES256 ([tokens.rs#L136]) | the client's `idTokenSigningAlg`: ES256 (default) or RS256 ([tokens.rs#L180], [directory.rs#L308]) |
| `iss` | `--issuer`, an https origin | the same |
| `aud` | one value: the RFC 8707 `resource`, else the client's only audience, else the client ID ([authorize.rs#L141-L160]) | the client ID |
| Lifetime | 10 min, 5 min for admins; 1 min to 1 h allowed ([cli.rs#L92-L115]) | the same as the access token |
| Verified by | kube-apiserver; Zeabur Identity's UserInfo endpoint ([userinfo.rs#L96-L110]) | the OIDC client ([`OAuthClient`]) |

All values are configured.

### Signing keys

| Item | Value | Class |
|---|---|---|
| Algorithms | the closed enum `Algorithm { Es256, Rs256 }` ([client.rs#L43-L77]). It sets the key rings, the JWK set, the discovery list, the stored keyset and the `OAuthClient` CRD | configured |
| Keys | P-256 ECDSA and RSA-3072 from aws-lc-rs ([signing.rs#L86-L97]); one ring per algorithm, both always published | configured |
| `kid` | RFC 7638 thumbprint; each JWK has `use: sig` and `alg` ([jwk.rs#L70-L95]) | configured |
| Storage | Secret `zeabur-identity-signing-keys`, key `keyset.json`, compare-and-swap on `resourceVersion` ([keys.rs], [store.rs#L27-L52]) | configured |
| Schedule | rotate every 7 days, publish 24 h before signing, keep 24 h after ([rotation.rs#L72-L76]) | configured, no flag |
| JWK set and discovery | `Cache-Control: public, max-age=300`; the server refuses to start unless `max-age` is shorter than the publish-ahead time ([config.rs#L76-L81]) | configured |
| Reconcile | every minute; other replicas load the Secret on their tick ([serve.rs#L56]) | configured |
| Unknown algorithm in storage | the keyset decoder refuses the whole keyset ([store.rs#L104-L131]). An older binary cannot load a keyset that holds an algorithm it does not know | configured |

### Trust relationships

| Relationship | Algorithms accepted | Key cache | Class |
|---|---|---|---|
| kube-apiserver 1.34 to 1.37 verifies access tokens | RS, ES and PS 256/384/512 when the authentication configuration is a file ([authentication.go#L524-L527], [oidc.go#L247-L257]). It ignores the discovery algorithm list | go-oidc v2.5.0: on an unknown `kid` it fetches the set only when the cached copy's `Cache-Control` lifetime ends within 30 s ([go-oidc v2 jwks.go#L104-L142]) | upstream-controlled |
| kube-apiserver 1.38 (rc.0 only) | adds `ML-DSA-44/65/87` ([oidc.go v1.38.0-rc.0#L262-L275]) | go-oidc v3: fetches the set on any unknown `kid` | upstream-controlled |
| OIDC clients verify ID tokens | per client. go-oidc, openidconnect-rs and oauth2-proxy allow only RS256 when set up without discovery ([go-oidc v3 verify.go#L84-L89], [openidconnect-rs verification#L141-L150], [oauth2-proxy provider_verifier.go#L129-L197]) | go-oidc v3: fetches on any unknown `kid` ([go-oidc v3 jwks.go#L155-L189]) | upstream-controlled |
| Zeabur | a confidential OAuth client; it verifies no token itself and reads the user from kube-apiserver ([zeabur-auth client.rs]) | none | configured (Zeabur) |
| Upstream OIDC provider → Zeabur Identity | RS256 (2048 to 8192 bits) and ES256 only; other key types are skipped ([provider.rs#L636], [verify.rs#L158-L199]) | 1 h; on an unknown `kid` fetched again at most once a minute ([provider.rs#L707-L742]) | configured |
| Passkeys → Zeabur Identity | webauthn-rs 0.6.2 defaults: ES256, ES384, RS256 ([webauthn-rs-proto cose.rs#L45-L56]) | none | upstream-controlled |

### Open questions from the issue

**ML-DSA identifiers.** RFC 9964 defines the JWS `alg` values `ML-DSA-44`, `ML-DSA-65` and
`ML-DSA-87`, and the JWK key type `AKP` with members `alg` (required), `pub` and, for private
keys, `priv` as a 32-byte seed ([RFC 9964 §3-§5]). The thumbprint members are `alg`, `kty` and
`pub` (§6). An ML-DSA-65 signature is 3309 bytes, about 4.4 kB in base64url. Who accepts them:

- kube-apiserver 1.34 to 1.37: no. They use go-jose v2.6.3, which fails to decode a JWK with an
  unknown `kty` ([go-jose v2 jwk.go#L191-L233]). go-oidc v2 then refuses the whole set ([go-oidc
  v2 jwks.go#L209-L217]) and keeps its old copy. One `AKP` key in the JWK set would stop these
  versions from learning any new key (not observed).
- kube-apiserver 1.38: yes, from `v1.38.0-rc.0` on, built with Go 1.27
  ([kubernetes/kubernetes#141838]).
- go-oidc v3.22.0 and go-jose v4.1.8 or later: only in a Go 1.27 build. oauth2-proxy v7.15.6 is
  built with an older Go and cannot verify ML-DSA.
- openidconnect-rs 4.1.0, webauthn-rs 0.6.2 and Zeabur Identity's own verifier: no.
- aws-lc-rs 1.19.0, which Zeabur Identity already uses, signs and verifies ML-DSA.

So Zeabur Identity must not publish an `AKP` key while any supported kube-apiserver is older than
1.38.

**RS256 in discovery.** No client depends on RS256 being listed. A client set up without
discovery allows only RS256, and an `OAuthClient` for it needs `idTokenSigningAlg: RS256`
(observed with oauth2-proxy below). Zeabur Identity keeps RS256 in the discovery list because
[OIDC Discovery §3] requires it.

## Rehearsal

`scripts/signing-rehearsal.sh` runs it: k3s with the CI's version, Zeabur Identity, kube-apiserver
configured with `zeabur-identityctl kube-config --discovery internal`, and oauth2-proxy v7.15.6 as
the OIDC client, reading the JWK set from the same internal listener. The scenario is the test
`signing_rehearsal` in `crates/zeabur-identity-e2e/tests/e2e.rs`; the test takes about 13 minutes
and is not part of CI.

The schedule cannot be shortened by a flag, so the rehearsal edits the signing-key Secret, as an
operator who restores a backup would: it adds keys with a near `activates_at`, moves
`activates_at`, and removes keys. The server loads the Secret within a minute.

Results, k3s `v1.37.3-k3s1`, 2026-12-06:

| Step | kube-apiserver (access tokens, ES256) | oauth2-proxy (ID tokens) |
|---|---|---|
| Baseline | accepts | accepts RS256; it was set up without discovery, so it allows only RS256 |
| Another issuer, another audience, a key not in the JWK set | rejects | rejects |
| An ID token (no `client_id` claim) | rejects | |
| RS256 under an ES256 `kid`; `alg: none` | rejects | |
| ES256 ID token | | rejects |
| New keys published 7 minutes before they sign | accepts the first token of the new key at once | the same |
| Overlap: tokens of the old keys | accepts | accepts |
| Rollback: old keys sign again, new keys stay published | accepts at once, old and new | the same |
| Stale cache: a key that signs at once | **rejects for 232 to 234 s** (two runs), then accepts | accepts at once |
| Retirement: keys removed from the JWK set | still accepts them from its copy | accepts them until a token with an unknown `kid` makes it fetch the set, then rejects |
| `idTokenSigningAlg` changed to ES256 before the client allows it | | rejects; accepts again after the change is undone |
| Client allows RS256 and ES256, then ES256, then ES256 only | | accepts both during the change; rejects RS256 at the end |

The stale window matches go-oidc v2: kube-apiserver fetches again only when its copy, kept for
`max-age` (300 s), ends within 30 s. So kube-apiserver had fetched the set about 40 s before the change.
Publishing a key at least `max-age` before it signs removes the window, as the schedule does.

## Recovery

Rotation needs no operator. These steps are for a change made by hand or by a restore.

**kube-apiserver refuses every token after a restore or a hand edit** (`Unauthorized`, and the
kube-apiserver log shows `failed to verify id token signature`). A key signs that kube-apiserver
has not fetched. Wait at most the JWK set's `max-age` (5 min); kube-apiserver then fetches the set
on the next token. To avoid the gap, restore the old keys with `activates_at` in the past and add
any new key with `activates_at` at least 7 minutes ahead: the JWK set's `max-age`, plus up to a
minute until every replica loads the Secret, plus a margin. The rehearsal uses 7 minutes.

**Roll back a new key.** Set the old key's `activates_at` to now, so it is again the newest
active key, and keep the new key in the keyset. Verifiers still hold the old key, so nothing
waits. Keep the new key until the tokens it signed have expired (1 h at most).

**Retire a key at once** (for example a leaked key). Remove it from the keyset. A verifier keeps
trusting a key it holds: kube-apiserver 1.34 to 1.37 until its copy expires (5 min) and a token
with an unknown `kid` arrives; go-oidc v3 clients until they meet an unknown `kid`. Wait until the
key is gone from the JWK set of every replica (they load the Secret within a minute). Then restart
kube-apiserver (k3s: the server node) and the clients to drop their copies at once.

**Change a client's ID-token algorithm.** First let the client accept both algorithms, then set
`idTokenSigningAlg`, then remove the old algorithm from the client. In the other order sign-in
fails until `idTokenSigningAlg` is set back. Tokens issued in between stay unusable; the user
signs in again.

**Downgrade after a new algorithm was stored.** An older Zeabur Identity cannot read the keyset
and does not overwrite it. Remove the keys of the new algorithm from `keyset.json` first, then
downgrade.

[jws.rs]: https://github.com/zeabur-oss/identity/blob/41145ac3266f3feafabc3ab09bd08caf69177068/crates/zeabur-identity-keys/src/jws.rs#L8-L39
[tokens.rs#L110-L137]: https://github.com/zeabur-oss/identity/blob/41145ac3266f3feafabc3ab09bd08caf69177068/crates/zeabur-identity-oauth/src/tokens.rs#L110-L137
[tokens.rs#L136]: https://github.com/zeabur-oss/identity/blob/41145ac3266f3feafabc3ab09bd08caf69177068/crates/zeabur-identity-oauth/src/tokens.rs#L136
[tokens.rs#L147-L185]: https://github.com/zeabur-oss/identity/blob/41145ac3266f3feafabc3ab09bd08caf69177068/crates/zeabur-identity-oauth/src/tokens.rs#L147-L185
[tokens.rs#L180]: https://github.com/zeabur-oss/identity/blob/41145ac3266f3feafabc3ab09bd08caf69177068/crates/zeabur-identity-oauth/src/tokens.rs#L180
[directory.rs#L308]: https://github.com/zeabur-oss/identity/blob/41145ac3266f3feafabc3ab09bd08caf69177068/crates/zeabur-identity-k8s/src/directory.rs#L308
[authorize.rs#L141-L160]: https://github.com/zeabur-oss/identity/blob/41145ac3266f3feafabc3ab09bd08caf69177068/crates/zeabur-identity-oauth/src/authorize.rs#L141-L160
[cli.rs#L92-L115]: https://github.com/zeabur-oss/identity/blob/41145ac3266f3feafabc3ab09bd08caf69177068/crates/zeabur-identity/src/cli.rs#L92-L115
[userinfo.rs#L96-L110]: https://github.com/zeabur-oss/identity/blob/41145ac3266f3feafabc3ab09bd08caf69177068/crates/zeabur-identity-oauth/src/userinfo.rs#L96-L110
[`OAuthClient`]: https://github.com/zeabur-oss/identity/blob/41145ac3266f3feafabc3ab09bd08caf69177068/crates/zeabur-identity-api/src/client.rs#L190-L192
[client.rs#L43-L77]: https://github.com/zeabur-oss/identity/blob/41145ac3266f3feafabc3ab09bd08caf69177068/crates/zeabur-identity-api/src/client.rs#L43-L77
[signing.rs#L86-L97]: https://github.com/zeabur-oss/identity/blob/41145ac3266f3feafabc3ab09bd08caf69177068/crates/zeabur-identity-keys/src/signing.rs#L86-L97
[jwk.rs#L70-L95]: https://github.com/zeabur-oss/identity/blob/41145ac3266f3feafabc3ab09bd08caf69177068/crates/zeabur-identity-keys/src/jwk.rs#L70-L95
[keys.rs]: https://github.com/zeabur-oss/identity/blob/41145ac3266f3feafabc3ab09bd08caf69177068/crates/zeabur-identity-k8s/src/keys.rs#L1-L29
[store.rs#L27-L52]: https://github.com/zeabur-oss/identity/blob/41145ac3266f3feafabc3ab09bd08caf69177068/crates/zeabur-identity-keys/src/store.rs#L27-L52
[store.rs#L104-L131]: https://github.com/zeabur-oss/identity/blob/41145ac3266f3feafabc3ab09bd08caf69177068/crates/zeabur-identity-keys/src/store.rs#L104-L131
[rotation.rs#L72-L76]: https://github.com/zeabur-oss/identity/blob/41145ac3266f3feafabc3ab09bd08caf69177068/crates/zeabur-identity-keys/src/rotation.rs#L72-L76
[config.rs#L76-L81]: https://github.com/zeabur-oss/identity/blob/41145ac3266f3feafabc3ab09bd08caf69177068/crates/zeabur-identity/src/config.rs#L76-L81
[serve.rs#L56]: https://github.com/zeabur-oss/identity/blob/41145ac3266f3feafabc3ab09bd08caf69177068/crates/zeabur-identity/src/serve.rs#L56
[provider.rs#L636]: https://github.com/zeabur-oss/identity/blob/41145ac3266f3feafabc3ab09bd08caf69177068/crates/zeabur-identity-signin/src/upstream/provider.rs#L636
[provider.rs#L707-L742]: https://github.com/zeabur-oss/identity/blob/41145ac3266f3feafabc3ab09bd08caf69177068/crates/zeabur-identity-signin/src/upstream/provider.rs#L707-L742
[verify.rs#L158-L199]: https://github.com/zeabur-oss/identity/blob/41145ac3266f3feafabc3ab09bd08caf69177068/crates/zeabur-identity-keys/src/verify.rs#L158-L199
[authentication.go#L524-L527]: https://github.com/kubernetes/kubernetes/blob/v1.37.3/pkg/kubeapiserver/options/authentication.go#L524-L527
[oidc.go#L247-L257]: https://github.com/kubernetes/kubernetes/blob/v1.37.3/staging/src/k8s.io/apiserver/plugin/pkg/authenticator/token/oidc/oidc.go#L247-L257
[oidc.go v1.38.0-rc.0#L262-L275]: https://github.com/kubernetes/kubernetes/blob/v1.38.0-rc.0/staging/src/k8s.io/apiserver/plugin/pkg/authenticator/token/oidc/oidc.go#L262-L275
[go-oidc v2 jwks.go#L104-L142]: https://github.com/coreos/go-oidc/blob/v2.5.0/jwks.go#L104-L142
[go-oidc v2 jwks.go#L209-L217]: https://github.com/coreos/go-oidc/blob/v2.5.0/jwks.go#L209-L217
[go-oidc v3 verify.go#L84-L89]: https://github.com/coreos/go-oidc/blob/v3.21.0/oidc/verify.go#L84-L89
[go-oidc v3 jwks.go#L155-L189]: https://github.com/coreos/go-oidc/blob/v3.21.0/oidc/jwks.go#L155-L189
[openidconnect-rs verification#L141-L150]: https://github.com/ramosbugs/openidconnect-rs/blob/4.1.0/src/verification/mod.rs#L141-L150
[oauth2-proxy provider_verifier.go#L129-L197]: https://github.com/oauth2-proxy/oauth2-proxy/blob/v7.15.6/pkg/providers/oidc/provider_verifier.go#L129-L197
[zeabur-auth client.rs]: https://github.com/zeabur-oss/zeabur/blob/6c07b1f26aa735fb13f6ba65b79aa6791ad1fa42/crates/zeabur-auth/src/client.rs#L1-L26
[webauthn-rs-proto cose.rs#L45-L56]: https://docs.rs/webauthn-rs-proto/0.6.2/src/webauthn_rs_proto/cose.rs.html#45-56
[go-jose v2 jwk.go#L191-L233]: https://github.com/go-jose/go-jose/blob/v2.6.3/jwk.go#L191-L233
[RFC 9964 §3-§5]: https://www.rfc-editor.org/rfc/rfc9964.html#section-3
[kubernetes/kubernetes#141838]: https://github.com/kubernetes/kubernetes/issues/141838
[OIDC Discovery §3]: https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
