//! End-to-end tests of the authorization server through its HTTP router, with in-memory storage
//! and a controllable clock.

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, OnceLock};
    use std::time::Duration;

    use axum::Router;
    use axum::body::Body;
    use axum::http::{HeaderMap, Method, Request, StatusCode, header};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use http_body_util::BodyExt as _;
    use jsonwebtoken::jwk::JwkSet;
    use jsonwebtoken::{DecodingKey, Validation, decode, decode_header};
    use serde::de::DeserializeOwned;
    use serde::{Deserialize, Serialize};
    use serde_json::json;
    use tokio::sync::Barrier;
    use tower::ServiceExt as _;
    use tracing::instrument::WithSubscriber as _;
    use zeabur_identity_api::client::{ClientType, GrantType};
    use zeabur_identity_api::{ADMIN_GROUP, token_hash};
    use zeabur_identity_core::account::{AccountType, AdminSignIn, Settings, Teams};
    use zeabur_identity_core::clock::{Clock, UnixTime};
    use zeabur_identity_core::config::BaseUrl;
    use zeabur_identity_core::crypto::Sealer;
    use zeabur_identity_keys::Algorithm;
    use zeabur_identity_keys::manager::{KeyManager, Published};
    use zeabur_identity_keys::rotation::RotationPolicy;
    use zeabur_identity_keys::store::MemoryKeyStore;
    use zeabur_identity_oauth::authorize::Authentication;
    use zeabur_identity_oauth::device::NotPending;
    use zeabur_identity_oauth::device_flow::{self, Begin};
    use zeabur_identity_oauth::endpoints::{FLOW_COOKIE, complete_authorization, router};
    use zeabur_identity_oauth::{AuthorizationServer, Lifetimes, OneTimeIds};
    use zeabur_identity_store::{
        Client, CreateGrant, CredentialStore as _, Directory as _, Grant, GrantStore,
        MemoryCredentialStore, MemoryDirectory, MemoryGrantStore, NewGrant, NewPasskey, Rotation,
        StoreError, User, Verification,
    };
    use zeabur_identity_test_support::logging::{Capture, Record};

    const ISSUER: &str = "https://login.example.com";
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    const KUBECTL_REDIRECT: &str = "http://127.0.0.1:8000/callback";
    const WEB_SECRET: &str = "a-long-random-client-secret-for-tests-only";
    const START: u64 = 1_800_000_000;

    #[derive(Debug, Clone, Default)]
    struct TestClock(Arc<AtomicU64>);

    impl Clock for TestClock {
        fn now(&self) -> UnixTime {
            UnixTime::from_secs(self.0.load(Ordering::SeqCst))
        }
    }

    impl TestClock {
        fn advance(&self, secs: u64) {
            self.0.fetch_add(secs, Ordering::SeqCst);
        }
    }

    /// The passkey every test signs in with.
    const CREDENTIAL: &str = "c-1";

    struct TestGrantStore {
        credentials: MemoryCredentialStore,
        memory: MemoryGrantStore,
        create_gate: OnceLock<Barrier>,
        fail_revoke: AtomicBool,
    }

    impl TestGrantStore {
        async fn with_passkey() -> Self {
            let credentials = MemoryCredentialStore::default();
            let passkey = NewPasskey {
                name: CREDENTIAL.into(),
                user: "alice".into(),
                user_subject: "uid-alice".into(),
                credential_id: "YWJj".into(),
                record: "{}".into(),
                label: None,
                aaguid: None,
                backup_eligible: false,
                created_at: UnixTime::from_secs(START),
            };
            credentials.create(&passkey, false).await.unwrap();
            Self {
                memory: MemoryGrantStore::new(credentials.clone()),
                credentials,
                create_gate: OnceLock::new(),
                fail_revoke: AtomicBool::new(false),
            }
        }
    }

    fn passkey_version(h: &Harness) -> Option<String> {
        h.server.grants.credentials.credential_version(CREDENTIAL)
    }

    impl GrantStore for TestGrantStore {
        async fn create(
            &self,
            grant: &NewGrant,
            idle: UnixTime,
        ) -> Result<CreateGrant, StoreError> {
            if let Some(gate) = self.create_gate.get() {
                gate.wait().await;
                gate.wait().await;
            }
            self.memory.create(grant, idle).await
        }

        async fn get(&self, name: &str) -> Result<Option<Grant>, StoreError> {
            self.memory.get(name).await
        }

        async fn rotate(
            &self,
            name: &str,
            presented: &str,
            session: &str,
            next: &str,
            now: UnixTime,
            idle: UnixTime,
        ) -> Result<Rotation, StoreError> {
            self.memory
                .rotate(name, presented, session, next, now, idle)
                .await
        }

        async fn revoke(&self, name: &str) -> Result<(), StoreError> {
            if self.fail_revoke.load(Ordering::SeqCst) {
                Err(StoreError::backend("oauth-storage-secret-sentinel"))
            } else {
                self.memory.revoke(name).await
            }
        }

        async fn list(&self, user: &User) -> Result<Vec<Grant>, StoreError> {
            self.memory.list(user).await
        }

        async fn reauthenticate(
            &self,
            name: &str,
            current_hash: &str,
            verification: &Verification,
        ) -> Result<bool, StoreError> {
            self.memory
                .reauthenticate(name, current_hash, verification)
                .await
        }

        async fn renew_proof(
            &self,
            name: &str,
            current_hash: &str,
            proof: &Verification,
            version: &str,
        ) -> Result<bool, StoreError> {
            self.memory
                .renew_proof(name, current_hash, proof, version)
                .await
        }
    }

    type Server = AuthorizationServer<MemoryDirectory, TestGrantStore, TestClock>;

    struct Harness {
        server: Arc<Server>,
        app: Router,
        clock: TestClock,
        jwks: JwkSet,
        capture: Capture,
        keys_sender: tokio::sync::watch::Sender<Option<Arc<Published>>>,
    }

    async fn harness() -> Harness {
        harness_with(Lifetimes::DEFAULT).await
    }

    async fn harness_with(lifetimes: Lifetimes) -> Harness {
        let clock = TestClock::default();
        clock.0.store(START, Ordering::SeqCst);
        let manager = KeyManager::new(
            MemoryKeyStore::default(),
            clock.clone(),
            RotationPolicy::DEFAULT,
        );
        manager.reconcile().await.unwrap();
        let keys = manager.subscribe();
        let jwks: JwkSet =
            serde_json::from_slice(&keys.borrow().clone().unwrap().jwks(clock.now())).unwrap();
        let (keys_sender, keys) = tokio::sync::watch::channel(keys.borrow().clone());

        let directory = MemoryDirectory::default();
        directory.put_client(Client {
            uid: "uid-client".into(),
            grant_types: vec![GrantType::AuthorizationCode, GrantType::DeviceCode],
            id: "kubectl".into(),
            display_name: None,
            kind: ClientType::Public,
            redirect_uris: vec![KUBECTL_REDIRECT.into()],
            audiences: vec!["kubernetes".into()],
            secret_hash: None,
            id_token_alg: Algorithm::Es384,
            home_url: None,
        });
        directory.put_client(Client {
            uid: "uid-web".into(),
            grant_types: vec![GrantType::AuthorizationCode, GrantType::DeviceCode],
            id: "web".into(),
            display_name: Some("Web".into()),
            kind: ClientType::Confidential,
            redirect_uris: vec!["https://app.example.com/cb".into()],
            audiences: vec![],
            secret_hash: Some(token_hash(WEB_SECRET.as_bytes())),
            id_token_alg: Algorithm::Rs256,
            home_url: None,
        });
        for (name, disabled, account_type) in [
            ("alice", false, AccountType::Regular),
            ("bob", true, AccountType::Regular),
            ("carol", false, AccountType::Admin),
        ] {
            directory.put_user(User {
                name: name.into(),
                subject: format!("uid-{name}"),
                username: name.into(),
                display_name: Some(format!("{name} example")),
                groups: vec!["developers".into()],
                disabled,
                account_type,
            });
        }
        let server = Arc::new(AuthorizationServer {
            issuer: BaseUrl::parse("issuer", ISSUER).unwrap(),
            lifetimes,
            directory,
            grants: TestGrantStore::with_passkey().await,
            clock: clock.clone(),
            keys,
            sealer: Sealer::ephemeral().unwrap(),
            used_codes: OneTimeIds::default(),
            used_request_uris: OneTimeIds::default(),
            devices: zeabur_identity_oauth::device::DeviceGrants::default(),
        });
        let capture = Capture::new();
        let dispatch = capture.dispatch();
        let app = router(Arc::clone(&server)).layer(axum::middleware::from_fn(
            move |request: Request<Body>, next: axum::middleware::Next| {
                next.run(request).with_subscriber(dispatch.clone())
            },
        ));
        Harness {
            server,
            app,
            clock,
            jwks,
            capture,
            keys_sender,
        }
    }

    /// RFC 6749 §5.1 and OIDC Core §3.1.3.3, with the refresh lifetime the server adds.
    #[derive(Debug, Deserialize)]
    struct TokenResponse {
        access_token: String,
        token_type: String,
        expires_in: u64,
        #[serde(default)]
        scope: Option<String>,
        #[serde(default)]
        id_token: Option<String>,
        #[serde(default)]
        refresh_token: Option<String>,
        #[serde(default)]
        refresh_expires_in: Option<u64>,
    }

    /// RFC 6749 §5.2.
    #[derive(Debug, Deserialize)]
    struct ErrorBody {
        error: String,
        #[serde(default)]
        error_description: Option<String>,
    }

    /// RFC 9126 §2.2.
    #[derive(Debug, Deserialize)]
    struct Par {
        request_uri: String,
        expires_in: u64,
    }

    /// The claims of an access token, an ID token and the UserInfo response (RFC 9068 §2.2,
    /// OIDC Core §2 and §5.1).
    #[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
    struct Claims {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        iss: Option<String>,
        sub: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        aud: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exp: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        iat: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        jti: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scope: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth_time: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        azp: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nonce: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        preferred_username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        groups: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        amr: Option<Vec<String>>,
    }

    struct Reply {
        status: StatusCode,
        headers: HeaderMap,
        body: Vec<u8>,
    }

    impl Reply {
        fn json<T: DeserializeOwned>(&self) -> T {
            serde_json::from_slice(&self.body).unwrap()
        }
        fn tokens(&self) -> TokenResponse {
            self.json()
        }
        fn location(&self) -> String {
            self.headers[header::LOCATION].to_str().unwrap().to_owned()
        }
        fn error(&self) -> String {
            self.json::<ErrorBody>().error
        }
    }

    async fn send(app: &Router, request: Request<Body>) -> Reply {
        let response = app.clone().oneshot(request).await.unwrap();
        let (parts, body) = response.into_parts();
        Reply {
            status: parts.status,
            headers: parts.headers,
            body: body.collect().await.unwrap().to_bytes().to_vec(),
        }
    }

    async fn get(app: &Router, uri: &str) -> Reply {
        send(
            app,
            Request::builder().uri(uri).body(Body::empty()).unwrap(),
        )
        .await
    }

    async fn post(
        app: &Router,
        path: &str,
        form: &[(&str, &str)],
        basic: Option<(&str, &str)>,
    ) -> Reply {
        let body = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some((id, secret)) = basic {
            request = request.header(
                header::AUTHORIZATION,
                format!("Basic {}", STANDARD.encode(format!("{id}:{secret}"))),
            );
        }
        send(app, request.body(Body::from(body)).unwrap()).await
    }

    fn query(pairs: &[(&str, &str)]) -> String {
        form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish()
    }

    fn kubectl_authorize(extra: &[(&str, &str)]) -> String {
        let mut pairs = vec![
            ("client_id", "kubectl"),
            ("redirect_uri", KUBECTL_REDIRECT),
            ("response_type", "code"),
            ("scope", "openid profile groups"),
            ("state", "state-1"),
            ("nonce", "nonce-1"),
            ("code_challenge", CHALLENGE),
            ("code_challenge_method", "S256"),
        ];
        pairs.extend_from_slice(extra);
        format!("/authorize?{}", query(&pairs))
    }

    #[tokio::test]
    async fn separate_requests_get_separate_login_pages() {
        let h = harness().await;
        let a = get(&h.app, &kubectl_authorize(&[])).await;
        let b = get(&h.app, &kubectl_authorize(&[])).await;
        assert_ne!(a.location(), b.location());
        assert_ne!(
            a.headers[header::SET_COOKIE]
                .to_str()
                .unwrap()
                .split_once('=')
                .unwrap()
                .0,
            b.headers[header::SET_COOKIE]
                .to_str()
                .unwrap()
                .split_once('=')
                .unwrap()
                .0
        );
    }

    #[tokio::test]
    async fn oversized_sign_in_never_opens_a_prompt() {
        let h = harness().await;
        let uri = kubectl_authorize(&[("login_hint", &"x".repeat(4096))]);
        let reply = get(&h.app, &uri).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        assert!(!reply.headers.contains_key(header::SET_COOKIE));
        let pushed = post(
            &h.app,
            "/par",
            &[
                ("client_id", "kubectl"),
                ("redirect_uri", KUBECTL_REDIRECT),
                ("response_type", "code"),
                ("code_challenge", CHALLENGE),
                ("code_challenge_method", "S256"),
                ("login_hint", &"x".repeat(4096)),
            ],
            None,
        )
        .await;
        assert_eq!(pushed.error(), "invalid_request");
    }

    fn flow_cookie(reply: &Reply) -> String {
        let cookie = reply.headers[header::SET_COOKIE].to_str().unwrap();
        cookie
            .strip_prefix(&format!("{FLOW_COOKIE}-"))
            .unwrap()
            .split_once('=')
            .map(|(_, value)| value)
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned()
    }

    fn param(location: &str, name: &str) -> Option<String> {
        let (_, query) = location.split_once('?')?;
        form_urlencoded::parse(query.as_bytes())
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
    }

    /// Runs `/authorize` and the sign-in for `user`, and returns the code.
    async fn sign_in(h: &Harness, user: &str, authorize_uri: &str) -> String {
        sign_in_with(h, user, authorize_uri, &["hwk", "user"]).await
    }

    /// [`sign_in`] with the given authentication methods.
    async fn sign_in_with(h: &Harness, user: &str, authorize_uri: &str, amr: &[&str]) -> String {
        sign_in_as(h, user, authorize_uri, amr, false).await
    }

    /// [`sign_in_with`], with a device-bound passkey if `device_bound`.
    async fn sign_in_as(
        h: &Harness,
        user: &str,
        authorize_uri: &str,
        amr: &[&str],
        device_bound: bool,
    ) -> String {
        let reply = get(&h.app, authorize_uri).await;
        assert_eq!(
            reply.status,
            StatusCode::SEE_OTHER,
            "{}",
            String::from_utf8_lossy(&reply.body)
        );
        let auth = Authentication {
            user: user.into(),
            subject: format!("uid-{user}"),
            auth_time: h.clock.now(),
            amr: amr.iter().map(|m| (*m).to_owned()).collect(),
            credential: Some(CREDENTIAL.into()),
            credential_version: passkey_version(h),
            user_verified: false,
            device_bound,
        };
        let location = complete_authorization(&h.server, &flow_cookie(&reply), auth)
            .await
            .unwrap();
        param(&location, "code").unwrap()
    }

    async fn exchange(h: &Harness, code: &str) -> Reply {
        post(
            &h.app,
            "/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", KUBECTL_REDIRECT),
                ("code_verifier", VERIFIER),
                ("client_id", "kubectl"),
            ],
            None,
        )
        .await
    }

    async fn refresh(h: &Harness, token: &str) -> Reply {
        post(
            &h.app,
            "/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", token),
                ("client_id", "kubectl"),
            ],
            None,
        )
        .await
    }

    fn verify(h: &Harness, token: &str, audience: &str) -> (jsonwebtoken::Header, Claims) {
        let header = decode_header(token).unwrap();
        let jwk = h.jwks.find(header.kid.as_deref().unwrap()).unwrap();
        let mut validation = Validation::new(header.alg);
        validation.set_audience(&[audience]);
        validation.set_issuer(&[ISSUER]);
        validation.validate_exp = false;
        let data =
            decode::<Claims>(token, &DecodingKey::from_jwk(jwk).unwrap(), &validation).unwrap();
        (header, data.claims)
    }

    fn audit_outcomes(h: &Harness, event: &str, outcomes: &[&str]) -> Vec<Record> {
        let records: Vec<_> = h
            .capture
            .records()
            .into_iter()
            .filter(|record| {
                record.target == "zeabur_identity::audit" && record.field("event") == Some(event)
            })
            .collect();
        assert_eq!(records.len(), outcomes.len(), "{records:#?}");
        for (record, outcome) in records.iter().zip(outcomes) {
            assert_eq!(record.field("outcome"), Some(*outcome), "{record:#?}");
            if *outcome == "success" && matches!(event, "oauth.code_exchange" | "oauth.refresh") {
                assert_eq!(record.field("user"), Some("alice"));
                assert_eq!(record.field("subject"), Some("uid-alice"));
                assert_eq!(record.field("client"), Some("kubectl"));
            }
        }
        assert!(
            h.capture
                .records()
                .iter()
                .all(|record| { record.field("event") != Some("auth.sign_in") }),
            "OAuth operations are not fresh sign-ins"
        );
        records
    }

    fn assert_no_secrets(h: &Harness, secrets: &[&str]) {
        let audit: Vec<_> = h
            .capture
            .records()
            .into_iter()
            .filter(|record| record.target == "zeabur_identity::audit")
            .collect();
        assert!(
            !audit.is_empty(),
            "secret exclusion requires captured audit records"
        );
        for record in &audit {
            assert!(!record.extra.contains_key("span"));
            assert!(!record.extra.contains_key("spans"));
        }
        let serialized = format!("{audit:?}");
        for secret in secrets.iter().copied().chain([
            VERIFIER,
            CHALLENGE,
            WEB_SECRET,
            "state-1",
            "nonce-1",
            "oauth-storage-secret-sentinel",
        ]) {
            assert!(
                !serialized.contains(secret),
                "audit records contain secret: {secret}"
            );
        }
        assert!(!serialized.contains(&STANDARD.encode(format!("web:{WEB_SECRET}"))));
    }

    #[tokio::test]
    async fn es256_registration_gets_an_actionable_error() {
        let h = harness().await;
        let mut client = h.server.directory.client("kubectl").await.unwrap().unwrap();
        client.id_token_alg = Algorithm::Es256;
        h.server.directory.put_client(client);
        let code = sign_in(&h, "alice", &kubectl_authorize(&[])).await;
        let reply = exchange(&h, &code).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        let error = reply.json::<ErrorBody>();
        assert_eq!(error.error, "unauthorized_client");
        assert!(error.error_description.unwrap().contains("Allow ES384"));
    }

    #[tokio::test]
    async fn code_flow_issues_tokens_kubernetes_can_use() {
        let h = harness().await;
        let reply = get(&h.app, &kubectl_authorize(&[])).await;
        assert_eq!(reply.status, StatusCode::SEE_OTHER);
        assert!(reply.location().starts_with("/login?flow="));
        let cookie = reply.headers[header::SET_COOKIE].to_str().unwrap();
        for attribute in ["Path=/", "Secure", "HttpOnly", "SameSite=Lax"] {
            assert!(cookie.contains(attribute), "{cookie}");
        }

        let auth = Authentication {
            user: "alice".into(),
            subject: "uid-alice".into(),
            auth_time: h.clock.now(),
            amr: vec!["hwk".into(), "user".into()],
            credential: Some(CREDENTIAL.into()),
            credential_version: passkey_version(&h),
            user_verified: false,
            device_bound: false,
        };
        let location = complete_authorization(&h.server, &flow_cookie(&reply), auth)
            .await
            .unwrap();
        assert!(location.starts_with(KUBECTL_REDIRECT));
        assert_eq!(param(&location, "state").as_deref(), Some("state-1"));
        assert_eq!(param(&location, "iss").as_deref(), Some(ISSUER), "RFC 9207");
        let code = param(&location, "code").unwrap();
        let flow = flow_cookie(&reply);

        let reply = exchange(&h, &code).await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store");
        let body = reply.tokens();
        assert_eq!(body.token_type, "Bearer");
        assert_eq!(body.expires_in, 600);
        assert_eq!(body.scope.as_deref(), Some("openid profile groups"));

        let (header, at) = verify(&h, body.access_token.as_str(), "kubernetes");
        assert_eq!(header.typ.as_deref(), Some("at+jwt"));
        assert_eq!(header.alg, jsonwebtoken::Algorithm::ES384);
        assert_eq!(at.client_id.as_deref(), Some("kubectl"));
        assert_eq!(at.sub, "uid-alice");
        assert_eq!(at.preferred_username.as_deref(), Some("alice"));
        assert_eq!(at.name.as_deref(), Some("alice example"));
        assert_eq!(at.groups, Some(vec!["developers".to_owned()]));
        assert_eq!(at.exp.unwrap() - at.iat.unwrap(), 600);
        assert!(at.azp.is_none() && at.nonce.is_none());

        let (header, id) = verify(&h, body.id_token.as_deref().unwrap(), "kubectl");
        assert_eq!(header.typ.as_deref(), Some("JWT"));
        assert_eq!(header.alg, jsonwebtoken::Algorithm::ES384);
        assert_eq!(id.azp.as_deref(), Some("kubectl"));
        assert_eq!(id.nonce.as_deref(), Some("nonce-1"));
        assert_eq!(id.auth_time, Some(START));
        assert_eq!(id.name.as_deref(), Some("alice example"));
        assert!(
            id.client_id.is_none(),
            "ID tokens never look like access tokens"
        );
        audit_outcomes(&h, "oauth.code_exchange", &["success"]);
        assert_no_secrets(
            &h,
            &[
                &code,
                &flow,
                body.access_token.as_str(),
                body.id_token.as_deref().unwrap(),
                body.refresh_token.as_deref().unwrap(),
            ],
        );
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exercise both client authentication methods, challenges and secret exclusion in one scenario"
    )]
    #[tokio::test]
    async fn confidential_client_gets_rs256_id_tokens_and_must_authenticate() {
        let h = harness().await;
        let authorize = format!(
            "/authorize?{}",
            query(&[
                ("client_id", "web"),
                ("redirect_uri", "https://app.example.com/cb"),
                ("response_type", "code"),
                ("scope", "openid"),
                ("code_challenge", CHALLENGE),
                ("code_challenge_method", "S256"),
            ])
        );
        let form = |code: &str| {
            vec![
                ("grant_type", "authorization_code".to_owned()),
                ("code", code.to_owned()),
                ("code_verifier", VERIFIER.to_owned()),
            ]
        };
        let as_refs = |pairs: &[(&'static str, String)]| {
            pairs
                .iter()
                .map(|(k, v)| (*k, v.clone()))
                .collect::<Vec<_>>()
        };

        // Wrong secret over Basic: 401 with a Basic challenge.
        let code = sign_in(&h, "alice", &authorize).await;
        let pairs = as_refs(&form(&code));
        let first_code = code.clone();
        let pairs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let reply = post(&h.app, "/token", &pairs, Some(("web", "wrong"))).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert_eq!(reply.error(), "invalid_client");
        assert!(
            reply.headers[header::WWW_AUTHENTICATE]
                .to_str()
                .unwrap()
                .starts_with("Basic")
        );

        // Two methods at once.
        let mut both = pairs.clone();
        both.push(("client_secret", WEB_SECRET));
        let reply = post(&h.app, "/token", &both, Some(("web", WEB_SECRET))).await;
        assert_eq!(reply.error(), "invalid_request");

        // No credentials at all for a confidential client.
        let mut none = pairs.clone();
        none.push(("client_id", "web"));
        assert_eq!(
            post(&h.app, "/token", &none, None).await.error(),
            "invalid_client"
        );

        // client_secret_basic works; the ID token is RS256 as registered.
        let reply = post(&h.app, "/token", &pairs, Some(("web", WEB_SECRET))).await;
        assert_eq!(reply.status, StatusCode::OK);
        let basic_tokens = reply.tokens();
        let (header, id) = verify(&h, &reply.tokens().id_token.unwrap(), "web");
        assert_eq!(header.alg, jsonwebtoken::Algorithm::RS256);
        assert!(id.name.is_none(), "no profile scope, no profile claims");
        let (_, at) = verify(&h, &reply.tokens().access_token, "web");
        assert_eq!(
            at.aud.as_deref(),
            Some("web"),
            "a client without audiences gets itself as audience"
        );

        // client_secret_post works too.
        let code = sign_in(&h, "alice", &authorize).await;
        let pairs = as_refs(&form(&code));
        let mut pairs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
        pairs.extend([("client_id", "web"), ("client_secret", WEB_SECRET)]);
        let reply = post(&h.app, "/token", &pairs, None).await;
        assert_eq!(reply.status, StatusCode::OK);
        let post_tokens = reply.tokens();

        // A public client must not send a secret; unknown clients are rejected.
        let reply = post(
            &h.app,
            "/token",
            &[("grant_type", "refresh_token"), ("refresh_token", "x")],
            Some(("kubectl", "s")),
        )
        .await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        let reply = post(
            &h.app,
            "/token",
            &[("grant_type", "refresh_token"), ("client_id", "nobody")],
            None,
        )
        .await;
        assert_eq!(reply.error(), "invalid_client");
        let events: Vec<_> = h
            .capture
            .records()
            .into_iter()
            .filter(|record| {
                record.target == "zeabur_identity::audit"
                    && record.field("event") == Some("oauth.code_exchange")
            })
            .collect();
        assert_eq!(events.len(), 5);
        for (event, outcome) in events
            .iter()
            .zip(["failure", "failure", "failure", "success", "success"])
        {
            assert_eq!(event.field("outcome"), Some(outcome));
            if outcome == "success" {
                assert_eq!(event.field("client"), Some("web"));
                assert_eq!(event.field("user"), Some("alice"));
                assert_eq!(event.field("subject"), Some("uid-alice"));
            } else {
                for identity in ["client", "user", "subject"] {
                    assert!(!event.fields.contains_key(identity));
                }
            }
        }
        let failed_refresh = audit_outcomes(&h, "oauth.refresh", &["failure", "failure"]);
        assert!(
            failed_refresh
                .iter()
                .all(|record| !record.fields.contains_key("client"))
        );
        assert_no_secrets(
            &h,
            &[
                &first_code,
                &code,
                &STANDARD.encode("web:wrong"),
                "nobody",
                basic_tokens.access_token.as_str(),
                basic_tokens.id_token.as_deref().unwrap(),
                basic_tokens.refresh_token.as_deref().unwrap(),
                post_tokens.access_token.as_str(),
                post_tokens.id_token.as_deref().unwrap(),
                post_tokens.refresh_token.as_deref().unwrap(),
            ],
        );
    }

    #[tokio::test]
    async fn code_is_single_use_and_reuse_revokes_what_it_issued() {
        let h = harness().await;
        let code = sign_in(&h, "alice", &kubectl_authorize(&[])).await;
        let first = exchange(&h, &code).await;
        assert_eq!(first.status, StatusCode::OK);
        let refresh_token = first.tokens().refresh_token.unwrap();

        let second = exchange(&h, &code).await;
        assert_eq!(second.status, StatusCode::BAD_REQUEST);
        assert_eq!(second.error(), "invalid_grant");
        // RFC 6749 §4.1.2: tokens issued from the reused code are revoked.
        assert_eq!(refresh(&h, &refresh_token).await.error(), "invalid_grant");
        let replay = audit_outcomes(&h, "oauth.code_exchange", &["success", "failure"]);
        audit_outcomes(&h, "oauth.refresh", &["failure"]);
        assert_eq!(replay[1].field("reason"), Some("code_reused"));
        assert_eq!(replay[1].field("client"), Some("kubectl"));
        assert!(!replay[1].fields.contains_key("user"));
        assert_no_secrets(
            &h,
            &[
                &code,
                &refresh_token,
                &first.tokens().access_token,
                &first.tokens().id_token.unwrap(),
            ],
        );
    }

    #[tokio::test]
    async fn reuse_before_the_grant_is_stored_refuses_both_exchanges() {
        let h = harness().await;
        let code = sign_in(&h, "alice", &kubectl_authorize(&[])).await;
        let gate = h.server.grants.create_gate.get_or_init(|| Barrier::new(2));
        let replies: [_; 2] = tokio::join!(exchange(&h, &code), async {
            gate.wait().await;
            let reply = exchange(&h, &code).await;
            gate.wait().await;
            reply
        })
        .into();
        for reply in replies {
            assert_eq!(reply.status, StatusCode::BAD_REQUEST);
            assert_eq!(reply.error(), "invalid_grant");
        }
        let user = stored_user(&h, "alice").await;
        assert_eq!(h.server.grants.list(&user).await.unwrap(), []);
        for event in audit_outcomes(&h, "oauth.code_exchange", &["failure", "failure"]) {
            assert_eq!(event.field("reason"), Some("code_reused"));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn at_most_one_concurrent_redemption_succeeds() {
        let h = Arc::new(harness().await);
        let code = sign_in(&h, "alice", &kubectl_authorize(&[])).await;
        let barrier = Arc::new(Barrier::new(64));
        let tasks: Vec<_> = (0..64)
            .map(|_| {
                let (h, code, barrier) = (Arc::clone(&h), code.clone(), Arc::clone(&barrier));
                tokio::spawn(async move {
                    barrier.wait().await;
                    exchange(&h, &code).await.status
                })
            })
            .collect();
        let mut ok = 0;
        for task in tasks {
            if task.await.unwrap() == StatusCode::OK {
                ok += 1;
            }
        }
        assert!(ok <= 1);
        let user = stored_user(&h, "alice").await;
        assert_eq!(h.server.grants.list(&user).await.unwrap(), []);
    }

    #[tokio::test]
    async fn pkce_and_code_binding_are_enforced() {
        let h = harness().await;
        let code = sign_in(&h, "alice", &kubectl_authorize(&[])).await;
        let base = [
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("client_id", "kubectl"),
        ];

        let wrong = [
            &base[..],
            &[(
                "code_verifier",
                "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXl",
            )],
        ]
        .concat();
        assert_eq!(
            post(&h.app, "/token", &wrong, None).await.error(),
            "invalid_grant"
        );
        assert_eq!(
            post(&h.app, "/token", &base, None).await.error(),
            "invalid_grant",
            "verifier required"
        );
        let other_redirect = [
            &base[..],
            &[
                ("code_verifier", VERIFIER),
                ("redirect_uri", "http://127.0.0.1:9/x"),
            ],
        ]
        .concat();
        assert_eq!(
            post(&h.app, "/token", &other_redirect, None).await.error(),
            "invalid_grant"
        );

        // Failed attempts did not consume the code: the legitimate client still succeeds.
        assert_eq!(exchange(&h, &code).await.status, StatusCode::OK);

        // Codes expire after 60 seconds.
        let late = sign_in(&h, "alice", &kubectl_authorize(&[])).await;
        h.clock.advance(61);
        assert_eq!(exchange(&h, &late).await.error(), "invalid_grant");

        // A code issued to one client is useless to another.
        let code = sign_in(&h, "alice", &kubectl_authorize(&[])).await;
        let reply = post(
            &h.app,
            "/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("code_verifier", VERIFIER),
            ],
            Some(("web", WEB_SECRET)),
        )
        .await;
        assert_eq!(reply.error(), "invalid_grant");
        assert_eq!(exchange(&h, "not-a-code").await.error(), "invalid_grant");
        let events = audit_outcomes(
            &h,
            "oauth.code_exchange",
            &[
                "failure", "failure", "failure", "success", "failure", "failure", "failure",
            ],
        );
        assert_eq!(events[5].field("client"), Some("web"));
        assert_eq!(events[5].field("reason"), Some("client_mismatch"));
        assert!(!events[5].fields.contains_key("user"));
        assert_no_secrets(&h, &[&code, &late]);
    }

    #[tokio::test]
    async fn refresh_rotates_and_reuse_revokes_the_family() {
        let h = harness().await;
        let code = sign_in(&h, "alice", &kubectl_authorize(&[])).await;
        let issued = exchange(&h, &code).await.tokens();
        let first = issued.refresh_token.as_deref().unwrap().to_owned();

        h.clock.advance(300);
        let reply = refresh(&h, &first).await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store");
        let second = reply.tokens().refresh_token.unwrap();
        assert_eq!(
            first.rsplit_once('.').unwrap().0,
            second.rsplit_once('.').unwrap().0
        );
        assert_ne!(first, second);
        let (_, id) = verify(&h, &reply.tokens().id_token.unwrap(), "kubectl");
        assert_eq!(
            id.auth_time,
            Some(START),
            "auth_time is the original sign-in"
        );
        assert!(id.nonce.is_none());

        let rotated = refresh(&h, &second).await.tokens();
        let third = rotated.refresh_token.as_deref().unwrap().to_owned();
        // Someone replays the second token (already rotated): the whole family dies.
        assert_eq!(refresh(&h, &second).await.error(), "invalid_grant");
        assert_eq!(refresh(&h, &third).await.error(), "invalid_grant");
        audit_outcomes(&h, "oauth.code_exchange", &["success"]);
        let detection = audit_outcomes(
            &h,
            "oauth.refresh",
            &["success", "success", "failure", "failure"],
        );
        assert_eq!(detection[2].field("reason"), Some("refresh_reused"));
        assert_eq!(detection[2].field("client"), Some("kubectl"));
        assert_no_secrets(
            &h,
            &[
                &code,
                &first,
                &second,
                &third,
                &reply.tokens().access_token,
                &reply.tokens().id_token.unwrap(),
                issued.access_token.as_str(),
                issued.id_token.as_deref().unwrap(),
                rotated.access_token.as_str(),
                rotated.id_token.as_deref().unwrap(),
            ],
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn concurrent_reuse_of_a_refresh_token_revokes_the_family() {
        let h = Arc::new(harness().await);
        let code = sign_in(&h, "alice", &kubectl_authorize(&[])).await;
        let token = exchange(&h, &code).await.tokens().refresh_token.unwrap();
        let barrier = Arc::new(Barrier::new(64));
        let tasks: Vec<_> = (0..64)
            .map(|_| {
                let (h, token, barrier) = (Arc::clone(&h), token.clone(), Arc::clone(&barrier));
                tokio::spawn(async move {
                    barrier.wait().await;
                    let reply = refresh(&h, &token).await;
                    (reply.status == StatusCode::OK).then(|| reply.tokens().refresh_token.unwrap())
                })
            })
            .collect();
        let mut winners = Vec::new();
        for task in tasks {
            winners.extend(task.await.unwrap());
        }
        assert!(winners.len() <= 1, "at most one rotation succeeds");
        // The losers presented an already-rotated token, which revokes the family, including the
        // winner's new token.
        for winner in winners {
            assert_eq!(refresh(&h, &winner).await.error(), "invalid_grant");
        }
    }

    #[tokio::test]
    async fn refresh_rechecks_user_scope_and_lifetime() {
        let h = harness().await;
        let token = exchange(&h, &sign_in(&h, "alice", &kubectl_authorize(&[])).await)
            .await
            .tokens()
            .refresh_token
            .unwrap();

        let reply = post(
            &h.app,
            "/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &token),
                ("client_id", "kubectl"),
                ("scope", "openid offline_access"),
            ],
            None,
        )
        .await;
        assert_eq!(
            reply.error(),
            "invalid_scope",
            "refresh cannot widen the scope"
        );
        let reply = post(
            &h.app,
            "/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &token),
                ("client_id", "kubectl"),
                ("scope", "openid"),
            ],
            None,
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.tokens().scope.as_deref(), Some("openid"));
        let token = reply.tokens().refresh_token.unwrap();

        // Another client presenting it kills the family.
        let reply = post(
            &h.app,
            "/token",
            &[("grant_type", "refresh_token"), ("refresh_token", &token)],
            Some(("web", WEB_SECRET)),
        )
        .await;
        assert_eq!(reply.error(), "invalid_grant");
        assert_eq!(refresh(&h, &token).await.error(), "invalid_grant");

        // A deleted user gets nothing more.
        let token = exchange(&h, &sign_in(&h, "alice", &kubectl_authorize(&[])).await)
            .await
            .tokens()
            .refresh_token
            .unwrap();
        h.server.directory.remove_user("alice");
        assert_eq!(refresh(&h, &token).await.error(), "invalid_grant");
    }

    #[tokio::test]
    async fn codes_device_approvals_and_refresh_require_the_same_sign_in() {
        for change in [
            "disabled",
            "user replaced",
            "stricter rule",
            "app replaced",
            "audience removed",
            "grant removed",
        ] {
            let h = harness().await;
            let directory = &h.server.directory;
            let mut user = stored_user(&h, "carol").await;
            let mut app = directory.client("kubectl").await.unwrap().unwrap();
            let code = sign_in_with(&h, "carol", &kubectl_authorize(&[]), PASSKEY).await;
            let device = start_device(&h).await;
            let ticket =
                sign_in_for_device(&h, &device.user_code, passkey_auth(&h, "carol", PASSKEY)).await;
            device_flow::decide(&h.server, &ticket, true).await.unwrap();
            let tokens = sign_in_tokens(&h, "carol", PASSKEY, false).await;
            let token = refresh_token(&tokens);
            match change {
                "disabled" => user.disabled = true,
                "user replaced" => user.subject = "new-carol".into(),
                "stricter rule" => directory.put_settings(Settings {
                    admin_sign_in: AdminSignIn::DeviceBoundPasskey,
                    ..Settings::default()
                }),
                "app replaced" => app.uid = "replacement".into(),
                "audience removed" => app.audiences.clear(),
                "grant removed" => app.grant_types.clear(),
                _ => unreachable!(),
            }
            directory.put_user(user);
            directory.put_client(app);
            if change == "app replaced" {
                let reply = post(
                    &h.app,
                    "/revoke",
                    &[("client_id", "kubectl"), ("token", token)],
                    None,
                )
                .await;
                assert_eq!(reply.status, StatusCode::OK);
                assert_eq!(h.server.grants.memory.stored().len(), 1);
            }
            for (step, reply) in [
                ("code", exchange(&h, &code).await),
                ("device", poll(&h, "kubectl", &device.device_code).await),
                ("refresh", refresh(&h, token).await),
            ] {
                assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{change} at {step}");
                assert_eq!(reply.error(), "invalid_grant", "{change} at {step}");
            }
            assert!(h.server.grants.memory.stored().is_empty(), "{change}");
        }
    }

    #[tokio::test]
    async fn an_open_sign_in_returns_only_to_a_registered_redirect_uri() {
        let h = harness().await;
        let flow = flow_cookie(&get(&h.app, &kubectl_authorize(&[])).await);
        let auth = passkey_auth(&h, "alice", PASSKEY);
        let location = complete_authorization(&h.server, &flow, auth.clone())
            .await
            .unwrap();
        assert!(location.starts_with(KUBECTL_REDIRECT));
        let flow = flow_cookie(&get(&h.app, &kubectl_authorize(&[])).await);
        let mut app = h.server.directory.client("kubectl").await.unwrap().unwrap();
        app.redirect_uris = vec!["https://other.example.com/".into()];
        h.server.directory.put_client(app);
        let refused = complete_authorization(&h.server, &flow, auth.clone()).await;
        h.clock.advance(3600);
        let expired = complete_authorization(&h.server, &flow, auth).await;
        let refused = refused.unwrap_err();
        let expired = expired.unwrap_err();
        assert_eq!(refused.reason, Some("redirect_uri_removed"));
        assert_eq!(
            serde_json::to_value(refused).unwrap(),
            serde_json::to_value(expired).unwrap()
        );
    }

    #[tokio::test]
    async fn a_used_refresh_token_ends_the_session_after_two_or_three_rotations() {
        for rotations in [2, 3] {
            let h = harness().await;
            let first = sign_in_tokens(&h, "alice", PASSKEY, false).await;
            let first = refresh_token(&first);
            let mut current = first.to_owned();
            for _ in 0..rotations {
                current = refresh(&h, &current).await.tokens().refresh_token.unwrap();
            }
            assert_eq!(refresh(&h, first).await.error(), "invalid_grant");
            assert_eq!(
                refresh(&h, &current).await.error(),
                "invalid_grant",
                "{rotations} rotations"
            );
        }
    }

    #[tokio::test]
    async fn revocation_accepts_a_token_used_two_rotations_ago() {
        let h = harness().await;
        let first = sign_in_tokens(&h, "alice", PASSKEY, false).await;
        let first = refresh_token(&first);
        let second = refresh(&h, first).await.tokens();
        let third = refresh(&h, refresh_token(&second)).await.tokens();
        let reply = post(
            &h.app,
            "/revoke",
            &[("client_id", "kubectl"), ("token", first)],
            None,
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(
            refresh(&h, refresh_token(&third)).await.error(),
            "invalid_grant"
        );
    }

    #[tokio::test]
    async fn a_wrong_session_secret_or_grant_name_leaves_the_session_open() {
        let h = harness().await;
        let tokens = sign_in_tokens(&h, "alice", PASSKEY, false).await;
        let token = refresh_token(&tokens);
        let parts: Vec<_> = token.split('.').collect();
        assert_eq!(parts.len(), 3);
        let wrong_session = format!("{}.{}.{}", parts[0], "A".repeat(43), parts[2]);
        let guessed = format!("g-{}.{}.{}", "1".repeat(64), parts[1], parts[2]);
        for wrong in [wrong_session, guessed] {
            assert_eq!(refresh(&h, &wrong).await.error(), "invalid_grant");
            assert_eq!(
                post(
                    &h.app,
                    "/revoke",
                    &[("client_id", "kubectl"), ("token", &wrong)],
                    None
                )
                .await
                .status,
                StatusCode::OK
            );
        }
        assert_eq!(refresh(&h, token).await.status, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_device_needs_its_grant_type_at_approval_and_refresh() {
        let h = harness().await;
        let mut app = h.server.directory.client("kubectl").await.unwrap().unwrap();
        let ticket = async |device: &DeviceAuthorization| {
            sign_in_for_device(&h, &device.user_code, passkey_auth(&h, "alice", PASSKEY)).await
        };
        let device = start_device(&h).await;
        device_flow::decide(&h.server, &ticket(&device).await, true)
            .await
            .unwrap();
        let tokens = poll(&h, "kubectl", &device.device_code).await.tokens();
        let pending = start_device(&h).await;
        let pending = ticket(&pending).await;
        app.grant_types = vec![GrantType::AuthorizationCode];
        h.server.directory.put_client(app);
        let decision = device_flow::decide(&h.server, &pending, true).await;
        let reply = refresh(&h, refresh_token(&tokens)).await;
        assert_eq!(decision, Err(NotPending));
        assert_eq!(reply.error(), "invalid_grant");
        assert_eq!(h.server.grants.memory.stored(), Vec::<String>::new());
    }

    #[tokio::test]
    async fn a_used_token_ends_the_session_even_with_an_invalid_scope() {
        let h = harness().await;
        let tokens = sign_in_tokens(&h, "alice", PASSKEY, false).await;
        let first = refresh_token(&tokens);
        let current = refresh(&h, first).await.tokens();
        let replay = post(
            &h.app,
            "/token",
            &[
                ("grant_type", "refresh_token"),
                ("client_id", "kubectl"),
                ("scope", "extra"),
                ("refresh_token", first),
            ],
            None,
        )
        .await;
        assert_eq!(replay.error(), "invalid_grant");
        assert_eq!(
            refresh(&h, refresh_token(&current)).await.error(),
            "invalid_grant"
        );
    }

    async fn change_audiences(h: &Harness, audiences: &[&str]) {
        let mut client = h.server.directory.client("kubectl").await.unwrap().unwrap();
        client.audiences = audiences.iter().map(|a| (*a).to_owned()).collect();
        h.server.directory.put_client(client);
    }

    #[tokio::test]
    async fn a_session_ends_at_refresh_once_the_client_lost_its_audience() {
        for left in [&[][..], &["https://api.example.com"][..]] {
            let h = harness().await;
            let code = sign_in(&h, "alice", &kubectl_authorize(&[])).await;
            let token = exchange(&h, &code).await.tokens().refresh_token.unwrap();

            // Another audience beside it changes nothing.
            change_audiences(&h, &["https://api.example.com", "kubernetes"]).await;
            let renewed = refresh(&h, &token).await.tokens();
            verify(&h, &renewed.access_token, "kubernetes");
            let token = renewed.refresh_token.unwrap();

            // Without the secret, the grant name ends nothing.
            change_audiences(&h, left).await;
            let (name, _) = token.split_once('.').unwrap();
            let guessed = format!("{name}.{0}.{0}", "A".repeat(43));
            assert_eq!(refresh(&h, &guessed).await.error(), "invalid_grant");
            assert!(h.server.grants.get(name).await.unwrap().is_some());

            assert_eq!(refresh(&h, &token).await.error(), "invalid_grant");
            let audit = audit_outcomes(&h, "oauth.refresh", &["success", "failure", "failure"]);
            assert_eq!(audit[2].field("reason"), Some("audience_removed"));

            // The session is over: giving the audience back does not revive it.
            change_audiences(&h, &["kubernetes"]).await;
            assert_eq!(refresh(&h, &token).await.error(), "invalid_grant");
        }
    }

    #[tokio::test]
    async fn a_code_for_an_audience_the_client_lost_is_not_redeemed() {
        let h = harness().await;
        let code = sign_in(&h, "alice", &kubectl_authorize(&[])).await;
        change_audiences(&h, &[]).await;
        assert_eq!(exchange(&h, &code).await.error(), "invalid_grant");
    }

    #[tokio::test]
    async fn an_exchange_cannot_start_a_session_after_its_deadline() {
        for (idle, absolute) in [(30, 3600), (30, 30)] {
            let mut h = harness().await;
            drop(h.app);
            let limits = &mut Arc::get_mut(&mut h.server).unwrap().lifetimes;
            limits.refresh_absolute = Duration::from_secs(absolute);
            limits.refresh_idle = Duration::from_secs(idle);
            limits.admin_refresh_idle = limits.refresh_idle;
            h.app = router(Arc::clone(&h.server));
            let code = sign_in(&h, "alice", &kubectl_authorize(&[])).await;
            h.clock.advance(30);
            let reply = exchange(&h, &code).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST);
            assert_eq!(reply.error(), "invalid_grant");
            let user = stored_user(&h, "alice").await;
            assert_eq!(h.server.grants.list(&user).await.unwrap(), []);
        }
    }

    #[tokio::test]
    async fn a_shorter_admin_idle_limit_applies_since_the_last_refresh() {
        for elapsed in [899, 900] {
            let h = harness().await;
            let tokens = sign_in_tokens(&h, "carol", PASSKEY, true).await;
            h.clock.advance(1200);
            let renewed = tokens_of(&refresh(&h, refresh_token(&tokens)).await);
            h.server.directory.put_settings(Settings {
                teams: Teams::Multiple,
                ..Settings::default()
            });
            h.clock.advance(elapsed);
            let reply = refresh(&h, refresh_token(&renewed)).await;
            if elapsed < 900 {
                assert_eq!(tokens_of(&reply).refresh_expires_in, Some(900));
            } else {
                assert_eq!(reply.status, StatusCode::BAD_REQUEST);
                assert_eq!(reply.error(), "invalid_grant");
                h.server.directory.put_settings(Settings::default());
                assert_eq!(
                    refresh(&h, refresh_token(&renewed)).await.error(),
                    "invalid_grant"
                );
            }
        }
    }

    #[tokio::test]
    async fn independent_sign_ins_can_both_refresh() {
        let h = harness().await;
        let uri = kubectl_authorize(&[]);
        let (first, second) = tokio::join!(sign_in(&h, "alice", &uri), sign_in(&h, "alice", &uri));
        h.server.grants.create_gate.set(Barrier::new(2)).unwrap();
        let (a, b) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(exchange(&h, &first), exchange(&h, &second))
        })
        .await
        .unwrap();
        let (a, b) = (a.tokens(), b.tokens());
        assert_ne!(refresh_token(&a), refresh_token(&b));
        tokens_of(&refresh(&h, refresh_token(&a)).await);
        tokens_of(&refresh(&h, refresh_token(&b)).await);
    }

    #[tokio::test]
    async fn after_signing_fails_a_redeemed_code_requires_a_fresh_sign_in() {
        let h = harness().await;
        let uri = kubectl_authorize(&[]);
        let code = sign_in(&h, "alice", &uri).await;
        let keys = h.keys_sender.send_replace(None);
        assert_eq!(exchange(&h, &code).await.error(), "temporarily_unavailable");
        let user = stored_user(&h, "alice").await;
        assert_eq!(h.server.grants.list(&user).await.unwrap(), []);
        h.keys_sender.send(keys).unwrap();
        assert_eq!(exchange(&h, &code).await.error(), "invalid_grant");
        let fresh = sign_in(&h, "alice", &uri).await;
        let tokens = exchange(&h, &fresh).await.tokens();
        tokens_of(&refresh(&h, refresh_token(&tokens)).await);
    }

    #[tokio::test]
    async fn refresh_enforces_a_shorter_absolute_lifetime() {
        for age in [1799, 1800, 1801] {
            let mut h = harness().await;
            let tokens = sign_in_tokens(&h, "alice", PASSKEY, false).await;
            drop(h.app);
            let server = Arc::get_mut(&mut h.server).unwrap();
            server.lifetimes.refresh_absolute = Duration::from_mins(30);
            server.lifetimes.refresh_idle = Duration::from_mins(30);
            h.app = router(Arc::clone(&h.server));

            h.clock.advance(age);
            let reply = refresh(&h, refresh_token(&tokens)).await;
            if age < 1800 {
                assert_eq!(tokens_of(&reply).refresh_expires_in, Some(1));
            } else {
                assert_eq!(reply.error(), "invalid_grant");
                let user = stored_user(&h, "alice").await;
                assert_eq!(h.server.grants.list(&user).await.unwrap(), []);
            }
        }
    }

    #[tokio::test]
    async fn refresh_families_expire() {
        let h = harness().await;
        let token = exchange(&h, &sign_in(&h, "alice", &kubectl_authorize(&[])).await)
            .await
            .tokens()
            .refresh_token
            .unwrap();
        h.clock.advance(3600);
        assert_eq!(
            refresh(&h, &token).await.error(),
            "invalid_grant",
            "idle lifetime"
        );

        // Even an active family ends at the absolute lifetime.
        let mut token = exchange(&h, &sign_in(&h, "alice", &kubectl_authorize(&[])).await)
            .await
            .tokens()
            .refresh_token
            .unwrap();
        for _ in 0..14 {
            h.clock.advance(50 * 60);
            let reply = refresh(&h, &token).await;
            assert_eq!(reply.status, StatusCode::OK);
            token = reply.tokens().refresh_token.unwrap();
        }
        h.clock.advance(50 * 60);
        assert_eq!(
            refresh(&h, &token).await.error(),
            "invalid_grant",
            "absolute lifetime"
        );
    }

    #[tokio::test]
    async fn authorization_endpoint_errors() {
        let h = harness().await;
        // Untrusted client or redirect URI: never redirected.
        let reply = get(
            &h.app,
            &format!(
                "/authorize?{}",
                query(&[("client_id", "nobody"), ("redirect_uri", KUBECTL_REDIRECT)])
            ),
        )
        .await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        let reply = get(
            &h.app,
            &format!(
                "/authorize?{}",
                query(&[
                    ("client_id", "kubectl"),
                    ("redirect_uri", "https://evil.example/")
                ])
            ),
        )
        .await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        assert!(reply.headers.get(header::LOCATION).is_none());
        // Repeated parameters.
        assert_eq!(
            get(&h.app, &format!("{}&state=again", kubectl_authorize(&[])))
                .await
                .status,
            StatusCode::BAD_REQUEST
        );

        // Other errors go back to the client with state and iss.
        let reply = get(&h.app, &kubectl_authorize(&[("prompt", "none")])).await;
        assert_eq!(reply.status, StatusCode::SEE_OTHER);
        let location = reply.location();
        assert!(location.starts_with(KUBECTL_REDIRECT));
        assert_eq!(param(&location, "error").as_deref(), Some("login_required"));
        assert_eq!(param(&location, "state").as_deref(), Some("state-1"));
        assert_eq!(param(&location, "iss").as_deref(), Some(ISSUER));
        let reply = get(
            &h.app,
            &kubectl_authorize(&[("resource", "https://other.example")]),
        )
        .await;
        assert_eq!(
            param(&reply.location(), "error").as_deref(),
            Some("invalid_target")
        );

        // A forged or expired flow cannot be completed.
        let auth = Authentication {
            user: "alice".into(),
            subject: "uid-alice".into(),
            auth_time: h.clock.now(),
            amr: vec![],
            credential: Some(CREDENTIAL.into()),
            credential_version: passkey_version(&h),
            user_verified: false,
            device_bound: false,
        };
        assert!(
            complete_authorization(&h.server, "forged", auth.clone())
                .await
                .is_err()
        );
        let reply = get(&h.app, &kubectl_authorize(&[])).await;
        h.clock.advance(601);
        assert!(
            complete_authorization(&h.server, &flow_cookie(&reply), auth)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn authorization_endpoint_accepts_post() {
        let h = harness().await;
        let form = kubectl_authorize(&[]);
        let form = form.strip_prefix("/authorize?").unwrap();
        let pairs: Vec<(String, String)> = form_urlencoded::parse(form.as_bytes())
            .into_owned()
            .collect();
        let pairs: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let reply = post(&h.app, "/authorize", &pairs, None).await;
        assert_eq!(reply.status, StatusCode::SEE_OTHER);
        assert!(reply.location().starts_with("/login?flow="));
    }

    #[tokio::test]
    async fn pushed_authorization_requests() {
        let h = harness().await;
        let pushed = [
            ("client_id", "kubectl"),
            ("redirect_uri", KUBECTL_REDIRECT),
            ("response_type", "code"),
            ("scope", "openid"),
            ("state", "pushed"),
            ("code_challenge", CHALLENGE),
            ("code_challenge_method", "S256"),
        ];
        let reply = post(&h.app, "/par", &pushed, None).await;
        assert_eq!(reply.status, StatusCode::CREATED);
        assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store");
        let request_uri = reply.json::<Par>().request_uri;
        assert!(request_uri.starts_with("urn:ietf:params:oauth:request_uri:"));
        assert_eq!(reply.json::<Par>().expires_in, 60);

        let authorize = |client: &str| {
            format!(
                "/authorize?{}",
                query(&[("client_id", client), ("request_uri", &request_uri)])
            )
        };
        assert_eq!(
            get(&h.app, &authorize("web")).await.status,
            StatusCode::BAD_REQUEST,
            "bound to the client"
        );
        let reply = get(&h.app, &authorize("kubectl")).await;
        assert_eq!(reply.status, StatusCode::SEE_OTHER);
        let auth = Authentication {
            user: "alice".into(),
            subject: "uid-alice".into(),
            auth_time: h.clock.now(),
            amr: vec![],
            credential: Some(CREDENTIAL.into()),
            credential_version: passkey_version(&h),
            user_verified: false,
            device_bound: false,
        };
        let location = complete_authorization(&h.server, &flow_cookie(&reply), auth)
            .await
            .unwrap();
        assert_eq!(param(&location, "state").as_deref(), Some("pushed"));
        assert_eq!(
            get(&h.app, &authorize("kubectl")).await.status,
            StatusCode::BAD_REQUEST,
            "one-time use"
        );

        // Expiry, and invalid pushed requests.
        let request_uri = post(&h.app, "/par", &pushed, None)
            .await
            .json::<Par>()
            .request_uri;
        h.clock.advance(61);
        let reply = get(
            &h.app,
            &format!(
                "/authorize?{}",
                query(&[("client_id", "kubectl"), ("request_uri", &request_uri)])
            ),
        )
        .await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        let reply = post(
            &h.app,
            "/par",
            &[
                ("client_id", "kubectl"),
                ("redirect_uri", "https://evil.example/"),
            ],
            None,
        )
        .await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        let reply = post(
            &h.app,
            "/par",
            &[("client_id", "web"), ("client_secret", "wrong")],
            None,
        )
        .await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn guessed_refresh_secrets_cannot_revoke_a_known_grant() {
        for wrong_client in [false, true] {
            for rotated in [false, true] {
                let h = harness().await;
                let first = exchange(&h, &sign_in(&h, "alice", &kubectl_authorize(&[])).await)
                    .await
                    .tokens()
                    .refresh_token
                    .unwrap();
                let current = if rotated {
                    refresh(&h, &first).await.tokens().refresh_token.unwrap()
                } else {
                    first.clone()
                };
                let (grant, _) = first.split_once('.').unwrap();
                let guessed = format!("{grant}.{0}.{0}", "A".repeat(43));
                assert_ne!(guessed, first);
                assert_ne!(guessed, current);
                let reply = if wrong_client {
                    post(
                        &h.app,
                        "/token",
                        &[("grant_type", "refresh_token"), ("refresh_token", &guessed)],
                        Some(("web", WEB_SECRET)),
                    )
                    .await
                } else {
                    post(
                        &h.app,
                        "/revoke",
                        &[("token", &guessed), ("client_id", "kubectl")],
                        None,
                    )
                    .await
                };
                if wrong_client {
                    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
                    assert_eq!(reply.error(), "invalid_grant");
                } else {
                    assert_eq!(reply.status, StatusCode::OK);
                    assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store");
                }
                assert_eq!(refresh(&h, &current).await.status, StatusCode::OK);
            }
        }
    }

    #[tokio::test]
    async fn current_and_used_tokens_prove_session_ownership() {
        for wrong_client in [false, true] {
            for used in [false, true] {
                let h = harness().await;
                let first = exchange(&h, &sign_in(&h, "alice", &kubectl_authorize(&[])).await)
                    .await
                    .tokens()
                    .refresh_token
                    .unwrap();
                let current = refresh(&h, &first).await.tokens().refresh_token.unwrap();
                let presented = if used { &first } else { &current };
                let reply = if wrong_client {
                    post(
                        &h.app,
                        "/token",
                        &[
                            ("grant_type", "refresh_token"),
                            ("refresh_token", presented),
                        ],
                        Some(("web", WEB_SECRET)),
                    )
                    .await
                } else {
                    post(
                        &h.app,
                        "/revoke",
                        &[("token", presented), ("client_id", "kubectl")],
                        None,
                    )
                    .await
                };
                if wrong_client {
                    assert_eq!(reply.error(), "invalid_grant");
                } else {
                    assert_eq!(reply.status, StatusCode::OK);
                }
                assert_eq!(refresh(&h, &current).await.error(), "invalid_grant");
                if wrong_client {
                    let events =
                        audit_outcomes(&h, "oauth.refresh", &["success", "failure", "failure"]);
                    let reason = if used {
                        "refresh_reused"
                    } else {
                        "client_mismatch"
                    };
                    assert_eq!(events[1].field("reason"), Some(reason));
                    assert_eq!(events[1].field("client"), Some("web"));
                } else {
                    let revocation = audit_outcomes(&h, "oauth.revocation_request", &["success"]);
                    assert_eq!(revocation[0].field("reason"), Some("accepted"));
                    assert_eq!(revocation[0].field("client"), Some("kubectl"));
                    audit_outcomes(&h, "oauth.refresh", &["success", "failure"]);
                }
                assert_no_secrets(&h, &[&first, &current]);
            }
        }
    }

    #[tokio::test]
    async fn revocation() {
        let h = harness().await;
        let body = exchange(&h, &sign_in(&h, "alice", &kubectl_authorize(&[])).await)
            .await
            .tokens();
        let token = body.refresh_token.as_deref().unwrap();

        // Another client cannot revoke it (but gets 200, RFC 7009 §2.2).
        let reply = post(
            &h.app,
            "/revoke",
            &[("token", token)],
            Some(("web", WEB_SECRET)),
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK);
        let rotated = refresh(&h, token).await.tokens();
        let token = rotated.refresh_token.as_deref().unwrap().to_owned();

        let reply = post(
            &h.app,
            "/revoke",
            &[("token", &token), ("client_id", "kubectl")],
            None,
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(refresh(&h, &token).await.error(), "invalid_grant");

        let reply = post(
            &h.app,
            "/revoke",
            &[
                ("token", body.access_token.as_str()),
                ("client_id", "kubectl"),
            ],
            None,
        )
        .await;
        assert_eq!(reply.error(), "unsupported_token_type");
        let reply = post(
            &h.app,
            "/revoke",
            &[("token", "garbage"), ("client_id", "kubectl")],
            None,
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK);
        let events = audit_outcomes(
            &h,
            "oauth.revocation_request",
            &["success", "success", "failure", "success"],
        );
        assert_eq!(events[0].field("client"), Some("web"));
        for index in [0, 1, 3] {
            assert_eq!(events[index].field("reason"), Some("accepted"));
            assert!(!events[index].fields.contains_key("user"));
            assert!(!events[index].fields.contains_key("subject"));
        }
        assert_eq!(events[2].field("reason"), Some("unsupported_token_type"));
        assert_no_secrets(
            &h,
            &[
                &token,
                body.access_token.as_str(),
                body.id_token.as_deref().unwrap(),
                body.refresh_token.as_deref().unwrap(),
                rotated.access_token.as_str(),
                rotated.id_token.as_deref().unwrap(),
            ],
        );
    }

    const PASSKEY: &[&str] = &["swk", "mfa"];

    fn tokens_of(reply: &Reply) -> TokenResponse {
        assert_eq!(
            reply.status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&reply.body)
        );
        reply.tokens()
    }

    fn lifetime(h: &Harness, token: &str, audience: &str) -> u64 {
        let (_, claims) = verify(h, token, audience);
        claims.exp.unwrap() - claims.iat.unwrap()
    }

    async fn stored_user(h: &Harness, name: &str) -> User {
        h.server.directory.user(name).await.unwrap().unwrap()
    }

    async fn set_account_type(h: &Harness, name: &str, account_type: AccountType) {
        let mut user = stored_user(h, name).await;
        user.account_type = account_type;
        h.server.directory.put_user(user);
    }

    async fn sign_in_tokens(
        h: &Harness,
        user: &str,
        amr: &[&str],
        device_bound: bool,
    ) -> TokenResponse {
        let code = sign_in_as(h, user, &kubectl_authorize(&[]), amr, device_bound).await;
        tokens_of(&exchange(h, &code).await)
    }

    fn refresh_token(tokens: &TokenResponse) -> &str {
        tokens.refresh_token.as_deref().unwrap()
    }

    #[tokio::test]
    async fn a_code_for_a_removed_user_is_not_redeemed_for_a_new_user_of_that_name() {
        let h = harness().await;
        let code = sign_in_with(&h, "alice", &kubectl_authorize(&[]), PASSKEY).await;
        // Remove alice after sign-in, then give the name to a new person.
        h.server.directory.remove_user("alice");
        let newcomer = User {
            name: "alice".into(),
            subject: "uid-recreated".into(),
            username: "alice".into(),
            account_type: AccountType::Admin,
            ..User::default()
        };
        h.server.directory.put_user(newcomer.clone());
        assert_eq!(exchange(&h, &code).await.error(), "invalid_grant");
        assert_eq!(h.server.grants.list(&newcomer).await.unwrap(), []);
    }

    #[tokio::test]
    async fn only_admin_accounts_carry_the_admin_group_and_their_tokens_are_shorter() {
        let h = harness().await;
        // A regular account never carries the admin group, even if its groups list it.
        let mut alice = stored_user(&h, "alice").await;
        alice.groups.push(ADMIN_GROUP.into());
        h.server.directory.put_user(alice);
        let regular = sign_in_tokens(&h, "alice", PASSKEY, false).await;
        let admin = sign_in_tokens(&h, "carol", PASSKEY, false).await;
        for (name, tokens, groups, seconds) in [
            ("regular", &regular, vec!["developers".to_owned()], 600),
            (
                "admin",
                &admin,
                vec!["developers".to_owned(), ADMIN_GROUP.to_owned()],
                300,
            ),
        ] {
            let access = tokens.access_token.as_str();
            let (_, claims) = verify(&h, access, "kubernetes");
            assert_eq!(claims.groups.as_ref(), Some(&groups), "{name}");
            assert_eq!(tokens.expires_in, seconds, "{name}");
            assert_eq!(lifetime(&h, access, "kubernetes"), seconds, "{name}");
            let id = tokens.id_token.as_deref().unwrap();
            assert_eq!(lifetime(&h, id, "kubectl"), seconds, "{name}: ID token");
            let info: Claims = userinfo(&h, Some(access)).await.json();
            assert_eq!(info.groups.as_ref(), Some(&groups), "{name}: UserInfo");
        }

        // A refresh uses the account type as it is now.
        set_account_type(&h, "carol", AccountType::Regular).await;
        let refreshed = tokens_of(&refresh(&h, refresh_token(&admin)).await);
        let (_, claims) = verify(&h, refreshed.access_token.as_str(), "kubernetes");
        assert_eq!(claims.groups, Some(vec!["developers".to_owned()]));
        assert_eq!(refreshed.expires_in, 600);
    }

    #[tokio::test]
    async fn admin_accounts_follow_the_admin_sign_in_level() {
        let h = harness().await;
        // A regular account may use GitHub or Google; by default an admin account may not.
        let upstream = sign_in_tokens(&h, "alice", &[], false).await;
        set_account_type(&h, "carol", AccountType::Regular).await;
        let code = sign_in_with(&h, "carol", &kubectl_authorize(&[]), &[]).await;
        set_account_type(&h, "carol", AccountType::Admin).await;
        assert_eq!(exchange(&h, &code).await.error(), "invalid_grant");
        let events = audit_outcomes(&h, "oauth.code_exchange", &["success", "failure"]);
        assert_eq!(events[1].field("reason"), Some("TwoFactor"));

        // An upstream session ends when its account becomes an admin account.
        set_account_type(&h, "alice", AccountType::Admin).await;
        assert_eq!(
            refresh(&h, refresh_token(&upstream)).await.error(),
            "invalid_grant"
        );
        set_account_type(&h, "alice", AccountType::Regular).await;
        assert_eq!(
            refresh(&h, refresh_token(&upstream)).await.error(),
            "invalid_grant",
            "the family was revoked"
        );

        // A synced passkey is enough until the level is `device-bound-passkey`. Then only a
        // device-bound one is.
        let synced = sign_in_tokens(&h, "carol", PASSKEY, false).await;
        let bound = sign_in_tokens(&h, "carol", PASSKEY, true).await;
        let code = sign_in_with(&h, "carol", &kubectl_authorize(&[]), PASSKEY).await;
        h.server.directory.put_settings(Settings {
            admin_sign_in: AdminSignIn::DeviceBoundPasskey,
            ..Settings::default()
        });
        assert_eq!(exchange(&h, &code).await.error(), "invalid_grant");
        assert_eq!(
            refresh(&h, refresh_token(&synced)).await.error(),
            "invalid_grant"
        );
        tokens_of(&refresh(&h, refresh_token(&bound)).await);
        sign_in_tokens(&h, "carol", PASSKEY, true).await;
        // The level does not change regular accounts.
        sign_in_tokens(&h, "alice", PASSKEY, false).await;
    }

    /// An upstream sign-in through a provider marked `mfa: Enforced` carries `amr = ["mfa"]`.
    /// Only that exact value counts: `amr` values are case-sensitive (OpenID Connect Core 1.0
    /// §2), and a missing value counts as no second factor.
    #[tokio::test]
    async fn an_admin_upstream_sign_in_needs_the_mfa_value_and_the_two_factor_level() {
        let h = harness().await;
        let enforced = sign_in_tokens(&h, "carol", &["mfa"], false).await;
        let (_, claims) = verify(&h, enforced.access_token.as_str(), "kubernetes");
        assert_eq!(claims.amr, Some(vec!["mfa".to_owned()]));
        tokens_of(&refresh(&h, refresh_token(&enforced)).await);

        for amr in [&[][..], &["MFA"], &["otp"], &["fed"], &["mfa "]] {
            set_account_type(&h, "carol", AccountType::Regular).await;
            let code = sign_in_with(&h, "carol", &kubectl_authorize(&[]), amr).await;
            set_account_type(&h, "carol", AccountType::Admin).await;
            assert_eq!(
                exchange(&h, &code).await.error(),
                "invalid_grant",
                "{amr:?}"
            );
        }

        // `any` allows it; `passkey` and `device-bound-passkey` do not, and end the session.
        for (level, allowed) in [
            (AdminSignIn::Any, true),
            (AdminSignIn::Passkey, false),
            (AdminSignIn::DeviceBoundPasskey, false),
        ] {
            h.server.directory.put_settings(Settings::default());
            let code = sign_in_with(&h, "carol", &kubectl_authorize(&[]), &["mfa"]).await;
            h.server.directory.put_settings(Settings {
                admin_sign_in: level,
                ..Settings::default()
            });
            let reply = exchange(&h, &code).await;
            if allowed {
                tokens_of(&reply);
            } else {
                assert_eq!(reply.error(), "invalid_grant", "{level:?}");
            }
        }
        assert_eq!(
            refresh(&h, refresh_token(&enforced)).await.error(),
            "invalid_grant"
        );
    }

    #[tokio::test]
    async fn refresh_idle_follows_the_account_type_and_the_settings() {
        let multiple = Settings {
            teams: Teams::Multiple,
            admin_sign_in: AdminSignIn::default(),
        };
        let device_bound = Settings {
            teams: Teams::Single,
            admin_sign_in: AdminSignIn::DeviceBoundPasskey,
        };
        for (name, user, settings, idle) in [
            ("regular", "alice", Settings::default(), 3600),
            ("regular, several teams", "alice", multiple, 3600),
            ("admin, one team", "carol", Settings::default(), 3600),
            ("admin, several teams", "carol", multiple, 900),
            ("admin, device-bound passkey", "carol", device_bound, 900),
        ] {
            let h = harness().await;
            h.server.directory.put_settings(settings);
            let tokens = sign_in_tokens(&h, user, PASSKEY, true).await;
            assert_eq!(tokens.refresh_expires_in, Some(idle), "{name}");
            // Used just before the idle limit, the family lives on.
            h.clock.advance(idle - 1);
            let tokens = tokens_of(&refresh(&h, refresh_token(&tokens)).await);
            assert_eq!(tokens.refresh_expires_in, Some(idle), "{name}");
            h.clock.advance(idle);
            assert_eq!(
                refresh(&h, refresh_token(&tokens)).await.error(),
                "invalid_grant",
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn auth_time_is_the_sign_in_and_survives_refresh() {
        let h = harness().await;
        let tokens = sign_in_tokens(&h, "alice", PASSKEY, false).await;
        h.clock.advance(30 * 60);
        let refreshed = tokens_of(&refresh(&h, refresh_token(&tokens)).await);
        let (_, id) = verify(&h, refreshed.id_token.as_deref().unwrap(), "kubectl");
        let (_, access) = verify(&h, refreshed.access_token.as_str(), "kubernetes");
        assert_eq!(id.auth_time, Some(START));
        assert_eq!(access.auth_time, Some(START));

        // There is no single sign-on session. A request with max_age always goes to the sign-in
        // page, so its tokens carry the new auth_time.
        let uri = kubectl_authorize(&[("max_age", "600")]);
        assert!(
            get(&h.app, &uri)
                .await
                .location()
                .starts_with("/login?flow=")
        );
        let fresh = tokens_of(&exchange(&h, &sign_in(&h, "alice", &uri).await).await);
        let (_, id) = verify(&h, fresh.id_token.as_deref().unwrap(), "kubectl");
        assert_eq!(id.auth_time, Some(START + 30 * 60));
    }

    async fn userinfo(h: &Harness, token: Option<&str>) -> Reply {
        let mut request = Request::builder().uri("/userinfo");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        send(&h.app, request.body(Body::empty()).unwrap()).await
    }

    #[tokio::test]
    async fn userinfo_accepts_unexpired_tokens_across_the_upgrade() {
        use zeabur_identity_keys::rotation::KeyRing;
        use zeabur_identity_keys::signing::SigningKey;
        use zeabur_identity_keys::store::{KeyStore as _, encode};

        let mut h = harness().await;
        let policy = RotationPolicy::DEFAULT;
        let mut legacy = KeyRing::new(Algorithm::Es256);
        legacy
            .tick(h.clock.now(), &policy, SigningKey::generate)
            .unwrap();
        let store = MemoryKeyStore::default();
        store.save(&encode(&[legacy]).unwrap(), None).await.unwrap();
        let manager = KeyManager::new(store, h.clock.clone(), policy);
        manager.reconcile().await.unwrap();
        let keys = manager.subscribe().borrow().clone().unwrap();
        h.jwks = serde_json::from_slice(&keys.jwks(h.clock.now())).unwrap();
        h.keys_sender.send(Some(keys)).unwrap();

        h.clock.advance(policy.publish_ahead.as_secs() - 1);
        let code = sign_in(&h, "alice", &kubectl_authorize(&[])).await;
        let old = exchange(&h, &code).await.tokens();
        let (header, _) = verify(&h, old.id_token.as_deref().unwrap(), "kubectl");
        assert_eq!(header.alg, jsonwebtoken::Algorithm::ES256);
        assert_eq!(
            verify(&h, &old.access_token, "kubernetes").0.alg,
            jsonwebtoken::Algorithm::ES256
        );

        h.clock.advance(1);
        let new = refresh(&h, old.refresh_token.as_deref().unwrap())
            .await
            .tokens();
        assert_eq!(
            verify(&h, &new.access_token, "kubernetes").0.alg,
            jsonwebtoken::Algorithm::ES384
        );
        let (header, _) = verify(&h, new.id_token.as_deref().unwrap(), "kubectl");
        assert_eq!(header.alg, jsonwebtoken::Algorithm::ES384);

        h.clock.advance(598);
        assert_eq!(
            userinfo(&h, Some(&old.access_token)).await.status,
            StatusCode::OK
        );
        h.clock.advance(1);
        assert_eq!(
            userinfo(&h, Some(&old.access_token)).await.status,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            userinfo(&h, Some(&new.access_token)).await.status,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn userinfo_returns_current_claims_for_access_tokens_only() {
        let h = harness().await;
        let code = sign_in(&h, "alice", &kubectl_authorize(&[])).await;
        let tokens = exchange(&h, &code).await.tokens();
        let access = tokens.access_token.as_str();

        let reply = userinfo(&h, Some(access)).await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store");
        let claims: Claims = reply.json();
        assert_eq!(claims.sub, "uid-alice");
        assert_eq!(claims.preferred_username.as_deref(), Some("alice"));
        assert_eq!(claims.name.as_deref(), Some("alice example"));
        assert_eq!(claims.groups, Some(vec!["developers".to_owned()]));

        // RFC 6750 §3: no token → a bare challenge; a bad one → invalid_token.
        let reply = userinfo(&h, None).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            reply.headers[header::WWW_AUTHENTICATE],
            r#"Bearer realm="zeabur-identity""#
        );
        let id_token = tokens.id_token.as_deref().unwrap();
        for bad in [id_token, "not-a-token", &format!("{access}x")] {
            let reply = userinfo(&h, Some(bad)).await;
            assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{bad}");
            assert!(
                reply.headers[header::WWW_AUTHENTICATE]
                    .to_str()
                    .unwrap()
                    .contains(r#"error="invalid_token""#)
            );
        }

        // Without `profile` and `groups`, only `sub`.
        let code = sign_in(
            &h,
            "alice",
            &kubectl_authorize(&[]).replace("scope=openid+profile+groups", "scope=openid"),
        )
        .await;
        let narrow = exchange(&h, &code).await.tokens();
        let claims: Claims = userinfo(&h, Some(narrow.access_token.as_str()))
            .await
            .json();
        assert_eq!(
            claims,
            Claims {
                sub: "uid-alice".to_owned(),
                ..Claims::default()
            }
        );

        // Without `openid`, UserInfo is out of scope.
        let code = sign_in(
            &h,
            "alice",
            &kubectl_authorize(&[]).replace("scope=openid+profile+groups", "scope=groups"),
        )
        .await;
        let plain = exchange(&h, &code).await.tokens();
        let reply = userinfo(&h, Some(plain.access_token.as_str())).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN);

        // A user disabled after issuance, and an expired token, get nothing.
        h.server.directory.put_user(User {
            name: "alice".into(),
            subject: "uid-alice".into(),
            username: "alice".into(),
            disabled: true,
            ..User::default()
        });
        assert_eq!(
            userinfo(&h, Some(access)).await.status,
            StatusCode::UNAUTHORIZED
        );
        h.clock.advance(3600);
        assert_eq!(
            userinfo(&h, Some(access)).await.status,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn userinfo_rejects_deleted_and_recreated_users() {
        let h = harness().await;
        let code = sign_in(&h, "alice", &kubectl_authorize(&[])).await;
        let tokens = exchange(&h, &code).await.tokens();
        let access = tokens.access_token.as_str();
        assert_eq!(userinfo(&h, Some(access)).await.status, StatusCode::OK);

        h.server.directory.remove_user("alice");
        assert_eq!(
            userinfo(&h, Some(access)).await.status,
            StatusCode::UNAUTHORIZED
        );

        // Reusing the original name for a different UID must not expose its claims.
        h.server.directory.put_user(User {
            name: "alice".into(),
            subject: "uid-recreated".into(),
            username: "replacement".into(),
            ..User::default()
        });
        let reply = userinfo(&h, Some(access)).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert_eq!(reply.body.as_slice(), b"");
    }

    #[tokio::test]
    async fn a_session_left_from_a_removed_user_does_not_refresh_as_a_new_user_of_that_name() {
        let h = harness().await;
        let token = exchange(&h, &sign_in(&h, "alice", &kubectl_authorize(&[])).await)
            .await
            .tokens()
            .refresh_token
            .unwrap();
        // Remove alice but not her session, then give the name to a new person.
        h.server.directory.remove_user("alice");
        h.server.directory.put_user(User {
            name: "alice".into(),
            subject: "uid-recreated".into(),
            username: "alice".into(),
            ..User::default()
        });
        assert_eq!(refresh(&h, &token).await.error(), "invalid_grant");
    }

    #[tokio::test]
    async fn userinfo_rejects_unknown_and_ambiguous_subjects() {
        let h = harness().await;
        let code = sign_in(&h, "alice", &kubectl_authorize(&[])).await;
        let tokens = exchange(&h, &code).await.tokens();
        let access = tokens.access_token.as_str();
        let (_, mut claims) = verify(&h, access, "kubernetes");
        let keys = h.server.keys.borrow().clone().unwrap();
        let key = keys.signer(Algorithm::Es384, h.clock.now()).unwrap();

        // An otherwise valid signed token for an absent subject never yields claims.
        "uid-unknown".clone_into(&mut claims.sub);
        let unknown = zeabur_identity_keys::jws::sign_compact(&key, "at+jwt", &claims).unwrap();
        let reply = userinfo(&h, Some(&unknown)).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert_eq!(reply.body.as_slice(), b"");

        // Ambiguous backend answers fail closed rather than choosing an arbitrary user.
        h.server.directory.put_user(User {
            name: "duplicate".into(),
            subject: "uid-alice".into(),
            username: "private-duplicate-username".into(),
            ..User::default()
        });
        let reply = userinfo(&h, Some(access)).await;
        assert_eq!(reply.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(reply.body.as_slice(), b"");
    }

    #[tokio::test]
    async fn signing_failures_never_report_issuance_success() {
        // Both missing key publication and a clock before signer activation fail code issuance.
        for user in ["alice", "carol"] {
            for missing in [false, true] {
                let h = harness().await;
                if missing {
                    h.keys_sender.send(None).unwrap();
                } else {
                    h.clock.0.store(START - 1, Ordering::SeqCst);
                }
                let code = sign_in_with(&h, user, &kubectl_authorize(&[]), PASSKEY).await;
                let reply = exchange(&h, &code).await;
                let reason = if missing {
                    "temporarily_unavailable"
                } else {
                    "server_error"
                };
                assert_eq!(reply.error(), reason);
                let user = stored_user(&h, user).await;
                assert_eq!(h.server.grants.list(&user).await.unwrap(), []);
                let events = audit_outcomes(&h, "oauth.code_exchange", &["failure"]);
                assert_eq!(events[0].field("reason"), Some(reason));
                assert_eq!(events[0].field("client"), Some("kubectl"));
                assert!(!events[0].fields.contains_key("user"));
                let operational = if missing {
                    "keys_unavailable"
                } else {
                    "no_active_signer"
                };
                assert!(h.capture.records().iter().any(|record| {
                    matches!(
                        Some(record.target.as_str()),
                        Some("zeabur_identity_oauth::endpoints" | "zeabur_identity_oauth::tokens")
                    ) && record.field("reason") == Some(operational)
                }));
                assert_no_secrets(&h, &[&code]);
            }
        }
    }

    #[tokio::test]
    async fn the_same_refresh_token_works_when_signing_keys_return() {
        let h = harness().await;
        let code = sign_in(&h, "alice", &kubectl_authorize(&[])).await;
        let issued = exchange(&h, &code).await.tokens();
        let token = issued.refresh_token.as_deref().unwrap();
        let keys = h.server.keys.borrow().clone();
        h.keys_sender.send(None).unwrap();
        assert_eq!(refresh(&h, token).await.error(), "temporarily_unavailable");
        h.keys_sender.send(keys).unwrap();
        let rotated = tokens_of(&refresh(&h, token).await);
        assert_ne!(refresh_token(&rotated), token);
        let events = audit_outcomes(&h, "oauth.refresh", &["failure", "success"]);
        assert_eq!(events[0].field("reason"), Some("temporarily_unavailable"));
        assert_no_secrets(
            &h,
            &[
                &code,
                token,
                issued.access_token.as_str(),
                issued.id_token.as_deref().unwrap(),
            ],
        );
    }

    #[tokio::test]
    async fn detection_and_revocation_failures_do_not_claim_deletion() {
        for detection in ["code", "refresh", "binding", "revoke"] {
            let h = harness().await;
            let code = sign_in(&h, "alice", &kubectl_authorize(&[])).await;
            let issued = exchange(&h, &code).await.tokens();
            let token = issued.refresh_token.as_deref().unwrap();
            let mut secrets = vec![code.clone(), token.to_owned()];
            h.server.grants.fail_revoke.store(true, Ordering::SeqCst);
            let (reply, operation, client) = match detection {
                "code" => (exchange(&h, &code).await, "oauth.code_exchange", "kubectl"),
                "refresh" => {
                    let rotated = refresh(&h, token).await.tokens();
                    secrets.extend([
                        rotated.refresh_token.clone().unwrap(),
                        rotated.access_token.clone(),
                        rotated.id_token.clone().unwrap(),
                    ]);
                    (refresh(&h, token).await, "oauth.refresh", "kubectl")
                }
                "binding" => (
                    post(
                        &h.app,
                        "/token",
                        &[("grant_type", "refresh_token"), ("refresh_token", token)],
                        Some(("web", WEB_SECRET)),
                    )
                    .await,
                    "oauth.refresh",
                    "web",
                ),
                "revoke" => (
                    post(
                        &h.app,
                        "/revoke",
                        &[("token", token), ("client_id", "kubectl")],
                        None,
                    )
                    .await,
                    "oauth.revocation_request",
                    "kubectl",
                ),
                _ => unreachable!(),
            };
            assert_eq!(reply.error(), "server_error");
            let expected = if matches!(detection, "code" | "refresh") {
                vec!["success", "failure"]
            } else {
                vec!["failure"]
            };
            let events = audit_outcomes(&h, operation, &expected);
            let failed = events.last().unwrap();
            let reason = match detection {
                "code" => "code_reused",
                "refresh" => "refresh_reused",
                "binding" => "client_mismatch",
                "revoke" => "server_error",
                _ => unreachable!(),
            };
            assert_eq!(failed.field("reason"), Some(reason));
            assert!(!failed.fields.contains_key("user"));
            assert_eq!(failed.field("client"), Some(client));
            assert!(h.capture.records().iter().any(|record| {
                record.target == "zeabur_identity_oauth::endpoints"
                    && record.field("reason") == Some("storage_failed")
            }));
            assert_no_secrets(&h, &secrets.iter().map(String::as_str).collect::<Vec<_>>());
            let family = zeabur_identity_oauth::refresh::RefreshToken::parse(token).unwrap();
            assert!(
                h.server.grants.get(family.grant()).await.unwrap().is_some(),
                "failed deletion must leave the family in storage"
            );
            assert_no_secrets(
                &h,
                &[
                    issued.access_token.as_str(),
                    issued.id_token.as_deref().unwrap(),
                ],
            );
        }
    }

    #[tokio::test]
    async fn token_and_revoke_failures_preserve_basic_challenges_and_unknown_identity() {
        for path in ["/token", "/revoke"] {
            let h = harness().await;
            let reply = post(
                &h.app,
                path,
                &[
                    ("grant_type", "authorization_code"),
                    ("code", "unverified-code-sentinel"),
                    ("token", "unverified-token-sentinel"),
                ],
                Some(("web", "wrong-client-secret-sentinel")),
            )
            .await;
            assert_eq!(reply.error(), "invalid_client");
            assert_eq!(
                reply.headers[header::WWW_AUTHENTICATE],
                r#"Basic realm="zeabur-identity""#
            );
            let event = if path == "/token" {
                "oauth.code_exchange"
            } else {
                "oauth.revocation_request"
            };
            let events = audit_outcomes(&h, event, &["failure"]);
            assert_eq!(events[0].field("reason"), Some("invalid_client"));
            for identity in ["client", "user", "subject"] {
                assert!(!events[0].fields.contains_key(identity));
            }
            assert_no_secrets(
                &h,
                &[
                    "unverified-code-sentinel",
                    "unverified-token-sentinel",
                    "wrong-client-secret-sentinel",
                    &STANDARD.encode("web:wrong-client-secret-sentinel"),
                ],
            );
        }
    }

    #[tokio::test]
    async fn revocation_failures_cover_form_parsing_and_missing_token() {
        let h = harness().await;
        let request = Request::builder()
            .method(Method::POST)
            .uri("/revoke")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "token": "non-form-token-sentinel" }).to_string(),
            ))
            .unwrap();
        assert_eq!(send(&h.app, request).await.error(), "invalid_request");
        let duplicate = post(
            &h.app,
            "/revoke",
            &[
                ("token", "first-token-sentinel"),
                ("token", "second-token-sentinel"),
                ("client_id", "kubectl"),
            ],
            None,
        )
        .await;
        assert_eq!(duplicate.error(), "invalid_request");
        assert_eq!(
            post(&h.app, "/revoke", &[("client_id", "kubectl")], None)
                .await
                .error(),
            "invalid_request"
        );
        let events = audit_outcomes(
            &h,
            "oauth.revocation_request",
            &["failure", "failure", "failure"],
        );
        assert_eq!(events[0].field("reason"), Some("not_form"));
        assert_eq!(events[1].field("reason"), Some("invalid_request"));
        assert_eq!(events[2].field("reason"), Some("invalid_request"));
        assert!(!events[0].fields.contains_key("client"));
        assert!(!events[1].fields.contains_key("client"));
        assert_eq!(events[2].field("client"), Some("kubectl"));
        assert_no_secrets(
            &h,
            &[
                "non-form-token-sentinel",
                "first-token-sentinel",
                "second-token-sentinel",
            ],
        );
    }

    #[tokio::test]
    async fn token_endpoint_rejects_malformed_requests() {
        let h = harness().await;
        let reply = post(
            &h.app,
            "/token",
            &[("grant_type", "password"), ("client_id", "kubectl")],
            None,
        )
        .await;
        // RFC 6749 §5.2: a grant type the server does not support. Grant type names are
        // compared exactly.
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        assert_eq!(reply.error(), "unsupported_grant_type");
        assert_eq!(
            reply.json::<ErrorBody>().error_description.as_deref(),
            Some(
                "This grant_type is not supported. Use authorization_code, refresh_token or \
                 urn:ietf:params:oauth:grant-type:device_code."
            )
        );
        let reply = post(
            &h.app,
            "/token",
            &[("grant_type", "Refresh_Token"), ("client_id", "kubectl")],
            None,
        )
        .await;
        assert_eq!(reply.error(), "unsupported_grant_type");
        let reply = post(&h.app, "/token", &[("client_id", "kubectl")], None).await;
        assert_eq!(reply.error(), "invalid_request");
        let request = Request::builder()
            .method(Method::POST)
            .uri("/token")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .unwrap();
        assert_eq!(send(&h.app, request).await.status, StatusCode::BAD_REQUEST);
        let duplicate = post(
            &h.app,
            "/token",
            &[
                ("grant_type", "authorization_code"),
                ("grant_type", "refresh_token"),
                ("code", "duplicate-form-code-sentinel"),
                ("client_id", "kubectl"),
            ],
            None,
        )
        .await;
        assert_eq!(duplicate.error(), "invalid_request");
        let events = audit_outcomes(
            &h,
            "oauth.token_request",
            &["failure", "failure", "failure", "failure", "failure"],
        );
        assert_eq!(events[0].field("reason"), Some("unsupported_grant_type"));
        assert_eq!(events[0].field("client"), Some("kubectl"));
        assert_eq!(events[1].field("reason"), Some("unsupported_grant_type"));
        assert_eq!(events[2].field("reason"), Some("invalid_request"));
        assert_eq!(events[3].field("reason"), Some("not_form"));
        assert!(!events[3].fields.contains_key("client"));
        assert!(!events[4].fields.contains_key("client"));
        assert_no_secrets(&h, &["password", "duplicate-form-code-sentinel"]);
    }

    /// RFC 8628 §3.2.
    #[derive(Debug, Deserialize)]
    struct DeviceAuthorization {
        device_code: String,
        user_code: String,
        verification_uri: String,
        verification_uri_complete: String,
        expires_in: u64,
        interval: u64,
    }

    const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

    async fn device_authorization(h: &Harness, form: &[(&str, &str)]) -> Reply {
        post(&h.app, "/device_authorization", form, None).await
    }

    async fn start_device(h: &Harness) -> DeviceAuthorization {
        let reply =
            device_authorization(h, &[("client_id", "kubectl"), ("scope", "openid groups")]).await;
        assert_eq!(
            reply.status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&reply.body)
        );
        assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store");
        reply.json()
    }

    async fn poll(h: &Harness, client: &str, device_code: &str) -> Reply {
        post(
            &h.app,
            "/token",
            &[
                ("grant_type", DEVICE_GRANT),
                ("device_code", device_code),
                ("client_id", client),
            ],
            None,
        )
        .await
    }

    fn passkey_auth(h: &Harness, user: &str, amr: &[&str]) -> Authentication {
        Authentication {
            user: user.into(),
            subject: format!("uid-{user}"),
            auth_time: h.clock.now(),
            amr: amr.iter().map(|m| (*m).to_owned()).collect(),
            credential: Some(CREDENTIAL.into()),
            credential_version: passkey_version(h),
            user_verified: true,
            device_bound: false,
        }
    }

    /// Enters `user_code` on the verification page and signs in as `auth`. Returns the approval
    /// ticket from the page's fragment.
    async fn sign_in_for_device(h: &Harness, user_code: &str, auth: Authentication) -> String {
        let Begin::SignIn { sealed_flow, .. } =
            device_flow::begin(&h.server, user_code, None).unwrap()
        else {
            panic!("the user code was not found");
        };
        let location = complete_authorization(&h.server, &sealed_flow, auth)
            .await
            .unwrap();
        location
            .strip_prefix("/device#approval=")
            .expect("the ticket goes in the fragment")
            .to_owned()
    }

    #[tokio::test]
    async fn the_device_grant_issues_tokens_once_after_approval() {
        let h = harness().await;
        let device = start_device(&h).await;
        assert_eq!(device.verification_uri, format!("{ISSUER}/device"));
        assert_eq!(
            device.verification_uri_complete,
            format!("{ISSUER}/device?user_code={}", device.user_code)
        );
        assert_eq!(device.expires_in, Lifetimes::DEFAULT.device.as_secs());
        assert_eq!(device.interval, 5);

        let reply = poll(&h, "kubectl", &device.device_code).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        assert_eq!(reply.error(), "authorization_pending");
        assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store");

        // §6.1: the user may type the code in lower case and without the dash.
        let typed = device.user_code.replace('-', "").to_lowercase();
        let ticket = sign_in_for_device(&h, &typed, passkey_auth(&h, "alice", PASSKEY)).await;
        let (approval, grant) = device_flow::open(&h.server, &ticket).unwrap();
        assert_eq!(approval.authentication.user, "alice");
        assert_eq!(grant.request.client_id, "kubectl");
        assert_eq!(grant.request.audience, "kubernetes");
        assert_eq!(grant.user_code, device.user_code);
        device_flow::decide(&h.server, &ticket, true).await.unwrap();
        assert_eq!(
            device_flow::decide(&h.server, &ticket, false).await,
            Err(NotPending),
            "only the first decision counts"
        );

        h.clock.advance(5);
        let tokens = tokens_of(&poll(&h, "kubectl", &device.device_code).await);
        let (_, claims) = verify(&h, &tokens.access_token, "kubernetes");
        assert_eq!(claims.sub, "uid-alice");
        assert_eq!(claims.client_id.as_deref(), Some("kubectl"));
        assert_eq!(tokens.scope.as_deref(), Some("openid groups"));
        let id_token = tokens.id_token.as_deref().unwrap();
        assert_eq!(verify(&h, id_token, "kubectl").1.nonce, None);
        assert_eq!(
            tokens.expires_in,
            Lifetimes::DEFAULT.access_token.as_secs(),
            "the lifetimes of the authorization code flow"
        );
        tokens_of(&refresh(&h, refresh_token(&tokens)).await);

        h.clock.advance(5);
        assert_eq!(
            poll(&h, "kubectl", &device.device_code).await.error(),
            "invalid_grant",
            "a device code is redeemed once"
        );
        assert!(device_flow::open(&h.server, &ticket).is_none());
        let events = audit_outcomes(&h, "oauth.device_code", &["success", "failure"]);
        assert_eq!(events[0].field("user"), Some("alice"));
        assert_eq!(events[1].field("reason"), Some("invalid_grant"));
        assert_no_secrets(&h, &[&device.device_code, &ticket]);
    }

    #[tokio::test]
    async fn the_device_grant_reports_denial_and_expiry() {
        let h = harness().await;
        let denied = start_device(&h).await;
        let ticket =
            sign_in_for_device(&h, &denied.user_code, passkey_auth(&h, "alice", PASSKEY)).await;
        device_flow::decide(&h.server, &ticket, false)
            .await
            .unwrap();
        assert_eq!(
            poll(&h, "kubectl", &denied.device_code).await.error(),
            "access_denied"
        );
        h.clock.advance(5);
        assert_eq!(
            poll(&h, "kubectl", &denied.device_code).await.error(),
            "invalid_grant"
        );

        let expired = start_device(&h).await;
        let ticket =
            sign_in_for_device(&h, &expired.user_code, passkey_auth(&h, "alice", PASSKEY)).await;
        h.clock.advance(expired.expires_in);
        assert!(
            device_flow::open(&h.server, &ticket).is_none(),
            "an expired grant is not shown"
        );
        assert_eq!(
            device_flow::decide(&h.server, &ticket, true).await,
            Err(NotPending),
            "an expired grant cannot be approved"
        );
        assert_eq!(
            device_flow::begin(&h.server, &expired.user_code, None).unwrap(),
            Begin::NotFound
        );
        assert_eq!(
            poll(&h, "kubectl", &expired.device_code).await.error(),
            "expired_token"
        );
    }

    #[tokio::test]
    async fn a_device_code_is_bound_to_its_client() {
        let h = harness().await;
        let device = start_device(&h).await;
        let ticket =
            sign_in_for_device(&h, &device.user_code, passkey_auth(&h, "alice", PASSKEY)).await;
        device_flow::decide(&h.server, &ticket, true).await.unwrap();
        let reply = post(
            &h.app,
            "/token",
            &[
                ("grant_type", DEVICE_GRANT),
                ("device_code", &device.device_code),
            ],
            Some(("web", WEB_SECRET)),
        )
        .await;
        assert_eq!(reply.error(), "invalid_grant");
        assert_eq!(
            poll(&h, "kubectl", &device.device_code).await.status,
            StatusCode::OK,
            "another client's attempt neither redeemed nor burnt the code"
        );
    }

    #[tokio::test]
    async fn polling_too_fast_slows_the_client_down() {
        let h = harness().await;
        let device = start_device(&h).await;
        assert_eq!(
            poll(&h, "kubectl", &device.device_code).await.error(),
            "authorization_pending"
        );
        h.clock.advance(1);
        assert_eq!(
            poll(&h, "kubectl", &device.device_code).await.error(),
            "slow_down"
        );
        // RFC 8628 §3.5: the interval is now 10 seconds.
        h.clock.advance(5);
        assert_eq!(
            poll(&h, "kubectl", &device.device_code).await.error(),
            "slow_down"
        );
        h.clock.advance(15);
        assert_eq!(
            poll(&h, "kubectl", &device.device_code).await.error(),
            "authorization_pending"
        );
        assert!(
            h.capture
                .records()
                .iter()
                .all(|record| record.field("event") != Some("oauth.device_code")),
            "waiting is not audited as a failure"
        );
    }

    #[tokio::test]
    async fn concurrent_polls_redeem_an_approval_once() {
        let h = harness().await;
        let device = start_device(&h).await;
        let ticket =
            sign_in_for_device(&h, &device.user_code, passkey_auth(&h, "alice", PASSKEY)).await;
        device_flow::decide(&h.server, &ticket, true).await.unwrap();
        let barrier = Arc::new(Barrier::new(64));
        let tasks: Vec<_> = (0..64)
            .map(|_| {
                let app = h.app.clone();
                let code = device.device_code.clone();
                let barrier = Arc::clone(&barrier);
                tokio::spawn(async move {
                    barrier.wait().await;
                    post(
                        &app,
                        "/token",
                        &[
                            ("grant_type", DEVICE_GRANT),
                            ("device_code", &code),
                            ("client_id", "kubectl"),
                        ],
                        None,
                    )
                    .await
                    .status
                })
            })
            .collect();
        let mut issued = 0;
        for task in tasks {
            if task.await.unwrap() == StatusCode::OK {
                issued += 1;
            }
        }
        assert_eq!(issued, 1);
        assert_eq!(
            h.server
                .grants
                .list(&stored_user(&h, "alice").await)
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn guessing_user_codes_is_held_after_ten_misses() {
        let h = harness().await;
        let device = start_device(&h).await;
        let ip = Some("192.0.2.7".parse().unwrap());
        for _ in 0..10 {
            assert_eq!(
                device_flow::begin(&h.server, "BBBB-BBBB", ip).unwrap(),
                Begin::NotFound
            );
        }
        assert_eq!(
            device_flow::begin(&h.server, &device.user_code, ip).unwrap(),
            Begin::Held,
            "not even the right code is looked up"
        );
        assert!(matches!(
            device_flow::begin(
                &h.server,
                &device.user_code,
                Some("192.0.2.8".parse().unwrap())
            )
            .unwrap(),
            Begin::SignIn { .. }
        ));
    }

    #[tokio::test]
    async fn an_admin_approval_follows_the_admin_sign_in_level() {
        let h = harness().await;
        set_account_type(&h, "carol", AccountType::Regular).await;
        let device = start_device(&h).await;
        let ticket =
            sign_in_for_device(&h, &device.user_code, passkey_auth(&h, "carol", &["pwd"])).await;
        device_flow::decide(&h.server, &ticket, true).await.unwrap();
        set_account_type(&h, "carol", AccountType::Admin).await;
        assert_eq!(
            poll(&h, "kubectl", &device.device_code).await.error(),
            "invalid_grant"
        );
        let events = audit_outcomes(&h, "oauth.device_code", &["failure"]);
        assert_eq!(events[0].field("reason"), Some("TwoFactor"));
    }

    #[tokio::test]
    async fn access_tokens_leave_out_name_without_a_display_name() {
        let h = harness().await;
        for (user, display_name) in [("dave", None), ("erin", Some(String::new()))] {
            h.server.directory.put_user(User {
                name: user.into(),
                subject: format!("uid-{user}"),
                username: user.into(),
                display_name,
                groups: vec![],
                disabled: false,
                account_type: AccountType::Regular,
            });
            let reply = get(&h.app, &kubectl_authorize(&[])).await;
            let auth = passkey_auth(&h, user, &["swk"]);
            let location = complete_authorization(&h.server, &flow_cookie(&reply), auth)
                .await
                .unwrap();
            let code = param(&location, "code").unwrap();
            let body = exchange(&h, &code).await.tokens();
            let (_, at) = verify(&h, body.access_token.as_str(), "kubernetes");
            assert_eq!(at.preferred_username.as_deref(), Some(user));
            assert!(at.name.is_none(), "{user}: {at:?}");
        }
    }

    #[tokio::test]
    async fn only_registered_clients_use_the_device_grant() {
        let h = harness().await;
        h.server.directory.put_client(Client {
            uid: "uid-browser".into(),
            grant_types: vec![GrantType::AuthorizationCode],
            id: "browser-only".into(),
            display_name: None,
            kind: ClientType::Public,
            redirect_uris: vec![KUBECTL_REDIRECT.into()],
            audiences: vec![],
            secret_hash: None,
            id_token_alg: Algorithm::Es384,
            home_url: None,
        });
        let reply = device_authorization(&h, &[("client_id", "browser-only")]).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        assert_eq!(reply.error(), "unauthorized_client");
        let device = start_device(&h).await;
        assert_eq!(
            poll(&h, "browser-only", &device.device_code).await.error(),
            "invalid_grant"
        );
        assert_eq!(
            device_authorization(&h, &[("client_id", "nobody")])
                .await
                .error(),
            "invalid_client"
        );
    }

    #[tokio::test]
    async fn the_device_authorization_endpoint_validates_its_request() {
        let h = harness().await;
        let reply = device_authorization(
            &h,
            &[
                ("client_id", "kubectl"),
                ("resource", "https://elsewhere.example"),
            ],
        )
        .await;
        assert_eq!(reply.error(), "invalid_target");
        let reply = device_authorization(
            &h,
            &[
                ("client_id", "kubectl"),
                ("scope", "openid"),
                ("scope", "groups"),
            ],
        )
        .await;
        assert_eq!(
            reply.error(),
            "invalid_request",
            "RFC 8628 §3.1: no repeats"
        );
        let reply = send(
            &h.app,
            Request::builder()
                .method(Method::POST)
                .uri("/device_authorization")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"client_id":"kubectl"}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(reply.error(), "invalid_request");
        let reply = device_authorization(
            &h,
            &[
                ("client_id", "kubectl"),
                ("scope", "openid unknown"),
                ("extra", "ignored"),
            ],
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK, "unknown values are ignored");
        let reply = poll(&h, "kubectl", "not-a-device-code").await;
        assert_eq!(reply.error(), "invalid_grant");
        let reply = post(
            &h.app,
            "/token",
            &[("grant_type", DEVICE_GRANT), ("client_id", "kubectl")],
            None,
        )
        .await;
        assert_eq!(reply.error(), "invalid_request");
    }

    #[tokio::test]
    async fn a_removed_credential_ends_the_code_and_the_session() {
        let h = harness().await;
        let issued = exchange(&h, &sign_in(&h, "alice", &kubectl_authorize(&[])).await)
            .await
            .tokens();
        let code = sign_in(&h, "alice", &kubectl_authorize(&[])).await;
        let stored = h.server.grants.memory.stored();
        h.server.grants.credentials.delete(CREDENTIAL);
        for reply in [
            exchange(&h, &code).await,
            refresh(&h, issued.refresh_token.as_deref().unwrap()).await,
        ] {
            assert_eq!(reply.status, StatusCode::BAD_REQUEST);
            assert_eq!(reply.error(), "invalid_grant");
        }
        assert_eq!(h.server.grants.memory.stored(), stored);
    }
}
