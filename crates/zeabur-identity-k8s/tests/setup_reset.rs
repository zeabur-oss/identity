//! Setup reset retries through the Kubernetes HTTP API and the real OAuth token endpoint.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::time::Duration;

    use axum::body::Body;
    use axum::extract::State;
    use axum::http::{Method, Request, StatusCode};
    use axum::response::{IntoResponse as _, Response};
    use axum::{Json, Router};
    use http_body_util::BodyExt as _;
    use k8s_openapi::ByteString;
    use k8s_openapi::api::core::v1::Secret;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ListMeta;
    use kube::Resource;
    use kube::api::{Api, ObjectMeta};
    use kube::core::{ObjectList, Status, TypeMeta};
    use serde::{Deserialize, Serialize};
    use tokio::sync::Mutex;
    use tower::ServiceExt as _;
    use zeabur_identity_api::client::{ClientType, GrantType};
    use zeabur_identity_api::credential::{Credential, CredentialKind, CredentialSpec, Passkey};
    use zeabur_identity_api::grant::{Grant, GrantSpec};
    use zeabur_identity_api::invitation::{Invitation, InvitationSpec};
    use zeabur_identity_api::user::{AccountType as UserAccountType, User as UserObject, UserSpec};
    use zeabur_identity_core::account::AccountType;
    use zeabur_identity_core::clock::{Clock, UnixTime};
    use zeabur_identity_core::config::BaseUrl;
    use zeabur_identity_core::crypto::Sealer;
    use zeabur_identity_k8s::grants::KubeGrantStore;
    use zeabur_identity_k8s::setup::{KubeSetupStore, issue_setup_link};
    use zeabur_identity_keys::Algorithm;
    use zeabur_identity_keys::manager::KeyManager;
    use zeabur_identity_keys::rotation::RotationPolicy;
    use zeabur_identity_keys::store::MemoryKeyStore;
    use zeabur_identity_oauth::endpoints::router;
    use zeabur_identity_oauth::refresh::RefreshToken;
    use zeabur_identity_oauth::{AuthorizationServer, Lifetimes, OneTimeIds};
    use zeabur_identity_store::{
        Client, Consume, GrantStore as _, MemoryDirectory, MemorySetupStore, SetupStore, User,
    };

    #[derive(Clone, Copy)]
    struct FixedClock;

    impl Clock for FixedClock {
        fn now(&self) -> UnixTime {
            UnixTime::from_secs(1_800_000_000)
        }
    }

    struct Backend {
        user: UserObject,
        credentials: bool,
        /// Reading a credential by name fails.
        unreadable: bool,
        invitation: Option<Invitation>,
        grant: Option<Grant>,
        /// The collection whose next deletion fails once.
        fail: Option<&'static str>,
        /// What was deleted, by collection, in order.
        deletes: Vec<&'static str>,
        secret: Option<Secret>,
    }

    fn ok<T: Serialize>(value: &T) -> Response {
        (StatusCode::OK, Json(value)).into_response()
    }

    /// A `Status` with the `kind` that clients look for.
    #[derive(Serialize)]
    struct StatusBody {
        #[serde(flatten)]
        types: TypeMeta,
        #[serde(flatten)]
        status: Status,
    }

    fn status_body(status: Status) -> StatusBody {
        StatusBody {
            types: TypeMeta {
                api_version: "v1".into(),
                kind: "Status".into(),
            },
            status,
        }
    }

    fn status(code: StatusCode, reason: &str) -> Response {
        (
            code,
            Json(status_body(
                Status::failure(reason, reason).with_code(code.as_u16()),
            )),
        )
            .into_response()
    }

    fn alice() -> UserObject {
        let mut user = UserObject::new(
            "alice",
            UserSpec {
                username: "alice".into(),
                account_type: UserAccountType::Admin,
                ..UserSpec::default()
            },
        );
        user.metadata.uid = Some("uid-alice".into());
        user
    }

    fn old_credential() -> Credential {
        let mut object = Credential::new(
            "old",
            CredentialSpec {
                user: "alice".into(),
                kind: CredentialKind::Passkey(Passkey {
                    credential_id: "YWJj".into(),
                    record: "{}".into(),
                    backup_eligible: false,
                    aaguid: None,
                    label: None,
                }),
            },
        );
        object.metadata.uid = Some("uid-old".into());
        object.metadata.generation = Some(1);
        object
    }

    fn delete(state: &mut Backend, target: &str, bytes: &[u8]) -> Response {
        let (collection, uid) = match target {
            "invite" => ("invitations", "uid-invite"),
            "old" => ("credentials", "uid-old"),
            name if Some(name)
                == state
                    .grant
                    .as_ref()
                    .and_then(|g| g.metadata.name.as_deref()) =>
            {
                ("grants", "uid-grant")
            }
            _ => panic!("unexpected deletion: {target}"),
        };
        let options: k8s_openapi::apimachinery::pkg::apis::meta::v1::DeleteOptions =
            serde_json::from_slice(bytes).unwrap();
        assert_eq!(options.preconditions.unwrap().uid.as_deref(), Some(uid));
        state.deletes.push(collection);
        if state.fail == Some(collection) {
            state.fail = None;
            return status(StatusCode::INTERNAL_SERVER_ERROR, "InternalError");
        }
        match collection {
            "invitations" => state.invitation = None,
            "credentials" => state.credentials = false,
            _ => state.grant = None,
        }
        ok(&status_body(Status::success()))
    }

    async fn kubernetes(
        State(state): State<Arc<Mutex<Backend>>>,
        request: Request<Body>,
    ) -> Response {
        let method = request.method().clone();
        let path = request.uri().path().to_owned();
        let query = request.uri().query().unwrap_or_default().to_owned();
        let bytes = request.into_body().collect().await.unwrap().to_bytes();
        let mut state = state.lock().await;
        let target = path.rsplit('/').next().unwrap();
        if method == Method::GET
            && matches!(target, "credentials" | "invitations" | "grants")
            && !query.contains("fieldSelector=")
        {
            assert!(query.contains("labelSelector=identity.zeabur.com%2Fuser%3Dalice"));
        }
        match (method, target) {
            (Method::DELETE, "zeabur-identity-setup") => {
                let Some(secret) = &state.secret else {
                    return status(StatusCode::NOT_FOUND, "NotFound");
                };
                let options: k8s_openapi::apimachinery::pkg::apis::meta::v1::DeleteOptions =
                    serde_json::from_slice(&bytes).unwrap();
                let guard = options.preconditions.unwrap();
                if guard.uid != secret.metadata.uid
                    || guard.resource_version != secret.metadata.resource_version
                {
                    return status(StatusCode::CONFLICT, "Conflict");
                }
                state.secret = None;
                ok(&status_body(Status::success()))
            }
            (Method::GET, "invite") => state
                .invitation
                .as_ref()
                .map_or_else(|| status(StatusCode::NOT_FOUND, "NotFound"), ok),
            (Method::GET, "alice") => ok(&state.user),
            (Method::GET, "credentials") => ok(&ObjectList {
                types: TypeMeta {
                    api_version: "identity.zeabur.com/v1alpha1".into(),
                    kind: "CredentialList".into(),
                },
                metadata: ListMeta::default(),
                items: if state.credentials {
                    vec![old_credential()]
                } else {
                    Vec::new()
                },
            }),
            (Method::GET, "invitations") => ok(&ObjectList {
                types: TypeMeta::list::<Invitation>(),
                metadata: ListMeta::default(),
                items: state.invitation.iter().cloned().collect(),
            }),
            (Method::GET, "grants") => ok(&ObjectList {
                types: TypeMeta::list::<Grant>(),
                metadata: ListMeta::default(),
                items: state.grant.iter().cloned().collect(),
            }),
            (Method::DELETE, target) => delete(&mut state, target, &bytes),
            (Method::GET, "old") if state.unreadable => {
                status(StatusCode::INTERNAL_SERVER_ERROR, "InternalError")
            }
            (Method::GET, "old") if state.credentials => ok(&old_credential()),
            (Method::GET, "old") => status(StatusCode::NOT_FOUND, "NotFound"),
            (Method::GET, "zeabur-identity-setup") => state
                .secret
                .as_ref()
                .map_or_else(|| status(StatusCode::NOT_FOUND, "NotFound"), ok),
            (Method::PUT, "zeabur-identity-setup") | (Method::POST, "secrets") => {
                let mut secret: Secret = serde_json::from_slice(&bytes).unwrap();
                secret.metadata.uid = Some("uid-setup".into());
                secret.metadata.resource_version = Some("2".into());
                state.secret = Some(secret);
                ok(&state.secret)
            }
            // The event is echoed as sent.
            (Method::POST, "events") => (
                StatusCode::CREATED,
                [(axum::http::header::CONTENT_TYPE, "application/json")],
                bytes,
            )
                .into_response(),
            (Method::PUT, "status") if path.contains("/grants/") => {
                let mut grant: Grant = serde_json::from_slice(&bytes).unwrap();
                grant.metadata.resource_version = Some("2".into());
                state.grant = Some(grant.clone());
                ok(&grant)
            }
            (Method::GET, _) if path.contains("/grants/") => state
                .grant
                .as_ref()
                .map_or_else(|| status(StatusCode::NOT_FOUND, "NotFound"), ok),
            unexpected => panic!("unexpected Kubernetes request: {unexpected:?} {path}"),
        }
    }

    /// The members of the token endpoint's reply that the tests read.
    #[derive(Debug, Deserialize)]
    struct TokenReply {
        refresh_token: Option<String>,
        error: Option<String>,
    }

    async fn refresh(app: &Router, token: &str) -> (StatusCode, TokenReply) {
        let form = form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("grant_type", "refresh_token"),
                ("client_id", "kubectl"),
                ("refresh_token", token),
            ])
            .finish();
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/token")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(form))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    async fn oauth_app(client: kube::Client, issuer: BaseUrl) -> Router {
        let directory = MemoryDirectory::default();
        directory.put_client(Client {
            uid: "uid-client".into(),
            grant_types: GrantType::DEFAULT.to_vec(),
            id: "kubectl".into(),
            display_name: None,
            kind: ClientType::Public,
            redirect_uris: vec![],
            audiences: vec!["kubernetes".into()],
            secret_hash: None,
            id_token_alg: Algorithm::Es256,
            home_url: None,
        });
        directory.put_user(User {
            name: "alice".into(),
            subject: "uid-alice".into(),
            username: "alice".into(),
            display_name: None,
            groups: vec![],
            disabled: false,
            account_type: AccountType::Admin,
        });
        let keys = KeyManager::new(
            MemoryKeyStore::default(),
            FixedClock,
            RotationPolicy::DEFAULT,
        );
        keys.reconcile().await.unwrap();
        router(Arc::new(AuthorizationServer {
            issuer,
            lifetimes: Lifetimes::DEFAULT,
            directory,
            grants: KubeGrantStore::new(
                Api::namespaced(client.clone(), "test"),
                Api::namespaced(client, "test"),
            ),
            clock: FixedClock,
            keys: keys.subscribe(),
            sealer: Sealer::ephemeral().unwrap(),
            used_codes: OneTimeIds::default(),
            used_request_uris: OneTimeIds::default(),
            devices: zeabur_identity_oauth::device::DeviceGrants::default(),
        }))
    }

    fn stored_grant(name: &str, now: u64, token: &RefreshToken) -> Grant {
        let secs = i64::try_from(now).unwrap();
        let mut grant = Grant::new(
            name,
            GrantSpec {
                user: "alice".into(),
                client: "kubectl".into(),
                audience: "kubernetes".into(),
                auth_time: secs,
                scopes: vec!["openid".into()],
                amr: vec!["swk".into()],
                expires_at: secs + 3600,
                initial_idle_expires_at: secs + 3600,
                initial_hash: token.hash(),
                session_hash: Some(token.session_hash()),
                client_uid: Some("uid-client".into()),
                grant_type: Some(GrantType::AuthorizationCode),
                subject: Some("uid-alice".into()),
                credential: Some("old".into()),
                credential_version: Some("uid-old/1".into()),
                user_verified: false,
                device_bound: false,
            },
        );
        grant.metadata.resource_version = Some("1".into());
        grant
    }

    struct Case {
        now: UnixTime,
        token: RefreshToken,
        original_secret: Secret,
        state: Arc<Mutex<Backend>>,
        client: kube::Client,
        issuer: BaseUrl,
        app: Router,
    }

    /// A signed-in user on the token endpoint, over the simulated API.
    async fn case(credentials: bool, fail: Option<&'static str>) -> Case {
        let now = FixedClock.now();
        let name = format!("g-{}", "a".repeat(64));
        let token = RefreshToken::parse(&format!("{name}.{0}.{0}", "A".repeat(43))).unwrap();
        let original_secret = Secret {
            metadata: ObjectMeta {
                name: Some("zeabur-identity-setup".into()),
                resource_version: Some("1".into()),
                ..ObjectMeta::default()
            },
            data: Some(BTreeMap::from([(
                "old".to_owned(),
                ByteString(b"old".to_vec()),
            )])),
            ..Secret::default()
        };
        let mut grant = stored_grant(&name, now.as_secs(), &token);
        grant.metadata.uid = Some("uid-grant".into());
        let mut invitation = Invitation::new(
            "invite",
            InvitationSpec {
                user: "alice".into(),
                token_hash: zeabur_identity_api::token_hash(b"invite.secret"),
                expires_at: 1_800_003_600,
            },
        );
        invitation.metadata.uid = Some("uid-invite".into());
        invitation.metadata.resource_version = Some("1".into());
        invitation.metadata.owner_references = Some(vec![alice().owner_ref(&()).unwrap()]);
        let state = Arc::new(Mutex::new(Backend {
            user: alice(),
            credentials,
            unreadable: false,
            invitation: Some(invitation),
            fail,
            deletes: Vec::new(),
            secret: Some(original_secret.clone()),
            grant: Some(grant),
        }));
        let mock = Router::new()
            .fallback(kubernetes)
            .with_state(Arc::clone(&state));
        let client = kube::Client::new(mock, "test");
        let issuer = BaseUrl::parse("issuer", "https://login.example.com").unwrap();
        let app = oauth_app(client.clone(), issuer.clone()).await;
        Case {
            now,
            token,
            original_secret,
            state,
            client,
            issuer,
            app,
        }
    }

    /// What a reset deletes, in order.
    const fn deletions(credentials: bool) -> &'static [&'static str] {
        if credentials {
            &["invitations", "credentials", "grants"]
        } else {
            &["invitations", "grants"]
        }
    }

    async fn reset_case(credentials: bool, fail: Option<&'static str>) {
        let Case {
            now,
            token,
            original_secret,
            state,
            client,
            issuer,
            app,
        } = case(credentials, fail).await;
        let store = setup_store(&client);
        let open = store.load("invite.secret").await.unwrap().unwrap();
        let (status, body) = refresh(&app, &token.encode()).await;
        // Without its credential the session is over before the reset, which still deletes it.
        let current = if credentials {
            assert_eq!(status, StatusCode::OK, "{body:?}");
            body.refresh_token.unwrap()
        } else {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body:?}");
            token.encode()
        };
        if let Some(failing) = fail {
            assert!(
                issue_setup_link(
                    client.clone(),
                    "test",
                    &issuer,
                    "alice",
                    Duration::from_secs(600),
                    true,
                    now
                )
                .await
                .is_err()
            );
            let backend = state.lock().await;
            // Nothing after the failing collection is touched, and no link is written.
            let order = deletions(credentials);
            let reached = order.iter().position(|c| *c == failing).unwrap() + 1;
            assert_eq!(backend.deletes, order[..reached]);
            assert_eq!(backend.credentials, failing != "grants" && credentials);
            assert_eq!(backend.secret, Some(original_secret));
        }
        let link = issue_setup_link(
            client,
            "test",
            &issuer,
            "alice",
            Duration::from_secs(600),
            true,
            now,
        )
        .await
        .unwrap();
        assert!(
            link.url
                .starts_with("https://login.example.com/setup#token=")
        );
        let (status, body) = refresh(&app, &current).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body.error.as_deref(), Some("invalid_grant"));
        let backend = state.lock().await;
        // Invitations go first, so none survives to enrol a passkey after the reset; a retry
        // does every step again.
        let first = fail.map_or(0, |failing| {
            let order = deletions(credentials);
            order.iter().position(|c| *c == failing).unwrap() + 1
        });
        let left = credentials && fail != Some("grants");
        let expected = if fail == Some("grants") {
            &["grants"][..]
        } else {
            deletions(left)
        };
        assert_eq!(backend.deletes[first..], *expected);
        assert!(backend.invitation.is_none() && !backend.credentials);
        drop(backend);
        assert_eq!(store.consume(&open).await.unwrap(), Consume::AlreadyUsed);
        let presented = link.url.split_once("#token=").unwrap().1;
        let setup = store.load(presented).await.unwrap().unwrap();
        assert_eq!(setup.user_subject.as_deref(), Some("uid-alice"));
        assert_eq!(
            setup.token_hash,
            zeabur_identity_api::token_hash(presented.as_bytes())
        );
        assert_eq!(
            setup.expires_at,
            now.saturating_add(Duration::from_secs(600))
        );
        assert_eq!(store.consume(&setup).await.unwrap(), Consume::Consumed);
        assert_eq!(store.load(presented).await.unwrap(), None);
    }

    async fn replaced_link(store: &impl SetupStore, presented: &str, replace: impl AsyncFnOnce()) {
        let old = store.load(presented).await.unwrap().unwrap();
        if presented == "setup" {
            assert_eq!(store.consume(&old).await.unwrap(), Consume::Consumed);
        }
        replace().await;
        let fresh = store.load(presented).await.unwrap().unwrap();
        assert_eq!(store.consume(&old).await.unwrap(), Consume::AlreadyUsed);
        assert_eq!(store.load(presented).await.unwrap(), Some(fresh.clone()));
        assert_eq!(store.consume(&fresh).await.unwrap(), Consume::Consumed);
        assert_eq!(store.load(presented).await.unwrap(), None);
    }

    fn setup_store(client: &kube::Client) -> KubeSetupStore {
        KubeSetupStore::new(Api::namespaced(client.clone(), "test"))
            .with_invitations(Api::namespaced(client.clone(), "test"))
    }

    fn owner() -> User {
        User {
            name: "alice".into(),
            subject: "uid-alice".into(),
            ..User::default()
        }
    }

    #[tokio::test]
    async fn a_reissued_setup_link_has_its_own_version() {
        let case = case(false, None).await;
        let kube = setup_store(&case.client);
        let hash = zeabur_identity_api::token_hash(b"setup");
        let ttl = Duration::from_mins(10);
        let expires = zeabur_identity_k8s::setup::store_setup_token(
            case.client,
            "test",
            "alice",
            &hash,
            ttl,
            false,
            case.now,
        )
        .await
        .unwrap();
        let mut replacement = case.state.lock().await.secret.clone().unwrap();
        replacement.metadata.uid = Some("replacement".into());
        replaced_link(&kube, "setup", async || {
            case.state.lock().await.secret = Some(replacement);
        })
        .await;

        let memory = MemorySetupStore::default();
        let put = || memory.put(&owner(), &hash, expires);
        put();
        replaced_link(&memory, "setup", async || {
            put();
        })
        .await;
    }

    #[tokio::test]
    async fn a_replaced_invitation_has_its_own_version() {
        let case = case(false, None).await;
        let kube = setup_store(&case.client);
        let presented = "invite.secret";
        replaced_link(&kube, presented, async || {
            let mut backend = case.state.lock().await;
            let invitation = backend.invitation.as_mut().unwrap();
            invitation.metadata.resource_version = Some("2".into());
            drop(backend);
        })
        .await;

        let memory = MemorySetupStore::default();
        let hash = zeabur_identity_api::token_hash(presented.as_bytes());
        let put = || {
            memory.put_invitation(
                "invite",
                &owner(),
                &hash,
                UnixTime::from_secs(1_800_003_600),
            );
        };
        put();
        replaced_link(&memory, presented, async || {
            put();
        })
        .await;
    }

    #[tokio::test]
    async fn redeeming_a_setup_link_keeps_a_replacement_users_invitation() {
        let case = case(false, None).await;
        let store = setup_store(&case.client);
        let link = issue_setup_link(
            case.client,
            "test",
            &case.issuer,
            "alice",
            Duration::from_secs(600),
            false,
            case.now,
        )
        .await
        .unwrap();
        let mut replacement = alice();
        replacement.metadata.uid = Some("new-alice".into());
        case.state
            .lock()
            .await
            .invitation
            .as_mut()
            .unwrap()
            .metadata
            .owner_references = Some(vec![replacement.owner_ref(&()).unwrap()]);
        let token = link.url.split_once("#token=").unwrap().1;
        let setup = store.load(token).await.unwrap().unwrap();
        assert_eq!(store.consume(&setup).await.unwrap(), Consume::Consumed);
        assert!(case.state.lock().await.invitation.is_some());
    }

    #[tokio::test]
    async fn a_reset_with_the_old_uid_keeps_the_new_users_invitation_and_grant() {
        let case = case(true, None).await;
        let mut replacement = alice();
        replacement.metadata.uid = Some("new-alice".into());
        let owner = replacement.owner_ref(&()).unwrap();
        {
            let mut state = case.state.lock().await;
            state.invitation.as_mut().unwrap().metadata.owner_references =
                Some(vec![owner.clone()]);
            let grant = state.grant.as_mut().unwrap();
            grant.spec.subject = Some(owner.uid.clone());
            grant.metadata.owner_references = Some(vec![owner]);
            drop(state);
        }
        issue_setup_link(
            case.client,
            "test",
            &case.issuer,
            "alice",
            Duration::from_secs(600),
            true,
            case.now,
        )
        .await
        .unwrap();
        let state = case.state.lock().await;
        assert_eq!(state.deletes, ["credentials"]);
        assert!(state.invitation.is_some() && state.grant.is_some());
        drop(state);
    }

    #[tokio::test]
    async fn a_disabled_account_cannot_use_a_reset_link() {
        let case = case(true, None).await;
        case.state.lock().await.user.spec.disabled = true;
        let reset = issue_setup_link(
            case.client,
            "test",
            &case.issuer,
            "alice",
            Duration::from_mins(10),
            true,
            case.now,
        )
        .await;
        assert!(matches!(
            reset,
            Err(zeabur_identity_k8s::setup::LinkError::Disabled { .. })
        ));
        let state = case.state.lock().await;
        assert!(state.credentials && state.invitation.is_some() && state.grant.is_some());
        assert_eq!(state.secret, Some(case.original_secret));
    }

    #[tokio::test]
    async fn reset_retries_grant_deletion_after_credentials_are_gone() {
        reset_case(true, Some("grants")).await;
    }

    #[tokio::test]
    async fn reset_revokes_old_grants_without_credentials() {
        reset_case(false, None).await;
    }

    #[tokio::test]
    async fn reset_revokes_invitations_before_anything_else() {
        reset_case(true, Some("invitations")).await;
    }

    #[tokio::test]
    async fn a_refresh_while_the_credential_cannot_be_read_can_be_tried_again() {
        let case = case(true, None).await;
        let before = case
            .state
            .lock()
            .await
            .grant
            .as_ref()
            .unwrap()
            .status
            .clone();
        case.state.lock().await.unreadable = true;
        let (status, body) = refresh(&case.app, &case.token.encode()).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body.error.as_deref(), Some("server_error"));
        let after = case
            .state
            .lock()
            .await
            .grant
            .as_ref()
            .unwrap()
            .status
            .clone();
        assert_eq!(after, before);
        case.state.lock().await.unreadable = false;
        let (status, _) = refresh(&case.app, &case.token.encode()).await;
        assert_eq!(status, StatusCode::OK);
        let grants = KubeGrantStore::new(
            Api::namespaced(case.client.clone(), "test"),
            Api::namespaced(case.client, "test"),
        );
        let stored = grants.get(case.token.grant()).await.unwrap().unwrap();
        assert_eq!(stored.last_refreshed_at, Some(case.now));
    }
}
