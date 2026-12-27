//! Setup links and invitations through the Kubernetes HTTP API, against a fake API server.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use axum::body::Body;
    use axum::extract::State;
    use axum::http::{Method, Request, StatusCode};
    use axum::response::{IntoResponse as _, Response};
    use axum::{Json, Router};
    use http_body_util::BodyExt as _;
    use k8s_openapi::api::core::v1::{Event, Secret};
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ListMeta, OwnerReference};
    use kube::Resource;
    use kube::api::ObjectMeta;
    use kube::core::{ObjectList, Status, TypeMeta};
    use serde::de::DeserializeOwned;
    use serde::{Deserialize, Serialize};
    use zeabur_identity_api::USER_LABEL;
    use zeabur_identity_api::credential::{
        Credential, CredentialKind, CredentialSpec, Passkey, Password,
    };
    use zeabur_identity_api::invitation::Invitation;
    use zeabur_identity_api::upstream::{ExternalId, Issuer, Subject};
    use zeabur_identity_api::user::{AccountType, User as UserObject, UserSpec};
    use zeabur_identity_core::clock::UnixTime;
    use zeabur_identity_core::config::BaseUrl;
    use zeabur_identity_k8s::invitations::{Invitee, invite};
    use zeabur_identity_k8s::setup::{
        LinkError, MAX_VALID_FOR, issue_setup_link, store_setup_token,
    };

    const NOW: u64 = 1_800_000_000;

    #[derive(Default)]
    struct Backend {
        users: Vec<UserObject>,
        /// Credentials of alice, as listed.
        credentials: Vec<Credential>,
        /// Writes, as `(method, last path segment)`, in order.
        writes: Vec<(Method, String)>,
        /// Events created.
        events: Vec<Event>,
        /// The setup Secret of an earlier link.
        setup: Option<Secret>,
        /// Another writer stores this setup Secret right before the next deletion of it.
        replaced_by: Option<Secret>,
        /// Another writer stores this credential right before the next deletion of a credential.
        credential_replaced_by: Option<Credential>,
        /// Secrets created.
        secrets: Vec<Secret>,
        /// The write that is refused.
        refused: Option<Refused>,
    }

    #[derive(PartialEq, Eq)]
    enum Refused {
        /// Creating an event.
        Event,
        /// Deleting a credential.
        CredentialDeletion,
        /// Creating the setup Secret or an invitation.
        Link,
    }

    /// A `Status` with the `kind` that clients look for.
    #[derive(Serialize)]
    struct StatusBody {
        #[serde(flatten)]
        types: TypeMeta,
        #[serde(flatten)]
        status: Status,
    }

    /// The `DELETE` options that a deletion of one object sends.
    #[derive(Deserialize)]
    struct DeleteBody {
        preconditions: Preconditions,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Preconditions {
        uid: Option<String>,
        resource_version: Option<String>,
    }

    impl Preconditions {
        /// Whether the API server deletes the stored object with `meta`.
        fn hold(&self, meta: &ObjectMeta) -> bool {
            (self.uid.is_none() || self.uid == meta.uid)
                && (self.resource_version.is_none()
                    || self.resource_version == meta.resource_version)
        }
    }

    fn status(code: StatusCode, status: Status) -> Response {
        (code, Json(status_body(status.with_code(code.as_u16())))).into_response()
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

    fn ok<T: Serialize>(value: &T) -> Response {
        (StatusCode::OK, Json(value)).into_response()
    }

    /// The object as the API server stores a new one.
    fn store_new<T: Resource + DeserializeOwned + Serialize>(bytes: &[u8]) -> Response {
        let mut object: T = serde_json::from_slice(bytes).unwrap();
        object.meta_mut().uid = Some("uid-object".into());
        object.meta_mut().resource_version = Some("1".into());
        (StatusCode::CREATED, Json(object)).into_response()
    }

    fn forbidden() -> Response {
        status(
            StatusCode::FORBIDDEN,
            Status::failure("forbidden", "Forbidden"),
        )
    }

    fn not_found() -> Response {
        status(
            StatusCode::NOT_FOUND,
            Status::failure("not found", "NotFound"),
        )
    }

    fn delete_credential(state: &mut Backend, name: &str, bytes: &[u8]) -> Response {
        if state.refused == Some(Refused::CredentialDeletion) {
            return forbidden();
        }
        let named = |credential: &Credential| credential.metadata.name.as_deref() == Some(name);
        if let Some(other) = state.credential_replaced_by.take() {
            state.credentials.retain(|credential| !named(credential));
            state.credentials.push(other);
        }
        let sent: DeleteBody = serde_json::from_slice(bytes).unwrap();
        let Some(index) = state.credentials.iter().position(named) else {
            return not_found();
        };
        if !sent.preconditions.hold(&state.credentials[index].metadata) {
            return status(StatusCode::CONFLICT, Status::failure("changed", "Conflict"));
        }
        state.credentials.remove(index);
        ok(&status_body(Status::success()))
    }

    async fn kubernetes(
        State(state): State<Arc<Mutex<Backend>>>,
        request: Request<Body>,
    ) -> Response {
        let method = request.method().clone();
        let path = request.uri().path().to_owned();
        let bytes = request.into_body().collect().await.unwrap().to_bytes();
        let segment = path.rsplit('/').next().unwrap().to_owned();
        if method != Method::GET {
            let write = (method.clone(), segment.clone());
            state.lock().unwrap().writes.push(write);
        }
        match (method, segment.as_str()) {
            (Method::GET, "alice") => state
                .lock()
                .unwrap()
                .users
                .iter()
                .find(|user| user.metadata.name.as_deref() == Some("alice"))
                .map_or_else(not_found, ok),
            (Method::GET, "users") => ok(&ObjectList {
                types: TypeMeta::list::<UserObject>(),
                metadata: ListMeta::default(),
                items: state.lock().unwrap().users.clone(),
            }),
            (Method::POST, "users") => store_new::<UserObject>(&bytes),
            (Method::GET, "credentials") => ok(&ObjectList {
                types: TypeMeta {
                    api_version: "identity.zeabur.com/v1alpha1".into(),
                    kind: "CredentialList".into(),
                },
                metadata: ListMeta::default(),
                items: state.lock().unwrap().credentials.clone(),
            }),
            (Method::GET, "invitations" | "grants") => ok(&ObjectList::<Invitation> {
                types: TypeMeta::list::<Invitation>(),
                metadata: ListMeta::default(),
                items: Vec::new(),
            }),
            (Method::DELETE, name) if path.contains("/credentials/") => {
                delete_credential(&mut state.lock().unwrap(), name, &bytes)
            }
            (Method::GET, "zeabur-identity-setup") => state
                .lock()
                .unwrap()
                .setup
                .as_ref()
                .map_or_else(not_found, ok),
            (Method::PUT, "zeabur-identity-setup") => {
                state.lock().unwrap().setup = serde_json::from_slice(&bytes).unwrap();
                ok(&state.lock().unwrap().setup)
            }
            (Method::DELETE, "zeabur-identity-setup") => {
                let mut state = state.lock().unwrap();
                if let Some(other) = state.replaced_by.take() {
                    state.setup = Some(other);
                }
                let read: DeleteBody = serde_json::from_slice(&bytes).unwrap();
                let stored = &state.setup.as_ref().unwrap().metadata;
                if !read.preconditions.hold(stored) {
                    return status(StatusCode::CONFLICT, Status::failure("changed", "Conflict"));
                }
                state.setup = None;
                drop(state);
                ok(&status_body(Status::success()))
            }
            (Method::POST, "secrets" | "invitations")
                if state.lock().unwrap().refused == Some(Refused::Link) =>
            {
                forbidden()
            }
            (Method::POST, "secrets") => {
                let secret = serde_json::from_slice(&bytes).unwrap();
                state.lock().unwrap().secrets.push(secret);
                store_new::<Secret>(&bytes)
            }
            (Method::POST, "invitations") => store_new::<Invitation>(&bytes),
            (Method::POST, "events") => {
                let mut state = state.lock().unwrap();
                if state.refused == Some(Refused::Event) {
                    return forbidden();
                }
                state.events.push(serde_json::from_slice(&bytes).unwrap());
                drop(state);
                (
                    StatusCode::CREATED,
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    bytes,
                )
                    .into_response()
            }
            unexpected => panic!("unexpected Kubernetes request: {unexpected:?} {path}"),
        }
    }

    /// The owner reference of the `User` alice with UID `uid`.
    fn user(uid: &str) -> OwnerReference {
        OwnerReference {
            api_version: "identity.zeabur.com/v1alpha1".into(),
            kind: "User".into(),
            name: "alice".into(),
            uid: uid.into(),
            controller: None,
            block_owner_deletion: None,
        }
    }

    fn credential(owner: &str) -> Credential {
        let mut object = Credential::new(
            &format!("cred-{owner}"),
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
        object.metadata = ObjectMeta {
            name: object.metadata.name,
            uid: Some(format!("uid-cred-{owner}")),
            resource_version: Some("1".into()),
            labels: Some(BTreeMap::from([(
                USER_LABEL.to_owned(),
                "alice".to_owned(),
            )])),
            owner_references: Some(vec![user(owner)]),
            ..ObjectMeta::default()
        };
        object
    }

    async fn fake(credentials: Vec<Credential>) -> (kube::Client, Arc<Mutex<Backend>>) {
        let mut alice = UserObject::new(
            "alice",
            UserSpec {
                username: "alice".into(),
                ..UserSpec::default()
            },
        );
        alice.metadata.uid = Some("uid-alice".into());
        let state = Arc::new(Mutex::new(Backend {
            users: vec![alice],
            credentials,
            ..Backend::default()
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new()
            .fallback(kubernetes)
            .with_state(Arc::clone(&state));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = kube::Client::try_from(kube::Config::new(
            format!("http://{address}").parse().unwrap(),
        ))
        .unwrap();
        (client, state)
    }

    fn issuer() -> BaseUrl {
        BaseUrl::parse("issuer", "https://login.example.com").unwrap()
    }

    fn alice() -> Invitee {
        Invitee {
            username: "alice".into(),
            display_name: None,
            groups: vec![],
            account_type: AccountType::Regular,
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum Link {
        Setup,
        Invitation,
    }

    async fn issue(
        client: kube::Client,
        link: Link,
        valid_for: Duration,
        reset: bool,
    ) -> Result<String, LinkError> {
        let now = UnixTime::from_secs(NOW);
        match link {
            Link::Setup => {
                issue_setup_link(client, "test", &issuer(), "alice", valid_for, reset, now)
                    .await
                    .map(|link| link.url)
            }
            Link::Invitation => invite(client, "test", &issuer(), &alice(), valid_for, reset, now)
                .await
                .map(|invited| invited.url),
        }
    }

    fn created(writes: &[(Method, String)], collection: &str) -> bool {
        writes
            .iter()
            .any(|(method, segment)| *method == Method::POST && segment == collection)
    }

    fn stored(link: Link) -> &'static str {
        match link {
            Link::Setup => "secrets",
            Link::Invitation => "invitations",
        }
    }

    #[tokio::test]
    async fn disabled_users_leave_pending_links_unchanged() {
        for link in [Link::Setup, Link::Invitation] {
            let (client, state) = fake(Vec::new()).await;
            {
                let mut state = state.lock().unwrap();
                state.users.first_mut().unwrap().spec.disabled = true;
                state.setup = Some(setup_secret("uid-root", "1"));
            }
            let result = issue(client, link, Duration::from_hours(1), false).await;
            assert!(
                matches!(result, Err(LinkError::Disabled { .. })),
                "{link:?}"
            );
            assert_eq!(state.lock().unwrap().writes, []);
        }
    }

    #[tokio::test]
    async fn a_user_who_can_sign_in_gets_a_link_only_with_reset() {
        for link in [Link::Setup, Link::Invitation] {
            let (client, state) = fake(vec![credential("uid-alice")]).await;
            let error = issue(client.clone(), link, Duration::from_hours(1), false)
                .await
                .unwrap_err();
            assert!(
                matches!(error, LinkError::HasCredentials { count: 1, .. }),
                "{link:?}: {error}"
            );
            assert!(state.lock().unwrap().writes.is_empty(), "{link:?}");

            let url = issue(client, link, Duration::from_hours(1), true)
                .await
                .unwrap();
            assert!(url.starts_with("https://login.example.com/setup#token="));
            let writes = state.lock().unwrap().writes.clone();
            let deletes: Vec<_> = writes
                .iter()
                .take_while(|(method, _)| *method == Method::DELETE)
                .map(|(_, segment)| segment.as_str())
                .collect();
            assert_eq!(deletes, ["cred-uid-alice"], "{link:?}");
            assert!(created(&writes, stored(link)), "{link:?}");
        }
    }

    /// A credential of `owner` with its own name and UID.
    fn named(name: &str, owner: &str, kind: CredentialKind) -> Credential {
        let mut object = credential(owner);
        object.metadata.name = Some(name.into());
        object.metadata.uid = Some(format!("uid-{name}"));
        object.spec.kind = kind;
        object
    }

    /// The UIDs of the credentials that are left.
    fn uids(state: &Mutex<Backend>) -> Vec<String> {
        let credentials = state.lock().unwrap().credentials.clone();
        credentials
            .into_iter()
            .filter_map(|credential| credential.metadata.uid)
            .collect()
    }

    #[tokio::test]
    async fn a_reset_removes_every_credential_of_that_user_and_no_other() {
        let password = CredentialKind::Password(Password {
            hash: "$argon2id$".into(),
            totp: None,
        });
        let account = CredentialKind::External(ExternalId {
            issuer: Issuer::new("https://github.com").unwrap(),
            subject: Subject::new("1").unwrap(),
        });
        // Stored while the `User` was missing. It counts as a way to sign in, so it goes too.
        let mut ownerless = credential("nobody");
        ownerless.metadata.owner_references = None;
        for link in [Link::Setup, Link::Invitation] {
            let (client, state) = fake(vec![
                credential("uid-alice"),
                credential("uid-old"),
                named("password", "uid-alice", password.clone()),
                named("account", "uid-alice", account.clone()),
                ownerless.clone(),
            ])
            .await;
            issue(client, link, Duration::from_hours(1), true)
                .await
                .unwrap();
            assert_eq!(uids(&state), ["uid-cred-uid-old"], "{link:?}");
        }
    }

    #[tokio::test]
    async fn a_reset_keeps_a_credential_made_again_meanwhile() {
        let listed = credential("uid-alice");
        let mut used = listed.clone();
        used.metadata.resource_version = Some("2".into());
        let mut again = used.clone();
        again.metadata.uid = Some("uid-again".into());
        for (stored, left) in [(used, vec![]), (again, vec!["uid-again"])] {
            let (client, state) = fake(vec![listed.clone()]).await;
            state.lock().unwrap().credential_replaced_by = Some(stored);
            issue(client, Link::Setup, Duration::from_hours(1), true)
                .await
                .unwrap();
            assert_eq!(uids(&state), left);
        }
    }

    #[tokio::test]
    async fn a_reset_succeeds_when_a_listed_credential_is_gone() {
        let (client, state) = fake(vec![credential("uid-alice")]).await;
        // The other writer's object has another name, so the listed one is not found.
        let other = named("other", "uid-alice", credential("uid-alice").spec.kind);
        {
            let mut state = state.lock().unwrap();
            state.credential_replaced_by = Some(other);
        }
        issue(client, Link::Setup, Duration::from_hours(1), true)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_reset_that_cannot_remove_a_credential_makes_no_link() {
        for link in [Link::Setup, Link::Invitation] {
            let (client, state) = fake(vec![credential("uid-alice")]).await;
            state.lock().unwrap().refused = Some(Refused::CredentialDeletion);
            let error = issue(client.clone(), link, Duration::from_hours(1), true)
                .await
                .unwrap_err();
            assert!(
                matches!(error, LinkError::Kubernetes(_)),
                "{link:?}: {error}"
            );
            assert!(
                !created(&state.lock().unwrap().writes, stored(link)),
                "{link:?}"
            );

            state.lock().unwrap().refused = None;
            issue(client, link, Duration::from_hours(1), true)
                .await
                .unwrap();
            assert_eq!(state.lock().unwrap().credentials.len(), 0, "{link:?}");
        }
    }

    /// The setup Secret of a link for the `User` with UID `owner`.
    fn setup_secret(owner: &str, version: &str) -> Secret {
        Secret {
            metadata: ObjectMeta {
                name: Some("zeabur-identity-setup".into()),
                uid: Some("uid-setup".into()),
                resource_version: Some(version.into()),
                owner_references: Some(vec![user(owner)]),
                ..ObjectMeta::default()
            },
            ..Secret::default()
        }
    }

    #[tokio::test]
    async fn a_reset_ends_the_setup_link_of_that_user_and_no_other() {
        for (owner, stays) in [("uid-alice", false), ("uid-root", true)] {
            let (client, state) = fake(vec![credential("uid-alice")]).await;
            state.lock().unwrap().setup = Some(setup_secret(owner, "1"));
            issue(client, Link::Invitation, Duration::from_hours(1), true)
                .await
                .unwrap();
            assert_eq!(state.lock().unwrap().setup.is_some(), stays, "{owner}");
        }
    }

    /// A new link is written into the same Secret, so the Secret keeps its UID.
    #[tokio::test]
    async fn a_reset_keeps_a_link_issued_for_another_user_meanwhile() {
        let (client, state) = fake(vec![credential("uid-alice")]).await;
        {
            let mut state = state.lock().unwrap();
            state.setup = Some(setup_secret("uid-alice", "1"));
            state.replaced_by = Some(setup_secret("uid-root", "2"));
        }
        issue(client, Link::Invitation, Duration::from_hours(1), true)
            .await
            .unwrap();
        assert_eq!(
            state.lock().unwrap().setup,
            Some(setup_secret("uid-root", "2"))
        );
    }

    #[tokio::test]
    async fn credentials_of_an_earlier_user_of_that_name_do_not_count() {
        for link in [Link::Setup, Link::Invitation] {
            let (client, state) = fake(vec![credential("uid-old")]).await;
            issue(client, link, Duration::from_hours(1), false)
                .await
                .unwrap();
            assert!(
                created(&state.lock().unwrap().writes, stored(link)),
                "{link:?}"
            );
        }
    }

    async fn check_taken_username(link: Link) {
        let (client, state) = fake(Vec::new()).await;
        state.lock().unwrap().users[0].metadata.name = Some("legacy".into());
        let error = issue(client, link, Duration::from_hours(1), false)
            .await
            .unwrap_err();
        assert_eq!(state.lock().unwrap().writes, []);
        assert!(matches!(error, LinkError::UsernameTaken { .. }));
        let message = error.to_string();
        assert!(
            message.contains("--username legacy") && message.contains("alice"),
            "{message}"
        );
    }

    #[tokio::test]
    async fn setup_link_refuses_a_taken_username() {
        check_taken_username(Link::Setup).await;
    }

    #[tokio::test]
    async fn invite_refuses_a_taken_username() {
        check_taken_username(Link::Invitation).await;
    }

    #[tokio::test]
    async fn links_still_use_an_existing_object_name() {
        for link in [Link::Setup, Link::Invitation] {
            let (client, state) = fake(Vec::new()).await;
            state.lock().unwrap().users[0].spec.username = "another".into();
            issue(client, link, Duration::from_hours(1), false)
                .await
                .unwrap();
            let writes = &state.lock().unwrap().writes;
            assert!(!created(writes, "users"));
            assert!(created(writes, stored(link)));
        }
    }

    #[tokio::test]
    async fn a_reset_needs_an_existing_user() {
        for link in [Link::Setup, Link::Invitation] {
            let (client, state) = fake(Vec::new()).await;
            state.lock().unwrap().users.clear();
            let error = issue(client.clone(), link, Duration::from_hours(1), true)
                .await
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("alice") && error.contains("without --reset"),
                "{link:?}: {error}"
            );
            assert!(state.lock().unwrap().writes.is_empty(), "{link:?}");

            issue(client, link, Duration::from_hours(1), false)
                .await
                .unwrap();
            assert!(created(&state.lock().unwrap().writes, "users"), "{link:?}");
        }
    }

    #[tokio::test]
    async fn links_stay_valid_for_at_most_seven_days() {
        for link in [Link::Setup, Link::Invitation] {
            let (client, state) = fake(Vec::new()).await;
            let error = issue(
                client.clone(),
                link,
                MAX_VALID_FOR + Duration::from_secs(1),
                false,
            )
            .await
            .unwrap_err();
            assert!(matches!(error, LinkError::TooLong), "{link:?}: {error}");
            assert!(state.lock().unwrap().writes.is_empty(), "{link:?}");

            issue(client, link, Duration::from_hours(7 * 24), false)
                .await
                .unwrap();
            assert!(
                created(&state.lock().unwrap().writes, stored(link)),
                "{link:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_token_made_elsewhere_is_stored_by_its_hash_for_the_user() {
        let (client, state) = fake(vec![]).await;
        let hash = format!("sha256:{}", "0a".repeat(32));
        let now = UnixTime::from_secs(NOW);
        let expires_at = store_setup_token(
            client,
            "test",
            "alice",
            &hash,
            Duration::from_hours(24),
            false,
            now,
        )
        .await
        .unwrap();
        assert_eq!(expires_at, now.saturating_add(Duration::from_hours(24)));
        let secrets = state.lock().unwrap().secrets.clone();
        let secret = &secrets[0];
        let data = secret.data.as_ref().unwrap();
        assert_eq!(data["token-hash"].0, hash.as_bytes());
        assert_eq!(data["user"].0, b"alice");
        let owner = &secret.metadata.owner_references.as_ref().unwrap()[0];
        assert_eq!(
            (owner.kind.as_str(), owner.uid.as_str()),
            ("User", "uid-alice")
        );
    }

    #[tokio::test]
    async fn issuing_a_link_records_an_event_on_the_user() {
        for (link, reason) in [
            (Link::Setup, "SetupLinkIssued"),
            (Link::Invitation, "InvitationIssued"),
        ] {
            let (client, state) = fake(vec![credential("uid-alice")]).await;
            issue(client, link, Duration::from_hours(1), true)
                .await
                .unwrap();
            let events = state.lock().unwrap().events.clone();
            let event = events
                .iter()
                .find(|event| event.reason.as_deref() == Some(reason))
                .unwrap_or_else(|| panic!("{link:?}: no {reason} event in {events:?}"));
            let user = &event.involved_object;
            assert_eq!(
                (
                    user.kind.as_deref(),
                    user.name.as_deref(),
                    user.uid.as_deref()
                ),
                (Some("User"), Some("alice"), Some("uid-alice")),
                "{link:?}"
            );
            assert!(
                event.message.as_deref().unwrap().contains("reset=true"),
                "{link:?}: {event:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_link_whose_event_fails_is_not_stored() {
        for link in [Link::Setup, Link::Invitation] {
            for reset in [false, true] {
                let (client, state) = fake(Vec::new()).await;
                state.lock().unwrap().refused = Some(Refused::Event);
                let error = issue(client, link, Duration::from_hours(1), reset)
                    .await
                    .unwrap_err();
                assert!(matches!(error, LinkError::Event(_)), "{link:?}: {error}");
                assert!(
                    !created(&state.lock().unwrap().writes, stored(link)),
                    "{link:?}, reset {reset}"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_link_that_cannot_be_stored_can_be_issued_again() {
        for link in [Link::Setup, Link::Invitation] {
            let (client, state) = fake(vec![credential("uid-alice")]).await;
            state.lock().unwrap().refused = Some(Refused::Link);
            let error = issue(client.clone(), link, Duration::from_hours(1), true)
                .await
                .unwrap_err();
            assert!(
                matches!(error, LinkError::Kubernetes(_)),
                "{link:?}: {error}"
            );
            assert_eq!(state.lock().unwrap().events.len(), 1, "{link:?}");

            state.lock().unwrap().refused = None;
            issue(client, link, Duration::from_hours(1), true)
                .await
                .unwrap();
        }
    }
}
