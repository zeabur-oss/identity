//! Integration tests against a real Kubernetes API server.
//!
//! They need a cluster in `KUBECONFIG` where the caller is cluster-admin (CI uses k3d). Every
//! test creates its own namespace, installs Zeabur Identity's RBAC there, and talks to the API as
//! Zeabur Identity's service account through impersonation, so the tests also prove the Role is
//! sufficient and nothing more is needed.
//!
//! Run: `cargo nextest run --run-ignored only -E 'binary(kubernetes)'`

mod redirect_uri_candidates;

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::time::Duration;

    use k8s_openapi::api::core::v1::{Namespace, Secret, ServiceAccount};
    use k8s_openapi::api::rbac::v1::{ClusterRoleBinding, Role, RoleBinding, RoleRef, Subject};
    use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition;
    use kube::api::{
        Api, ApiResource, DeleteParams, ListParams, ObjectMeta, Patch, PatchParams, PostParams,
    };
    use kube::core::Object;
    use kube::core::object::NotUsed;
    use kube::{Client, Config, ResourceExt as _};
    use serde::{Deserialize, Serialize};
    use serde_json::json;
    use tokio::sync::{Barrier, watch};
    use zeabur_identity_api::client::{ClientType, OAuthClient, OAuthClientSpec};
    use zeabur_identity_api::credential::Passkey;
    use zeabur_identity_api::grant::{Grant, GrantSpec, GrantStatus};
    use zeabur_identity_api::upstream::ExternalId;
    use zeabur_identity_api::upstream_provider::GitHub;
    use zeabur_identity_api::user::{AccountType, User, UserSpec};
    use zeabur_identity_api::{EXPIRES_AT_ANNOTATION, EXPIRY_BUCKET_LABEL, definitions};
    use zeabur_identity_core::clock::{Clock as _, SystemClock};
    use zeabur_identity_k8s::keys::SecretKeyStore;
    use zeabur_identity_k8s::manifest::Manifest;
    use zeabur_identity_k8s::objects::{
        CreateOutcome, DeleteOutcome, ReplaceOutcome, create_once, delete_if_unchanged,
        replace_status_if_unchanged, status_code,
    };
    use zeabur_identity_k8s::{KEY_SECRET, gc, rbac};
    use zeabur_identity_keys::manager::KeyManager;
    use zeabur_identity_keys::rotation::RotationPolicy;

    const RACERS: usize = 64;

    /// The members of the published JWK set that the tests read.
    #[derive(Deserialize)]
    struct Published {
        keys: Vec<PublishedKey>,
    }

    #[derive(Deserialize)]
    struct PublishedKey {
        kid: String,
    }

    /// The members of the token endpoint's reply that the tests read.
    #[derive(Deserialize)]
    struct TokenReply {
        refresh_token: Option<String>,
        error: Option<String>,
    }

    /// A provider spec that the typed `UpstreamProviderSpec` cannot build, to put invalid
    /// combinations of fields in front of admission.
    #[derive(Clone, Debug, Default, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct LooseProvider {
        #[serde(skip_serializing_if = "Option::is_none")]
        client_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        github: Option<GitHub>,
        #[serde(skip_serializing_if = "Option::is_none")]
        openid: Option<LooseOpenId>,
    }

    /// `LooseProvider.openid`, with every member optional and `mfa` any string.
    #[derive(Clone, Debug, Default, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct LooseOpenId {
        #[serde(skip_serializing_if = "Option::is_none")]
        issuer: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        display_name: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        scopes: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        mfa: Option<String>,
    }

    /// A credential spec with `user`, `external` and `passkey` all optional.
    #[derive(Clone, Debug, Default, Serialize, Deserialize)]
    struct LooseCredential {
        user: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        external: Option<ExternalId>,
        #[serde(skip_serializing_if = "Option::is_none")]
        passkey: Option<Passkey>,
    }

    /// A merge patch of `spec`.
    #[derive(Debug, Serialize)]
    struct SpecPatch<S> {
        spec: S,
    }

    #[derive(Debug, Serialize)]
    struct UserPatch {
        user: String,
    }

    #[derive(Debug, Serialize)]
    struct OpenIdPatch {
        openid: IssuerPatch,
    }

    #[derive(Debug, Serialize)]
    struct IssuerPatch {
        issuer: String,
    }

    struct Env {
        admin: Client,
        identity: Client,
        namespace: String,
    }

    impl Env {
        async fn new() -> Self {
            let admin = Client::try_default()
                .await
                .expect("KUBECONFIG must point at a test cluster");
            install_crds(&admin).await;

            let mut suffix = [0_u8; 4];
            aws_lc_rs::rand::fill(&mut suffix).unwrap();
            let namespace = format!("zeabur-identity-it-{}", hex(&suffix));
            install_rbac(&admin, &namespace).await;

            let mut config = Config::infer().await.unwrap();
            config.auth_info.impersonate =
                Some(format!("system:serviceaccount:{namespace}:{}", rbac::NAME));
            let identity = Client::try_from(config).unwrap();
            Self {
                admin,
                identity,
                namespace,
            }
        }

        fn zeabur_identity_api<K>(&self) -> Api<K>
        where
            K: kube::Resource<Scope = kube::core::NamespaceResourceScope, DynamicType = ()>,
        {
            Api::namespaced(self.identity.clone(), &self.namespace)
        }

        fn admin_api<K>(&self) -> Api<K>
        where
            K: kube::Resource<Scope = kube::core::NamespaceResourceScope, DynamicType = ()>,
        {
            Api::namespaced(self.admin.clone(), &self.namespace)
        }

        async fn cleanup(self) {
            let namespaces: Api<Namespace> = Api::all(self.admin);
            namespaces
                .delete(&self.namespace, &DeleteParams::background())
                .await
                .unwrap();
        }
    }

    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        bytes.iter().fold(String::new(), |mut out, b| {
            write!(out, "{b:02x}").unwrap();
            out
        })
    }

    async fn install_crds(admin: &Client) {
        let crds: Api<CustomResourceDefinition> = Api::all(admin.clone());
        for crd in definitions() {
            let name = crd.name_any();
            // Tests run in parallel processes; retry when another one wrote first.
            for attempt in 0.. {
                let result = match crds.get_opt(&name).await.unwrap() {
                    Some(existing) => {
                        let mut desired = crd.clone();
                        desired.metadata.resource_version = existing.metadata.resource_version;
                        crds.replace(&name, &PostParams::default(), &desired)
                            .await
                            .map(drop)
                    }
                    None => crds.create(&PostParams::default(), &crd).await.map(drop),
                };
                match result {
                    Ok(()) => break,
                    Err(error) if status_code(&error) == Some(409) && attempt < 20 => {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    Err(error) => panic!("installing {name}: {error}"),
                }
            }
            // Wait until the API server serves the new kind.
            for _ in 0..50 {
                let established = crds
                    .get(&name)
                    .await
                    .unwrap()
                    .status
                    .and_then(|s| s.conditions)
                    .is_some_and(|c| {
                        c.iter()
                            .any(|c| c.type_ == "Established" && c.status == "True")
                    });
                if established {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }

    async fn install_rbac(admin: &Client, namespace: &str) {
        let pp = PostParams::default();
        for manifest in rbac::manifests(namespace) {
            match manifest {
                Manifest::Namespace(object) => {
                    Api::<Namespace>::all(admin.clone())
                        .create(&pp, &object)
                        .await
                        .unwrap();
                }
                Manifest::ServiceAccount(object) => {
                    Api::<ServiceAccount>::namespaced(admin.clone(), namespace)
                        .create(&pp, &object)
                        .await
                        .unwrap();
                }
                Manifest::Role(object) => {
                    Api::<Role>::namespaced(admin.clone(), namespace)
                        .create(&pp, &object)
                        .await
                        .unwrap();
                }
                Manifest::RoleBinding(object) => {
                    Api::<RoleBinding>::namespaced(admin.clone(), namespace)
                        .create(&pp, &object)
                        .await
                        .unwrap();
                }
                Manifest::Secret(object) => {
                    Api::<Secret>::namespaced(admin.clone(), namespace)
                        .create(&pp, &object)
                        .await
                        .unwrap();
                }
                Manifest::ClusterRoleBinding(object) => {
                    // Cluster-scoped and identical for every test namespace: create once.
                    if let Err(error) = Api::<ClusterRoleBinding>::all(admin.clone())
                        .create(&pp, &object)
                        .await
                    {
                        assert_eq!(status_code(&error), Some(409), "{error}");
                    }
                }
                Manifest::Service(_) | Manifest::Deployment(_) => {
                    panic!("rbac::manifests has no Service or Deployment")
                }
            }
        }
    }

    fn grant(name: &str, expires_at: Option<u64>) -> Grant {
        let mut grant = Grant::new(
            name,
            GrantSpec {
                user: "alice".into(),
                client: "kubectl".into(),
                client_uid: None,
                grant_type: None,
                session_hash: None,
                audience: "kubernetes".into(),
                auth_time: 1_700_000_000,
                amr: vec!["hwk".into()],
                device_bound: false,
                expires_at: 4_000_000_000,
                scopes: vec!["openid".into()],
                initial_idle_expires_at: 4_000_000_000,
                initial_hash: format!("sha256:{}", "0".repeat(64)),
                subject: None,
                credential: None,
                credential_version: None,
                user_verified: false,
            },
        );
        if let Some(expires_at) = expires_at {
            grant.metadata.labels = Some(BTreeMap::from([(
                EXPIRY_BUCKET_LABEL.to_owned(),
                (expires_at / 3600).to_string(),
            )]));
            grant.metadata.annotations = Some(BTreeMap::from([(
                EXPIRES_AT_ANNOTATION.to_owned(),
                expires_at.to_string(),
            )]));
        }
        grant
    }

    fn user_object(name: &str) -> User {
        User::new(
            name,
            UserSpec {
                username: name.into(),
                ..UserSpec::default()
            },
        )
    }

    fn now() -> u64 {
        zeabur_identity_core::clock::Clock::now(&SystemClock).as_secs()
    }

    #[tokio::test]
    #[ignore = "needs a Kubernetes cluster (KUBECONFIG)"]
    async fn usernames_are_dns_subdomains_with_at_most_63_characters() {
        let env = Env::new().await;
        let users: Api<User> = env.admin_api();
        let pp = PostParams::default();

        for username in [
            "a".to_owned(),
            "0".to_owned(),
            "alice".to_owned(),
            "alice-smith".to_owned(),
            "alice.example.com".to_owned(),
            "a-b.c-d".to_owned(),
            "a".repeat(63),
        ] {
            users
                .create(&pp, &user_object(&username))
                .await
                .unwrap_or_else(|error| panic!("valid username {username:?}: {error}"));
        }

        for username in [
            "",
            "Alice",
            "alice@example.com",
            "alice+ops",
            "alice_smith",
            "-alice",
            "alice-",
            ".alice",
            "alice.",
            "alice..smith",
            "alice.-smith",
            "alice-.smith",
            "alice\n",
            &"a".repeat(64),
        ] {
            // Keep metadata.name valid so rejection proves the username schema, not
            // Kubernetes' independent object-name validation.
            let mut user = user_object("invalid-username");
            user.spec.username = username.into();
            let error = users.create(&pp, &user).await.unwrap_err();
            assert_eq!(status_code(&error), Some(422), "{username:?}: {error}");
            let kube::Error::Api(status) = error else {
                panic!("expected an admission error");
            };
            assert!(
                status
                    .details
                    .iter()
                    .flat_map(|d| &d.causes)
                    .any(|c| c.field == "spec.username"),
                "{username:?}: {status:?}"
            );
        }

        env.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "needs a Kubernetes cluster (KUBECONFIG)"]
    #[expect(
        clippy::too_many_lines,
        reason = "one table-driven test per kind reads best in one place"
    )]
    async fn admission_rejects_invalid_objects() {
        let env = Env::new().await;
        let users: Api<User> = env.admin_api();
        let pp = PostParams::default();

        let user = |name: &str, username: &str, groups: &[&str]| {
            User::new(
                name,
                UserSpec {
                    username: username.into(),
                    display_name: None,
                    groups: groups.iter().map(|g| (*g).into()).collect(),
                    disabled: false,
                    ..UserSpec::default()
                },
            )
        };
        let created = users
            .create(&pp, &user("alice", "alice", &["ops", "team/dev"]))
            .await
            .unwrap();

        for (name, username, groups) in [
            ("u1", "Alice", &[][..]),
            ("u2", "-alice", &[][..]),
            ("u3", "u3", &["system:masters"][..]),
            ("u4", "u4", &["admins"][..]),
        ] {
            let error = users
                .create(&pp, &user(name, username, groups))
                .await
                .unwrap_err();
            assert_eq!(status_code(&error), Some(422), "{name}: {error}");
        }

        let mut renamed = created;
        renamed.spec.username = "mallory".into();
        let error = users.replace("alice", &pp, &renamed).await.unwrap_err();
        assert_eq!(
            status_code(&error),
            Some(422),
            "username must be immutable: {error}"
        );

        let clients: Api<OAuthClient> = env.admin_api();
        let client = |name: &str, kind, uris: &[&str], secret: Option<&str>| {
            OAuthClient::new(
                name,
                OAuthClientSpec {
                    grant_types: None,
                    display_name: None,
                    kind,
                    redirect_uris: uris.iter().map(|u| (*u).into()).collect(),
                    audiences: vec![],
                    secret_hash: secret.map(Into::into),
                    id_token_signing_alg: None,
                    home_url: None,
                },
            )
        };
        let hash = format!("sha256:{}", "a".repeat(64));
        clients
            .create(
                &pp,
                &client(
                    "kubectl",
                    ClientType::Public,
                    &["http://127.0.0.1:8000/", "http://[::1]/cb"],
                    None,
                ),
            )
            .await
            .unwrap();
        clients
            .create(
                &pp,
                &client(
                    "web",
                    ClientType::Confidential,
                    &["https://app.example.com/cb"],
                    Some(&hash),
                ),
            )
            .await
            .unwrap();
        for (name, kind, uris, secret) in [
            (
                "c1",
                ClientType::Public,
                &["http://app.example.com/cb"][..],
                None,
            ),
            (
                "c2",
                ClientType::Public,
                &["https://app.example.com/cb#x"][..],
                None,
            ),
            ("c3", ClientType::Public, &[][..], None),
            (
                "c4",
                ClientType::Public,
                &["https://app.example.com/cb"][..],
                Some(hash.as_str()),
            ),
            (
                "c5",
                ClientType::Confidential,
                &["https://app.example.com/cb"][..],
                None,
            ),
            (
                "c6",
                ClientType::Confidential,
                &["https://app.example.com/cb"][..],
                Some("plaintext-secret"),
            ),
            ("c7", ClientType::Public, &["https:///callback"][..], None),
            ("c8", ClientType::Public, &["https://?x=1"][..], None),
            (
                "c9",
                ClientType::Public,
                &["https://app.example.com/bücher"][..],
                None,
            ),
            (
                "c10",
                ClientType::Public,
                &["https://user@app.example.com/cb"][..],
                None,
            ),
            (
                "c11",
                ClientType::Public,
                &["http://127.0.0.1:8000"][..],
                None,
            ),
            (
                "c12",
                ClientType::Public,
                &["javascript:alert(1)"][..],
                None,
            ),
            (
                "c13",
                ClientType::Public,
                &["https://app.example.com/c b"][..],
                None,
            ),
            (
                &"a".repeat(64),
                ClientType::Public,
                &["https://app.example.com/cb"][..],
                None,
            ),
            (
                "c14",
                ClientType::Public,
                &["https://app.example.com/cb", "http://[::2]/cb"][..],
                None,
            ),
        ] {
            let error = clients
                .create(&pp, &client(name, kind, uris, secret))
                .await
                .unwrap_err();
            assert_eq!(status_code(&error), Some(422), "{name}: {error}");
        }

        let grants: Api<Grant> = env.admin_api();
        let mut stored = grants.create(&pp, &grant("g", None)).await.unwrap();
        stored.spec.user = "mallory".into();
        let error = grants.replace("g", &pp, &stored).await.unwrap_err();
        assert_eq!(
            status_code(&error),
            Some(422),
            "grant spec must be immutable: {error}"
        );

        env.cleanup().await;
    }

    /// Generated redirect URIs, sent to admission as dry runs. Whatever `zeabur-identityctl client
    /// create` emits must be admitted, and whatever admission lets in must be, to a browser,
    /// either not a URL at all or an `https` / loopback `http` target without a fragment or
    /// credentials: Go's parser behind `isURL()` must not open a way around the policy.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "needs a Kubernetes cluster (KUBECONFIG)"]
    async fn admission_and_identityctl_agree_on_generated_redirect_uris() {
        use std::net::{Ipv4Addr, Ipv6Addr};

        use proptest::strategy::{Strategy as _, ValueTree as _};
        use proptest::test_runner::TestRunner;
        use url::{Host, Url};
        use zeabur_identity_api::registration::redirect_uri_allowed;

        let env = Env::new().await;
        let clients: Api<OAuthClient> = env.admin_api();
        let dry_run = PostParams {
            dry_run: true,
            ..PostParams::default()
        };
        let candidates = crate::redirect_uri_candidates::candidate();
        let mut runner = TestRunner::deterministic();
        let (mut admitted_count, mut allowed_count) = (0, 0);
        let mut failures = Vec::new();
        for i in 0..2000 {
            let uri = candidates.new_tree(&mut runner).unwrap().current();
            let client = OAuthClient::new(
                &format!("p{i}"),
                OAuthClientSpec {
                    grant_types: None,
                    display_name: None,
                    kind: ClientType::Public,
                    redirect_uris: vec![uri.clone()],
                    audiences: vec![],
                    secret_hash: None,
                    id_token_signing_alg: None,
                    home_url: None,
                },
            );
            let admitted = match clients.create(&dry_run, &client).await {
                Ok(_) => true,
                Err(error) if status_code(&error) == Some(422) => false,
                Err(error) => panic!("{uri:?}: {error}"),
            };
            let allowed = redirect_uri_allowed(&uri);
            if allowed && !admitted {
                failures.push(format!(
                    "zeabur-identityctl accepts {uri:?} but admission rejects it"
                ));
            }
            if admitted && let Ok(url) = Url::parse(&uri) {
                let origin = match (url.scheme(), url.host()) {
                    ("https", Some(_)) => true,
                    ("http", Some(Host::Ipv4(ip))) => ip == Ipv4Addr::LOCALHOST,
                    ("http", Some(Host::Ipv6(ip))) => ip == Ipv6Addr::LOCALHOST,
                    _ => false,
                };
                if !(origin
                    && url.fragment().is_none()
                    && url.username().is_empty()
                    && url.password().is_none())
                {
                    failures.push(format!(
                        "admission accepts {uri:?}, which a browser reads as {url}"
                    ));
                }
            }
            admitted_count += usize::from(admitted);
            allowed_count += usize::from(allowed);
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
        assert!(
            allowed_count > 100,
            "too few accepted candidates: {allowed_count}"
        );
        assert!(admitted_count >= allowed_count);

        env.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "needs a Kubernetes cluster (KUBECONFIG)"]
    async fn service_account_has_least_privilege() {
        let env = Env::new().await;
        let secrets: Api<Secret> = env.zeabur_identity_api();
        // Allowed: its own key Secret.
        secrets.get(KEY_SECRET).await.unwrap();
        // Denied: listing Secrets, reading or creating any other Secret.
        assert_eq!(
            status_code(&secrets.list(&ListParams::default()).await.unwrap_err()),
            Some(403)
        );
        let other = Secret {
            metadata: ObjectMeta {
                name: Some("other".into()),
                ..ObjectMeta::default()
            },
            ..Secret::default()
        };
        assert_eq!(
            status_code(
                &secrets
                    .create(&PostParams::default(), &other)
                    .await
                    .unwrap_err()
            ),
            Some(403)
        );
        Api::<Secret>::namespaced(env.admin.clone(), &env.namespace)
            .create(&PostParams::default(), &other)
            .await
            .unwrap();
        assert_eq!(
            status_code(&secrets.get("other").await.unwrap_err()),
            Some(403)
        );
        // Denied: changing RBAC, which could grant anyone anything.
        let bindings: Api<RoleBinding> = env.zeabur_identity_api();
        let binding = RoleBinding {
            metadata: ObjectMeta {
                name: Some("escalate".into()),
                ..ObjectMeta::default()
            },
            role_ref: RoleRef {
                api_group: "rbac.authorization.k8s.io".into(),
                kind: "ClusterRole".into(),
                name: "cluster-admin".into(),
            },
            subjects: Some(vec![Subject {
                kind: "Group".into(),
                name: "system:authenticated".into(),
                ..Subject::default()
            }]),
        };
        assert_eq!(
            status_code(
                &bindings
                    .create(&PostParams::default(), &binding)
                    .await
                    .unwrap_err()
            ),
            Some(403)
        );
        // Denied: writing users (configuration is read-only).
        let users: Api<User> = env.zeabur_identity_api();
        let user = User::new(
            "bob",
            UserSpec {
                username: "bob".into(),
                display_name: None,
                groups: vec![],
                disabled: false,
                ..UserSpec::default()
            },
        );
        assert_eq!(
            status_code(
                &users
                    .create(&PostParams::default(), &user)
                    .await
                    .unwrap_err()
            ),
            Some(403)
        );
        // Denied: anything in another namespace.
        let elsewhere: Api<Grant> = Api::namespaced(env.identity.clone(), "default");
        assert_eq!(
            status_code(&elsewhere.list(&ListParams::default()).await.unwrap_err()),
            Some(403)
        );
        env.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "needs a Kubernetes cluster (KUBECONFIG)"]
    async fn signing_keys_persist_and_only_one_writer_wins() {
        let env = Env::new().await;
        let store = || SecretKeyStore::new(env.zeabur_identity_api(), KEY_SECRET);
        let kids = |manager: &KeyManager<SecretKeyStore, SystemClock>| {
            let published = manager.subscribe().borrow().clone().unwrap();
            let set: Published =
                serde_json::from_slice(&published.jwks(SystemClock.now())).unwrap();
            let mut kids: Vec<String> = set.keys.into_iter().map(|key| key.kid).collect();
            kids.sort();
            kids
        };

        // Many replicas start at once against the empty, installer-created Secret.
        let barrier = Arc::new(Barrier::new(8));
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let barrier = Arc::clone(&barrier);
            let manager = KeyManager::new(store(), SystemClock, RotationPolicy::DEFAULT);
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                // Losers see a conflict and succeed on the retry, reading the winner's keys.
                for _ in 0..5 {
                    if manager.reconcile().await.is_ok() {
                        return manager;
                    }
                }
                panic!("reconcile kept failing");
            }));
        }
        let mut managers = Vec::new();
        for task in tasks {
            managers.push(task.await.unwrap());
        }
        let first = kids(&managers[0]);
        assert_ne!(first, Vec::<String>::new());
        for manager in &managers {
            assert_eq!(
                kids(manager),
                first,
                "every replica publishes the winner's keys"
            );
        }

        // A restarted process loads the same keys.
        let restarted = KeyManager::new(store(), SystemClock, RotationPolicy::DEFAULT);
        restarted.reconcile().await.unwrap();
        assert_eq!(kids(&restarted), first);

        // The stored form contains no plaintext key material outside the Secret's data.
        let secret: Secret = env.admin_api::<Secret>().get(KEY_SECRET).await.unwrap();
        assert_eq!(
            secret.type_.as_deref(),
            Some(zeabur_identity_k8s::keys::SECRET_TYPE)
        );
        env.cleanup().await;
    }

    #[tokio::test]
    #[ignore = "needs a Kubernetes cluster (KUBECONFIG)"]
    async fn signing_keys_leave_the_installers_metadata_alone() {
        let env = Env::new().await;
        // What Helm applies over the installer-created Secret: its labels and annotations.
        let installed = json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {
                "name": KEY_SECRET,
                "labels": {"app.kubernetes.io/managed-by": "Helm"},
                "annotations": {"meta.helm.sh/release-name": "zeabur"},
            },
            "type": zeabur_identity_k8s::keys::SECRET_TYPE,
        });
        let helm_apply = |force: bool| {
            let secrets = env.admin_api::<Secret>();
            let installed = installed.clone();
            async move {
                let mut params = PatchParams::apply("helm");
                params.force = force;
                secrets
                    .patch(KEY_SECRET, &params, &Patch::Apply(installed))
                    .await
            }
        };
        helm_apply(true).await.unwrap();

        let manager = KeyManager::new(
            SecretKeyStore::new(env.zeabur_identity_api(), KEY_SECRET),
            SystemClock,
            RotationPolicy::DEFAULT,
        );
        manager.reconcile().await.unwrap();

        // `helm upgrade` applies the same object again, without taking fields from others.
        let secret = helm_apply(false).await.unwrap();
        assert_eq!(
            secret
                .labels()
                .get("app.kubernetes.io/managed-by")
                .map(String::as_str),
            Some("Helm")
        );
        assert_eq!(
            secret
                .annotations()
                .get("meta.helm.sh/release-name")
                .map(String::as_str),
            Some("zeabur")
        );
        assert!(
            secret
                .data
                .is_some_and(|data| data.contains_key(zeabur_identity_k8s::keys::DATA_KEY)),
            "the keys Zeabur Identity wrote are still there"
        );
        env.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    #[ignore = "needs a Kubernetes cluster (KUBECONFIG)"]
    async fn exactly_one_racer_wins_each_primitive() {
        let env = Env::new().await;
        let grants: Api<Grant> = env.zeabur_identity_api();

        // create_once: one Created, the rest AlreadyExists.
        let barrier = Arc::new(Barrier::new(RACERS));
        let tasks: Vec<_> = (0..RACERS)
            .map(|_| {
                let (grants, barrier) = (grants.clone(), Arc::clone(&barrier));
                tokio::spawn(async move {
                    barrier.wait().await;
                    create_once(&grants, &grant("race", None)).await.unwrap()
                })
            })
            .collect();
        let mut created = 0;
        for task in tasks {
            match task.await.unwrap() {
                CreateOutcome::Created(_) => created += 1,
                CreateOutcome::AlreadyExists => {}
            }
        }
        assert_eq!(created, 1);

        // replace_status_if_unchanged: one Replaced from the same resourceVersion.
        let base = grants.get("race").await.unwrap();
        let barrier = Arc::new(Barrier::new(RACERS));
        let tasks: Vec<_> = (0..RACERS)
            .map(|i| {
                let (grants, barrier, mut object) =
                    (grants.clone(), Arc::clone(&barrier), base.clone());
                tokio::spawn(async move {
                    object.status = Some(GrantStatus {
                        rotation: 1,
                        current_hash: format!("sha256:{i:064x}"),
                        idle_expires_at: 0,
                        last_refreshed_at: None,
                        reauth: None,
                    });
                    barrier.wait().await;
                    replace_status_if_unchanged(&grants, &object).await.unwrap()
                })
            })
            .collect();
        let (mut replaced, mut conflicts) = (0, 0);
        for task in tasks {
            match task.await.unwrap() {
                ReplaceOutcome::Replaced(_) => replaced += 1,
                ReplaceOutcome::Conflict => conflicts += 1,
                ReplaceOutcome::NotFound => panic!("object vanished"),
            }
        }
        assert_eq!((replaced, conflicts), (1, RACERS - 1));

        // delete_if_unchanged: a stale version does not delete; the current one deletes once.
        let current = grants.get("race").await.unwrap();
        let uid = current.uid().unwrap();
        let stale = base.resource_version().unwrap();
        assert_eq!(
            delete_if_unchanged(&grants, "race", &uid, &stale)
                .await
                .unwrap(),
            DeleteOutcome::Changed
        );
        let rv = current.resource_version().unwrap();
        let barrier = Arc::new(Barrier::new(RACERS));
        let tasks: Vec<_> = (0..RACERS)
            .map(|_| {
                let (grants, barrier, uid, rv) = (
                    grants.clone(),
                    Arc::clone(&barrier),
                    uid.clone(),
                    rv.clone(),
                );
                tokio::spawn(async move {
                    barrier.wait().await;
                    delete_if_unchanged(&grants, "race", &uid, &rv).await
                })
            })
            .collect();
        // k3s (kine on SQLite) answers some losing deletes with `500 unexpected end of JSON
        // input` instead of 404/409. Such an ambiguous answer is an error for the caller, who
        // must fail closed; what matters is that exactly one delete reports success.
        let (mut deleted, mut ambiguous) = (0, 0);
        for task in tasks {
            match task.await.unwrap() {
                Ok(DeleteOutcome::Deleted) => deleted += 1,
                Ok(DeleteOutcome::NotFound | DeleteOutcome::Changed) => {}
                Err(error) => {
                    assert_eq!(status_code(&error), Some(500), "{error}");
                    ambiguous += 1;
                }
            }
        }
        eprintln!("delete race: {deleted} deleted, {ambiguous} ambiguous of {RACERS}");
        assert_eq!(deleted, 1);
        assert!(grants.get_opt("race").await.unwrap().is_none());

        // A new object with the same name is not deleted by the old object's preconditions.
        create_once(&grants, &grant("race", None)).await.unwrap();
        assert_eq!(
            delete_if_unchanged(&grants, "race", &uid, &rv)
                .await
                .unwrap(),
            DeleteOutcome::Changed
        );
        env.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "needs a Kubernetes cluster (KUBECONFIG)"]
    async fn garbage_collector_deletes_expired_objects_only() {
        let env = Env::new().await;
        let grants: Api<Grant> = env.zeabur_identity_api();
        let t0 = now();
        // Room for the creates and the refresh below on a slow runner.
        let due = t0 + 10;
        for (name, expires) in [
            ("expired", Some(t0 - 10)),
            ("soon", Some(due)),
            ("extended", Some(due)),
            ("later", Some(t0 + 3600)),
            ("unlabelled", None),
        ] {
            create_once(&grants, &grant(name, expires)).await.unwrap();
        }

        let (stop, shutdown) = watch::channel(false);
        let collector = tokio::spawn({
            let (client, namespace) = (env.identity.clone(), env.namespace.clone());
            async move { gc::run::<Grant, _>(client, &namespace, SystemClock, shutdown).await }
        });

        // A refresh extends "extended" before it expires; the collector must notice.
        let mut extended = grants.get("extended").await.unwrap();
        extended
            .annotations_mut()
            .insert(EXPIRES_AT_ANNOTATION.to_owned(), (t0 + 3600).to_string());
        grants
            .replace("extended", &PostParams::default(), &extended)
            .await
            .unwrap();

        let exists = |name: &'static str| {
            let grants = grants.clone();
            async move { grants.get_opt(name).await.unwrap().is_some() }
        };
        let mut gone_expired = None;
        let mut gone_soon = None;
        for tick in 0..100 {
            if gone_expired.is_none() && !exists("expired").await {
                gone_expired = Some(tick);
            }
            if gone_soon.is_none() && !exists("soon").await {
                gone_soon = Some(now());
            }
            if gone_expired.is_some() && gone_soon.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert!(
            gone_expired.is_some(),
            "an already expired object is collected"
        );
        let soon_at = gone_soon.expect("an object is collected once it expires");
        assert!(
            soon_at >= due,
            "never before its expiry ({soon_at} < {due})"
        );

        tokio::time::sleep(Duration::from_secs(2)).await;
        for name in ["extended", "later", "unlabelled"] {
            assert!(exists(name).await, "{name} must survive");
        }
        stop.send_replace(true);
        collector.await.unwrap();
        env.cleanup().await;
    }

    /// The version of the stored credential `name`.
    async fn credential_version(env: &Env, name: &str) -> String {
        let credential = env
            .admin_api::<zeabur_identity_api::credential::Credential>()
            .get(name)
            .await
            .unwrap();
        let generation = credential.metadata.generation.unwrap();
        format!("{}/{generation}", credential.uid().unwrap())
    }

    /// Stores a passkey of alice and returns its name.
    async fn stored_passkey(env: &Env, id: &[u8]) -> String {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use zeabur_identity_k8s::credentials::KubeCredentialStore;
        use zeabur_identity_store::{CredentialStore as _, NewPasskey, passkey_credential_name};

        let name = passkey_credential_name(id);
        let passkey = NewPasskey {
            name: name.clone(),
            user: "alice".into(),
            user_subject: env
                .admin_api::<User>()
                .get("alice")
                .await
                .unwrap()
                .uid()
                .unwrap(),
            credential_id: URL_SAFE_NO_PAD.encode(id),
            record: "{}".into(),
            label: None,
            aaguid: None,
            backup_eligible: false,
            created_at: zeabur_identity_core::clock::UnixTime::from_secs(0),
        };
        KubeCredentialStore::new(env.zeabur_identity_api())
            .create(&passkey, false)
            .await
            .unwrap();
        name
    }

    /// A grant of alice, who signed in with the stored credential `credential`.
    async fn new_grant(
        env: &Env,
        name: &str,
        now: u64,
        credential: &str,
    ) -> zeabur_identity_store::NewGrant {
        zeabur_identity_store::NewGrant {
            name: name.to_owned(),
            user: "alice".into(),
            client: "kubectl".into(),
            client_uid: Some("uid-client".into()),
            grant_type: Some(zeabur_identity_api::client::GrantType::AuthorizationCode),
            session_hash: zeabur_identity_api::token_hash(b"session"),
            audience: "kubernetes".into(),
            scopes: vec!["openid".into()],
            auth_time: zeabur_identity_core::clock::UnixTime::from_secs(now),
            amr: vec!["hwk".into()],
            device_bound: false,
            expires_at: zeabur_identity_core::clock::UnixTime::from_secs(now + 3600),
            initial_hash: zeabur_identity_api::token_hash(b"token-0"),
            subject: None,
            credential: Some(credential.to_owned()),
            credential_version: Some(credential_version(env, credential).await),
            user_verified: false,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    #[ignore = "needs a Kubernetes cluster (KUBECONFIG)"]
    async fn grant_rotation_is_linearizable() {
        use zeabur_identity_api::token_hash;
        use zeabur_identity_core::clock::UnixTime;
        use zeabur_identity_k8s::grants::KubeGrantStore;
        use zeabur_identity_store::{CreateGrant, GrantStore, Rotation};

        let env = Env::new().await;
        env.admin_api::<User>()
            .create(&PostParams::default(), &user_object("alice"))
            .await
            .unwrap();
        let store = KubeGrantStore::new(env.zeabur_identity_api(), env.zeabur_identity_api());
        let passkey = stored_passkey(&env, b"cred").await;
        let t0 = now();
        let idle = UnixTime::from_secs(t0 + 1800);
        let name = format!("g-{}", "1".repeat(64));
        assert_eq!(
            store
                .create(&new_grant(&env, &name, t0, &passkey).await, idle)
                .await
                .unwrap(),
            CreateGrant::Created
        );
        assert_eq!(
            store
                .create(&new_grant(&env, &name, t0, &passkey).await, idle)
                .await
                .unwrap(),
            CreateGrant::AlreadyExists
        );

        // 64 holders of the same token rotate at once: one wins, every other one is a replay.
        let barrier = Arc::new(Barrier::new(RACERS));
        let tasks: Vec<_> = (0..RACERS)
            .map(|i| {
                let (store, name, barrier) = (store.clone(), name.clone(), Arc::clone(&barrier));
                tokio::spawn(async move {
                    barrier.wait().await;
                    let next = token_hash(format!("token-1-{i}").as_bytes());
                    store
                        .rotate(
                            &name,
                            &token_hash(b"token-0"),
                            &token_hash(b"session"),
                            &next,
                            UnixTime::from_secs(t0),
                            idle,
                        )
                        .await
                })
            })
            .collect();
        let (mut rotated, mut replays, mut errors) = (0, 0, 0);
        for task in tasks {
            match task.await.unwrap() {
                Ok(Rotation::Rotated(_)) => rotated += 1,
                Ok(Rotation::Replay) => replays += 1,
                Ok(other) => panic!("unexpected {other:?}"),
                // Heavy contention may exhaust the retries; callers fail closed.
                Err(_) => errors += 1,
            }
        }
        eprintln!("rotation race: {rotated} rotated, {replays} replays, {errors} errors");
        assert_eq!(rotated, 1);
        assert_eq!(rotated + replays + errors, RACERS);

        let grant = store.get(&name).await.unwrap().unwrap();
        assert_eq!(grant.rotation, 1);
        assert_eq!(grant.last_refreshed_at, Some(UnixTime::from_secs(t0)));
        assert_eq!(grant.spec.session_hash, token_hash(b"session"));
        let presented = grant.current_hash.clone();
        assert!(matches!(
            store
                .rotate(
                    &name,
                    "sha256:unknown",
                    "sha256:unknown",
                    &presented,
                    UnixTime::from_secs(t0),
                    idle
                )
                .await
                .unwrap(),
            Rotation::Invalid
        ));
        assert!(matches!(
            store
                .rotate(
                    &name,
                    &grant.current_hash,
                    &token_hash(b"session"),
                    &token_hash(b"late"),
                    UnixTime::from_secs(t0 + 7200),
                    idle
                )
                .await
                .unwrap(),
            Rotation::Expired
        ));
        store.revoke(&name).await.unwrap();
        store.revoke(&name).await.unwrap();
        assert!(store.get(&name).await.unwrap().is_none());
        env.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "needs a Kubernetes cluster (KUBECONFIG)"]
    #[expect(
        clippy::too_many_lines,
        reason = "one end-to-end scenario reads best top to bottom"
    )]
    async fn oauth_flow_on_kubernetes_storage() {
        use zeabur_identity_core::config::BaseUrl;
        use zeabur_identity_core::crypto::Sealer;
        use zeabur_identity_k8s::directory::KubeDirectory;
        use zeabur_identity_k8s::grants::KubeGrantStore;
        use zeabur_identity_oauth::authorize::Authentication;
        use zeabur_identity_oauth::endpoints::{FLOW_COOKIE, complete_authorization, router};
        use zeabur_identity_oauth::{AuthorizationServer, Lifetimes, OneTimeIds};

        let env = Env::new().await;
        let pp = PostParams::default();
        let alice_uid = env
            .admin_api::<User>()
            .create(
                &pp,
                &User::new(
                    "alice",
                    UserSpec {
                        username: "alice".into(),
                        display_name: None,
                        groups: vec!["ops".into()],
                        disabled: false,
                        ..UserSpec::default()
                    },
                ),
            )
            .await
            .unwrap()
            .uid()
            .unwrap();
        env.admin_api::<OAuthClient>()
            .create(
                &pp,
                &OAuthClient::new(
                    "kubectl",
                    OAuthClientSpec {
                        grant_types: None,
                        display_name: None,
                        kind: ClientType::Public,
                        redirect_uris: vec!["http://127.0.0.1:8000/".into()],
                        audiences: vec!["kubernetes".into()],
                        secret_hash: None,
                        id_token_signing_alg: None,
                        home_url: None,
                    },
                ),
            )
            .await
            .unwrap();

        // A client from `zeabur-identityctl client create` passes admission. It is created before
        // the directory starts, so the directory's initial list includes it.
        let registration = zeabur_identity_api::registration::register(
            zeabur_identity_api::registration::NewClient {
                grant_types: zeabur_identity_api::client::GrantType::DEFAULT.to_vec(),
                client_id: "dashboard".into(),
                kind: ClientType::Confidential,
                display_name: Some("Dashboard".into()),
                redirect_uris: vec!["https://dash.example.com/callback".into()],
                audiences: vec!["kubernetes".into()],
                id_token_signing_alg: None,
                home_url: None,
            },
            &env.namespace,
        )
        .unwrap();
        env.admin_api::<OAuthClient>()
            .create(&pp, &registration.manifest)
            .await
            .unwrap();

        let manager = KeyManager::new(
            SecretKeyStore::new(env.zeabur_identity_api(), KEY_SECRET),
            SystemClock,
            RotationPolicy::DEFAULT,
        );
        manager.reconcile().await.unwrap();
        let directory = KubeDirectory::new(env.zeabur_identity_api(), env.zeabur_identity_api())
            .await
            .unwrap();
        let server = Arc::new(AuthorizationServer {
            issuer: BaseUrl::parse("issuer", "https://login.example.com").unwrap(),
            lifetimes: Lifetimes::DEFAULT,
            directory,
            grants: KubeGrantStore::new(env.zeabur_identity_api(), env.zeabur_identity_api()),
            clock: SystemClock,
            keys: manager.subscribe(),
            sealer: Sealer::ephemeral().unwrap(),
            used_codes: OneTimeIds::default(),
            used_request_uris: OneTimeIds::default(),
            devices: zeabur_identity_oauth::device::DeviceGrants::default(),
        });
        let app = router(Arc::clone(&server));
        let call = |request: axum::http::Request<axum::body::Body>| {
            let app = app.clone();
            async move {
                use http_body_util::BodyExt as _;
                use tower::ServiceExt as _;
                let response = app.oneshot(request).await.unwrap();
                let status = response.status();
                let headers = response.headers().clone();
                let body = response.into_body().collect().await.unwrap().to_bytes();
                (status, headers, body)
            }
        };
        let form = |pairs: &[(&str, &str)]| {
            axum::http::Request::post("/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(axum::body::Body::from(
                    form_urlencoded::Serializer::new(String::new())
                        .extend_pairs(pairs)
                        .finish(),
                ))
                .unwrap()
        };

        let passkey = stored_passkey(&env, b"cred").await;
        let passkey_version = credential_version(&env, &passkey).await;
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        // Signs alice in to `kubectl` and returns the refresh token.
        let sign_in = async || {
            let authorize = "/authorize?client_id=kubectl&redirect_uri=http%3A%2F%2F127.0.0.1%3A8000%2F&response_type=code&scope=openid&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256";
            let (status, headers, _) = call(
                axum::http::Request::get(authorize)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(status, 303);
            let cookie = headers["set-cookie"].to_str().unwrap();
            let flow = cookie
                .strip_prefix(&format!("{FLOW_COOKIE}-"))
                .unwrap()
                .split_once('=')
                .map(|(_, value)| value)
                .unwrap()
                .split(';')
                .next()
                .unwrap();
            let auth = Authentication {
                user: "alice".into(),
                subject: alice_uid.clone(),
                auth_time: zeabur_identity_core::clock::Clock::now(&SystemClock),
                amr: vec!["hwk".into()],
                credential_version: Some(passkey_version.clone()),
                credential: Some(passkey.clone()),
                user_verified: false,
                device_bound: false,
            };
            let location = complete_authorization(&server, flow, auth).await.unwrap();
            let code = form_urlencoded::parse(location.split_once('?').unwrap().1.as_bytes())
                .find(|(k, _)| k == "code")
                .unwrap()
                .1
                .into_owned();
            let (status, _, body) = call(form(&[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("code_verifier", verifier),
                ("client_id", "kubectl"),
            ]))
            .await;
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
            let tokens: TokenReply = serde_json::from_slice(&body).unwrap();
            tokens.refresh_token.unwrap()
        };
        let first = sign_in().await;
        let grant_name = first.split('.').next().unwrap().to_owned();
        let stored = env.admin_api::<Grant>().get(&grant_name).await.unwrap();
        assert!(
            stored.status.is_none(),
            "creating a family is a single write"
        );
        let json = serde_json::to_string(&stored).unwrap();
        for secret in first.split('.').skip(1) {
            assert!(!json.contains(secret), "only hashes are stored");
        }
        let refresh = async |token: &str| {
            let (_, _, body) = call(form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", token),
                ("client_id", "kubectl"),
            ]))
            .await;
            serde_json::from_slice::<TokenReply>(&body).unwrap()
        };
        let ends_session = async |token: &str| {
            assert_eq!(refresh(token).await.error.as_deref(), Some("invalid_grant"));
            let name = token.split_once('.').unwrap().0;
            assert!(
                env.admin_api::<Grant>()
                    .get_opt(name)
                    .await
                    .unwrap()
                    .is_none()
            );
        };
        let second = refresh(&first).await.refresh_token.unwrap();
        let third = refresh(&second).await.refresh_token.unwrap();
        ends_session(&first).await;
        assert_eq!(
            refresh(&third).await.error.as_deref(),
            Some("invalid_grant")
        );

        // A session ends at the next refresh once the client no longer has its audience, whether
        // `zeabur-identityctl client create` replaced the client or a patch changed the object.
        let clients = env.admin_api::<OAuthClient>();
        let apply_kubectl_client = |audiences: Vec<String>| {
            let registration = zeabur_identity_api::registration::register(
                zeabur_identity_api::registration::NewClient {
                    grant_types: zeabur_identity_api::client::GrantType::DEFAULT.to_vec(),
                    client_id: "kubectl".into(),
                    kind: ClientType::Public,
                    display_name: None,
                    redirect_uris: vec!["http://127.0.0.1:8000/".into()],
                    audiences,
                    id_token_signing_alg: None,
                    home_url: None,
                },
                &env.namespace,
            )
            .unwrap();
            let manifest = serde_json::to_string(&registration.manifest).unwrap();
            let (ok, stderr) = kubectl(&["apply", "-f", "-"], &manifest);
            assert!(ok, "{stderr}");
        };
        for replaced in [true, false] {
            apply_kubectl_client(vec!["kubernetes".into()]);
            let token = sign_in().await;
            if replaced {
                apply_kubectl_client(vec![]);
            } else {
                clients
                    .patch(
                        "kubectl",
                        &PatchParams::default(),
                        &Patch::Merge(json!({ "spec": { "audiences": [] } })),
                    )
                    .await
                    .unwrap();
            }
            ends_session(&token).await;
        }

        apply_kubectl_client(vec!["kubernetes".into()]);
        let token = sign_in().await;
        let original = clients.get("kubectl").await.unwrap();
        clients
            .delete("kubectl", &DeleteParams::default())
            .await
            .unwrap();
        let replacement = clients
            .create(&pp, &OAuthClient::new("kubectl", original.spec.clone()))
            .await
            .unwrap();
        assert_ne!(original.uid(), replacement.uid());
        tokio::time::timeout(Duration::from_secs(10), async {
            use zeabur_identity_store::Directory as _;
            while server.directory.client("kubectl").await.unwrap().is_none() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        ends_session(&token).await;

        let token = sign_in().await;
        clients
            .patch(
                "kubectl",
                &PatchParams::default(),
                &Patch::Merge(json!({"spec":{"grantTypes":["DeviceCode"],"redirectUris":null}})),
            )
            .await
            .unwrap();
        ends_session(&token).await;

        // It authenticates with the printed secret; a wrong secret is `invalid_client`.
        let secret = registration.secret.unwrap();
        for (presented, expected) in [
            (secret.as_str(), "invalid_grant"),
            (&"0".repeat(64), "invalid_client"),
        ] {
            let (_, _, body) = call(form(&[
                ("grant_type", "authorization_code"),
                ("code", "not-a-code"),
                ("redirect_uri", "https://dash.example.com/callback"),
                ("code_verifier", verifier),
                ("client_id", "dashboard"),
                ("client_secret", presented),
            ]))
            .await;
            let error: TokenReply = serde_json::from_slice(&body).unwrap();
            assert_eq!(error.error.as_deref(), Some(expected));
        }
        drop(app);
        drop(server);
        env.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "needs a Kubernetes cluster (KUBECONFIG)"]
    #[expect(clippy::too_many_lines, reason = "one User lifecycle scenario")]
    async fn user_recreation_collects_only_the_original_users_dependents() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use zeabur_identity_api::credential::Credential;
        use zeabur_identity_api::invitation::Invitation;
        use zeabur_identity_api::upstream::{ExternalId, Issuer, Subject};
        use zeabur_identity_core::clock::UnixTime;
        use zeabur_identity_core::config::BaseUrl;
        use zeabur_identity_k8s::credentials::KubeCredentialStore;
        use zeabur_identity_k8s::grants::KubeGrantStore;
        use zeabur_identity_k8s::invitations::{Invitee, invite};
        use zeabur_identity_k8s::setup::{SETUP_SECRET, issue_setup_link};
        use zeabur_identity_store::{
            CredentialStore as _, GrantStore as _, NewExternal, NewPasskey, passkey_credential_name,
        };

        let env = Env::new().await;
        let users: Api<User> = env.admin_api();
        let credentials: Api<Credential> = env.zeabur_identity_api();
        let grants: Api<Grant> = env.zeabur_identity_api();
        let invitations: Api<Invitation> = env.zeabur_identity_api();
        let secrets: Api<Secret> = env.zeabur_identity_api();
        let credential_store = KubeCredentialStore::new(credentials.clone());
        let grant_store = KubeGrantStore::new(grants.clone(), credentials.clone());
        let user = user_object("alice");
        let pp = PostParams::default();
        let mut uid = users.create(&pp, &user).await.unwrap().uid().unwrap();
        let issuer = BaseUrl::parse("issuer", "https://login.example.com").unwrap();
        let t0 = now();
        let time = UnixTime::from_secs(t0);
        let valid_for = Duration::from_hours(1);
        let invitee = Invitee {
            username: "alice".into(),
            display_name: None,
            groups: vec![],
            account_type: AccountType::Regular,
        };

        // Setup precedes credentials; only GC, never reset, removes these dependents.
        issue_setup_link(
            env.admin.clone(),
            &env.namespace,
            &issuer,
            "alice",
            valid_for,
            false,
            time,
        )
        .await
        .unwrap();
        assert_eq!(
            secrets.get(SETUP_SECRET).await.unwrap().owner_references()[0].uid,
            uid
        );

        let mut original = None;
        for (generation, digit) in [("old", "1"), ("fresh", "2")] {
            // Before the credentials: a user who can sign in gets an invitation only with reset.
            // The old User's credentials, not yet collected, do not count.
            let invitation = invite(
                env.admin.clone(),
                &env.namespace,
                &issuer,
                &invitee,
                valid_for,
                false,
                time,
            )
            .await
            .unwrap();
            let passkey = NewPasskey {
                name: passkey_credential_name(generation.as_bytes()),
                user: "alice".into(),
                user_subject: uid.clone(),
                credential_id: URL_SAFE_NO_PAD.encode(generation.as_bytes()),
                record: "{}".into(),
                label: None,
                aaguid: None,
                backup_eligible: false,
                created_at: UnixTime::from_secs(0),
            };
            credential_store.create(&passkey, false).await.unwrap();
            let external = NewExternal {
                id: ExternalId {
                    issuer: Issuer::new("https://github.com").unwrap(),
                    subject: Subject::new(generation).unwrap(),
                },
                user: "alice".into(),
                user_subject: uid.clone(),
            };
            credential_store.link(&external, false).await.unwrap();
            let grant = format!("g-{}", digit.repeat(64));
            grant_store
                .create(
                    &new_grant(&env, &grant, t0, &passkey.name).await,
                    UnixTime::from_secs(t0 + 1800),
                )
                .await
                .unwrap();
            let metadata = [
                credentials.get(&passkey.name).await.unwrap().metadata,
                credentials.get(&external.name()).await.unwrap().metadata,
                grants.get(&grant).await.unwrap().metadata,
                invitations.get(&invitation.name).await.unwrap().metadata,
            ];
            for object in metadata {
                assert_eq!(object.owner_references.unwrap()[0].uid, uid);
            }
            if generation == "old" {
                original = Some((passkey.name, external.name(), grant, invitation.name));
                users
                    .delete("alice", &DeleteParams::background())
                    .await
                    .unwrap();
                // Recreate immediately, without waiting for GC of the original dependents.
                let replacement = users.create(&pp, &user).await.unwrap().uid().unwrap();
                assert_ne!(replacement, uid);
                uid = replacement;
            } else {
                // Wait for all old objects together; fresh ones must remain after collection.
                let (old_passkey, old_external, old_grant, old_invitation) =
                    original.as_ref().unwrap();
                tokio::time::timeout(Duration::from_secs(120), async {
                    loop {
                        if credentials.get_opt(old_passkey).await.unwrap().is_none()
                            && credentials.get_opt(old_external).await.unwrap().is_none()
                            && grants.get_opt(old_grant).await.unwrap().is_none()
                            && invitations.get_opt(old_invitation).await.unwrap().is_none()
                            && secrets.get_opt(SETUP_SECRET).await.unwrap().is_none()
                        {
                            break;
                        }
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                })
                .await
                .expect("the original User's dependents were not garbage-collected");
                assert_eq!(users.get("alice").await.unwrap().uid().unwrap(), uid);
                assert_eq!(
                    credentials.get(&passkey.name).await.unwrap().spec.user,
                    "alice"
                );
                assert_eq!(
                    credentials.get(&external.name()).await.unwrap().spec.user,
                    "alice"
                );
                assert_eq!(grants.get(&grant).await.unwrap().spec.user, "alice");
                assert_eq!(
                    invitations.get(&invitation.name).await.unwrap().spec.user,
                    "alice"
                );
            }
        }
        env.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    #[ignore = "needs a Kubernetes cluster (KUBECONFIG)"]
    #[expect(
        clippy::too_many_lines,
        reason = "one end-to-end scenario reads best top to bottom"
    )]
    async fn setup_link_is_single_use_and_replaceable() {
        use zeabur_identity_core::config::BaseUrl;
        use zeabur_identity_k8s::setup::{
            KubeSetupStore, LinkError, SETUP_SECRET, issue_setup_link,
        };
        use zeabur_identity_store::{Consume, SetupStore};

        let env = Env::new().await;
        let issuer = BaseUrl::parse("issuer", "https://login.example.com").unwrap();
        let t0 = zeabur_identity_core::clock::UnixTime::from_secs(now());
        let link = issue_setup_link(
            env.admin.clone(),
            &env.namespace,
            &issuer,
            "root",
            Duration::from_mins(60),
            false,
            t0,
        )
        .await
        .unwrap();
        assert!(
            link.url
                .starts_with("https://login.example.com/setup#token=")
        );
        let user = env.admin_api::<User>().get("root").await.unwrap();
        assert_eq!(user.spec.groups, Vec::<String>::new());
        assert_eq!(user.spec.account_type, AccountType::Admin);

        // Zeabur Identity reads the token; the Secret holds only its hash.
        let store = KubeSetupStore::new(env.zeabur_identity_api());
        let raw = link.url.split("#token=").nth(1).unwrap();
        let token = store.load(raw).await.unwrap().unwrap();
        assert_eq!(
            token.token_hash,
            zeabur_identity_api::token_hash(raw.as_bytes())
        );
        let secret: Secret = env.admin_api::<Secret>().get(SETUP_SECRET).await.unwrap();
        assert!(!serde_json::to_string(&secret).unwrap().contains(raw));

        // Regenerating invalidates what was read before.
        issue_setup_link(
            env.admin.clone(),
            &env.namespace,
            &issuer,
            "root",
            Duration::from_mins(60),
            false,
            t0,
        )
        .await
        .unwrap();
        assert_eq!(store.consume(&token).await.unwrap(), Consume::AlreadyUsed);

        // 64 concurrent redemptions of the current token: exactly one consumes it.
        let token = store.load(raw).await.unwrap().unwrap();
        let barrier = Arc::new(Barrier::new(RACERS));
        let tasks: Vec<_> = (0..RACERS)
            .map(|_| {
                let (store, token, barrier) = (store.clone(), token.clone(), Arc::clone(&barrier));
                tokio::spawn(async move {
                    barrier.wait().await;
                    store.consume(&token).await
                })
            })
            .collect();
        let mut consumed = 0;
        for task in tasks {
            if task.await.unwrap() == Ok(Consume::Consumed) {
                consumed += 1;
            }
        }
        assert_eq!(consumed, 1);
        assert!(store.load(raw).await.unwrap().is_none());

        // Zeabur Identity cannot mint a setup token itself.
        let forged = Secret {
            metadata: ObjectMeta {
                name: Some(SETUP_SECRET.into()),
                ..ObjectMeta::default()
            },
            ..Secret::default()
        };
        assert_eq!(
            status_code(
                &env.zeabur_identity_api::<Secret>()
                    .create(&PostParams::default(), &forged)
                    .await
                    .unwrap_err()
            ),
            Some(403)
        );

        // Pending invitations: root's must not survive the reset, someone else's must.
        let pending = |username: &str| zeabur_identity_k8s::invitations::Invitee {
            username: username.into(),
            display_name: None,
            groups: vec![],
            account_type: AccountType::Regular,
        };
        let mut tokens = Vec::new();
        for username in ["root", "eve"] {
            let invited = zeabur_identity_k8s::invitations::invite(
                env.admin.clone(),
                &env.namespace,
                &issuer,
                &pending(username),
                Duration::from_hours(1),
                false,
                t0,
            )
            .await
            .unwrap();
            tokens.push(invited.url.split("#token=").nth(1).unwrap().to_owned());
        }
        let with_invitations = KubeSetupStore::new(env.zeabur_identity_api())
            .with_invitations(env.zeabur_identity_api());
        for token in &tokens {
            assert!(with_invitations.load(token).await.unwrap().is_some());
        }
        // A user who already has passkeys needs an explicit reset.
        let credentials: Api<zeabur_identity_api::credential::Credential> =
            env.zeabur_identity_api();
        let store_creds =
            zeabur_identity_k8s::credentials::KubeCredentialStore::new(credentials.clone());
        zeabur_identity_store::CredentialStore::create(
            &store_creds,
            &zeabur_identity_store::NewPasskey {
                name: zeabur_identity_store::passkey_credential_name(b"cred"),
                user: "root".into(),
                user_subject: user.uid().unwrap(),
                credential_id: "Y3JlZA".into(),
                record: "{}".into(),
                label: None,
                aaguid: None,
                backup_eligible: false,
                created_at: zeabur_identity_core::clock::UnixTime::from_secs(0),
            },
            false,
        )
        .await
        .unwrap();
        let error = issue_setup_link(
            env.admin.clone(),
            &env.namespace,
            &issuer,
            "root",
            Duration::from_mins(60),
            false,
            t0,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(error, LinkError::HasCredentials { count: 1, .. }),
            "{error}"
        );
        let error = zeabur_identity_k8s::invitations::invite(
            env.admin.clone(),
            &env.namespace,
            &issuer,
            &pending("root"),
            Duration::from_hours(1),
            false,
            t0,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(error, LinkError::HasCredentials { count: 1, .. }),
            "{error}"
        );
        issue_setup_link(
            env.admin.clone(),
            &env.namespace,
            &issuer,
            "root",
            Duration::from_mins(60),
            true,
            t0,
        )
        .await
        .unwrap();
        assert!(
            credentials
                .list(&ListParams::default())
                .await
                .unwrap()
                .items
                .is_empty(),
            "--reset removed the passkey"
        );
        assert!(
            with_invitations.load(&tokens[0]).await.unwrap().is_none(),
            "--reset revoked root's invitation"
        );
        assert!(
            with_invitations.load(&tokens[1]).await.unwrap().is_some(),
            "--reset left eve's invitation alone"
        );

        // Using a link ends the user's other links, whichever of the two kinds is used.
        for use_invitation in [true, false] {
            let link = issue_setup_link(
                env.admin.clone(),
                &env.namespace,
                &issuer,
                "root",
                Duration::from_mins(60),
                false,
                t0,
            )
            .await
            .unwrap();
            let mut links = vec![link.url.split("#token=").nth(1).unwrap().to_owned()];
            for _ in 0..2 {
                let invited = zeabur_identity_k8s::invitations::invite(
                    env.admin.clone(),
                    &env.namespace,
                    &issuer,
                    &pending("root"),
                    Duration::from_hours(1),
                    false,
                    t0,
                )
                .await
                .unwrap();
                links.push(invited.url.split("#token=").nth(1).unwrap().to_owned());
            }
            let redeemed = with_invitations
                .load(&links[usize::from(use_invitation)])
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                with_invitations.consume(&redeemed).await.unwrap(),
                Consume::Consumed
            );
            for link in &links {
                assert!(with_invitations.load(link).await.unwrap().is_none());
            }
        }
        // Of two links used at the same moment, at most one is consumed.
        let mut pair = Vec::new();
        for _ in 0..2 {
            let invited = zeabur_identity_k8s::invitations::invite(
                env.admin.clone(),
                &env.namespace,
                &issuer,
                &pending("root"),
                Duration::from_hours(1),
                false,
                t0,
            )
            .await
            .unwrap();
            let link = invited.url.split("#token=").nth(1).unwrap().to_owned();
            pair.push(with_invitations.load(&link).await.unwrap().unwrap());
        }
        let (one, other) = tokio::join!(
            with_invitations.consume(&pair[0]),
            with_invitations.consume(&pair[1])
        );
        assert!(
            [one.unwrap(), other.unwrap()] != [Consume::Consumed, Consume::Consumed],
            "both links were consumed"
        );
        assert!(
            with_invitations.load(&tokens[1]).await.unwrap().is_some(),
            "eve's link stays"
        );

        // A link that a reset revoked can't end the link that the reset issued.
        let revoked = zeabur_identity_k8s::invitations::invite(
            env.admin.clone(),
            &env.namespace,
            &issuer,
            &pending("root"),
            Duration::from_hours(1),
            false,
            t0,
        )
        .await
        .unwrap();
        let revoked = revoked.url.split("#token=").nth(1).unwrap();
        let revoked = with_invitations.load(revoked).await.unwrap().unwrap();
        let fresh = issue_setup_link(
            env.admin.clone(),
            &env.namespace,
            &issuer,
            "root",
            Duration::from_mins(60),
            true,
            t0,
        )
        .await
        .unwrap();
        assert_eq!(
            with_invitations.consume(&revoked).await.unwrap(),
            Consume::AlreadyUsed
        );
        let fresh = fresh.url.split("#token=").nth(1).unwrap();
        assert!(with_invitations.load(fresh).await.unwrap().is_some());

        // root's setup link survives a reset of eve, and ends with one of root.
        for (username, stays) in [("eve", true), ("root", false)] {
            zeabur_identity_k8s::invitations::invite(
                env.admin.clone(),
                &env.namespace,
                &issuer,
                &pending(username),
                Duration::from_hours(1),
                true,
                t0,
            )
            .await
            .unwrap();
            let left = env
                .admin_api::<Secret>()
                .get_opt("zeabur-identity-setup")
                .await
                .unwrap();
            assert_eq!(left.is_some(), stays, "after a reset of {username}");
        }
        env.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    #[ignore = "needs a Kubernetes cluster (KUBECONFIG)"]
    async fn invitations_are_single_use_and_admin_only() {
        use zeabur_identity_api::invitation::{Invitation, InvitationSpec};
        use zeabur_identity_k8s::invitations::{Invitee, invite};
        use zeabur_identity_k8s::setup::KubeSetupStore;
        use zeabur_identity_store::{Consume, SetupStore as _};

        let env = Env::new().await;
        let issuer =
            zeabur_identity_core::config::BaseUrl::parse("issuer", "https://login.example.com")
                .unwrap();
        let t0 = zeabur_identity_core::clock::UnixTime::from_secs(now());
        let invitee = Invitee {
            username: "eve".into(),
            display_name: Some("Eve".into()),
            groups: vec!["dev".into()],
            account_type: AccountType::Regular,
        };
        let first = invite(
            env.admin.clone(),
            &env.namespace,
            &issuer,
            &invitee,
            Duration::from_hours(1),
            false,
            t0,
        )
        .await
        .unwrap();
        assert!(first.created_user);
        let token = first.url.split("#token=").nth(1).unwrap().to_owned();
        assert!(token.starts_with(&format!("{}.", first.name)));

        let store = KubeSetupStore::new(env.zeabur_identity_api())
            .with_invitations(env.zeabur_identity_api());
        let loaded = store.load(&token).await.unwrap().unwrap();
        assert_eq!(loaded.user, "eve");
        assert_eq!(
            loaded.token_hash,
            zeabur_identity_api::token_hash(token.as_bytes())
        );
        // Without invitations enabled, the same token refers to nothing.
        assert!(
            KubeSetupStore::new(env.zeabur_identity_api())
                .load(&token)
                .await
                .unwrap()
                .is_none()
        );

        let barrier = Arc::new(Barrier::new(RACERS));
        let tasks: Vec<_> = (0..RACERS)
            .map(|_| {
                let (store, loaded, barrier) =
                    (store.clone(), loaded.clone(), Arc::clone(&barrier));
                tokio::spawn(async move {
                    barrier.wait().await;
                    store.consume(&loaded).await
                })
            })
            .collect();
        let mut consumed = 0;
        for task in tasks {
            if task.await.unwrap() == Ok(Consume::Consumed) {
                consumed += 1;
            }
        }
        assert_eq!(consumed, 1);
        assert!(store.load(&token).await.unwrap().is_none());

        // Zeabur Identity's service account cannot mint invitations; admission rejects malformed
        // ones.
        let forged = Invitation::new(
            "inv-forged",
            InvitationSpec {
                user: "eve".into(),
                token_hash: format!("sha256:{}", "a".repeat(64)),
                expires_at: 0,
            },
        );
        let error = env
            .zeabur_identity_api::<Invitation>()
            .create(&PostParams::default(), &forged)
            .await
            .unwrap_err();
        assert_eq!(status_code(&error), Some(403), "{error}");
        let malformed = Invitation::new(
            "inv-bad",
            InvitationSpec {
                token_hash: "sha256:not-a-hash".into(),
                ..forged.spec.clone()
            },
        );
        let error = env
            .admin_api::<Invitation>()
            .create(&PostParams::default(), &malformed)
            .await
            .unwrap_err();
        assert_eq!(status_code(&error), Some(422), "{error}");
        env.cleanup().await;
    }

    /// Creates the regular account `name` and returns it as the store reads it.
    async fn stored_user(env: &Env, name: &str) -> zeabur_identity_store::User {
        let users: Api<User> = env.admin_api();
        let created = users
            .create(&PostParams::default(), &user_object(name))
            .await
            .unwrap();
        zeabur_identity_store::User {
            name: name.into(),
            subject: created.uid().unwrap(),
            username: name.into(),
            display_name: None,
            groups: vec![],
            disabled: false,
            account_type: zeabur_identity_core::account::AccountType::Regular,
        }
    }

    /// One object holds the password through every change.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "needs a Kubernetes cluster (KUBECONFIG)"]
    async fn a_password_changes_in_one_write() {
        use zeabur_identity_api::credential::Credential;
        use zeabur_identity_k8s::credentials::KubeCredentialStore;
        use zeabur_identity_store::{
            CredentialStore as _, PasswordState, PasswordWrite, Saved, SetPassword, StoredTotp,
        };

        let env = Env::new().await;
        let alice = stored_user(&env, "alice").await;
        let credentials: Api<Credential> = env.zeabur_identity_api();
        let store = KubeCredentialStore::new(credentials.clone());
        let totp = StoredTotp {
            secret: "sealed".into(),
            recovery: vec!["0".repeat(64), "1".repeat(64)],
            enrolled_step: 1,
        };

        let added = store
            .set_password(&alice, "first", Some(&totp), PasswordWrite::Add)
            .await
            .unwrap();
        assert!(matches!(added, SetPassword::Saved(_)));
        let first = store.password(&alice).await.unwrap().unwrap();
        let object = credentials.get(&first.name).await.unwrap();
        assert_eq!(object.metadata.generation, Some(1));

        let used = PasswordState {
            recovery_used: vec![1],
            totp_last_step: Some(7),
            ..PasswordState::default()
        };
        assert_eq!(store.save_state(&first, &used).await.unwrap(), Saved::Saved);
        let first = store.password(&alice).await.unwrap().unwrap();
        assert_eq!(first.state, used);

        let changed = store
            .set_password(&alice, "second", None, PasswordWrite::Replace(&first))
            .await
            .unwrap();
        let second = store.password(&alice).await.unwrap().unwrap();
        assert_eq!(
            changed,
            SetPassword::Saved(second.credential_version.clone())
        );
        assert_eq!((second.hash.as_str(), &second.totp), ("second", &None));
        assert_eq!(second.state, PasswordState::default());
        let after = credentials.get(&second.name).await.unwrap();
        assert_eq!(after.uid(), object.uid());
        assert_eq!(after.metadata.generation, Some(2));
        assert_eq!(after.owner_references(), object.owner_references());

        let used = PasswordState {
            recovery_used: vec![0],
            ..PasswordState::default()
        };
        assert_eq!(
            store.save_state(&second, &used).await.unwrap(),
            Saved::Saved
        );
        let read = store.password(&alice).await.unwrap().unwrap();
        assert_eq!(read.state, used);

        let stale = store
            .set_password(&alice, "third", None, PasswordWrite::Replace(&second))
            .await
            .unwrap();
        assert_eq!(stale, SetPassword::Conflict);
        env.cleanup().await;
    }

    /// A credential keeps its user and its kind, and a passkey keeps its key.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "needs a Kubernetes cluster (KUBECONFIG)"]
    async fn only_the_password_of_a_credential_changes() {
        use zeabur_identity_api::credential::{Credential, CredentialKind};
        use zeabur_identity_core::clock::UnixTime;
        use zeabur_identity_k8s::credentials::KubeCredentialStore;
        use zeabur_identity_store::{
            CredentialStore as _, NewPasskey, PasswordWrite, passkey_credential_name,
        };

        let env = Env::new().await;
        let pp = PostParams::default();
        let alice = stored_user(&env, "alice").await;
        let credentials: Api<Credential> = env.zeabur_identity_api();
        let store = KubeCredentialStore::new(credentials.clone());
        store
            .set_password(&alice, "first", None, PasswordWrite::Add)
            .await
            .unwrap();
        let first = store.password(&alice).await.unwrap().unwrap();

        let passkey = NewPasskey {
            name: passkey_credential_name(b"cred"),
            user: "alice".into(),
            user_subject: alice.subject.clone(),
            credential_id: "Y3JlZA".into(),
            record: "{}".into(),
            label: None,
            aaguid: None,
            backup_eligible: false,
            created_at: UnixTime::from_secs(0),
        };
        store.create(&passkey, false).await.unwrap();
        let password = credentials.get(&first.name).await.unwrap();
        let mut other_user = password.clone();
        other_user.spec.user = "mallory".into();
        let mut other_key = credentials.get(&passkey.name).await.unwrap();
        if let CredentialKind::Passkey(key) = &mut other_key.spec.kind {
            key.record = "{\"changed\":true}".into();
        }
        let mut other_kind = credentials.get(&passkey.name).await.unwrap();
        other_kind.spec.kind = password.spec.kind;
        for refused in [other_user, other_key, other_kind] {
            let error = credentials
                .replace(&refused.name_any(), &pp, &refused)
                .await
                .unwrap_err();
            assert_eq!(status_code(&error), Some(422), "{error}");
        }
        env.cleanup().await;
    }

    /// Creates `spec` as `name` with `api` and expects the API server to refuse it with 422.
    async fn refused<S>(
        api: &Api<Object<S, NotUsed>>,
        resource: &ApiResource,
        name: &str,
        spec: S,
        case: &str,
    ) where
        S: Clone + std::fmt::Debug + Serialize + serde::de::DeserializeOwned,
    {
        let object = Object::<S, NotUsed>::new(name, resource, spec);
        let error = api
            .create(&PostParams::default(), &object)
            .await
            .unwrap_err();
        assert_eq!(status_code(&error), Some(422), "{case}: {error}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "needs a Kubernetes cluster (KUBECONFIG)"]
    #[expect(
        clippy::too_many_lines,
        reason = "one admission and access table per kind"
    )]
    async fn upstream_providers_admit_only_fitting_fields_and_are_read_only() {
        use kube::api::{Patch, PatchParams};
        use zeabur_identity_api::credential::{Credential, CredentialKind, CredentialSpec};
        use zeabur_identity_api::upstream::{ExternalId, Issuer, Subject};
        use zeabur_identity_api::upstream_provider::{
            Mfa, OpenID, SECRET, UpstreamKind, UpstreamProvider, UpstreamProviderSpec,
        };

        let env = Env::new().await;
        let provider_resource = ApiResource::erase::<UpstreamProvider>(&());
        let providers: Api<Object<LooseProvider, NotUsed>> =
            Api::namespaced_with(env.admin.clone(), &env.namespace, &provider_resource);
        let github = UpstreamProviderSpec {
            client_id: "Iv1.abc".into(),
            kind: UpstreamKind::GitHub(GitHub {}),
        };
        let keycloak = UpstreamProviderSpec {
            client_id: "identity".into(),
            kind: UpstreamKind::OpenID(OpenID {
                issuer: "https://sso.example/realms/dev".into(),
                display_name: Some("Keycloak".into()),
                scopes: Some(vec!["profile".into()]),
                mfa: Mfa::Enforced,
            }),
        };
        let unnamed = UpstreamProviderSpec {
            client_id: "identity".into(),
            kind: UpstreamKind::OpenID(OpenID {
                issuer: "https://sso.example".into(),
                display_name: None,
                scopes: None,
                mfa: Mfa::default(),
            }),
        };
        let admin_providers: Api<UpstreamProvider> = env.admin_api();
        for (name, spec) in [
            ("github", &github),
            ("keycloak", &keycloak),
            ("unnamed", &unnamed),
        ] {
            admin_providers
                .create(
                    &PostParams::default(),
                    &UpstreamProvider::new(name, spec.clone()),
                )
                .await
                .unwrap();
        }
        let loose_github = LooseProvider {
            client_id: Some("Iv1.abc".into()),
            github: Some(GitHub {}),
            openid: None,
        };
        let loose_keycloak = LooseProvider {
            client_id: Some("identity".into()),
            github: None,
            openid: Some(LooseOpenId {
                issuer: Some("https://sso.example/realms/dev".into()),
                display_name: Some("Keycloak".into()),
                scopes: Some(vec!["profile".into()]),
                mfa: Some("Enforced".into()),
            }),
        };
        let openid = |change: fn(&mut LooseOpenId)| {
            let mut spec = loose_keycloak.clone();
            change(spec.openid.as_mut().unwrap());
            spec
        };
        let client = |client_id: Option<&str>| LooseProvider {
            client_id: client_id.map(Into::into),
            ..LooseProvider::default()
        };
        for (case, name, spec) in [
            ("neither kind", "a", client(Some("c"))),
            (
                "both kinds",
                "b",
                LooseProvider {
                    github: Some(GitHub {}),
                    openid: Some(LooseOpenId {
                        issuer: Some("https://sso.example".into()),
                        ..LooseOpenId::default()
                    }),
                    ..client(Some("c"))
                },
            ),
            (
                "openid without issuer",
                "c",
                LooseProvider {
                    openid: Some(LooseOpenId::default()),
                    ..client(Some("c"))
                },
            ),
            (
                "no client ID",
                "d",
                LooseProvider {
                    github: Some(GitHub {}),
                    ..client(None)
                },
            ),
            (
                "http issuer",
                "f",
                openid(|o| o.issuer = Some("http://sso.example".into())),
            ),
            (
                "issuer with a query",
                "g",
                openid(|o| o.issuer = Some("https://sso.example?x=1".into())),
            ),
            (
                "issuer with a fragment",
                "h",
                openid(|o| o.issuer = Some("https://sso.example#x".into())),
            ),
            (
                "issuer with user information",
                "i",
                openid(|o| o.issuer = Some("https://u@sso.example".into())),
            ),
            (
                "scope with a space",
                "j",
                openid(|o| o.scopes = Some(vec!["a b".into()])),
            ),
            (
                "empty display name",
                "k",
                openid(|o| o.display_name = Some(String::new())),
            ),
            (
                "mfa in lowercase",
                "m",
                openid(|o| o.mfa = Some("enforced".into())),
            ),
            (
                "empty client ID",
                "l",
                LooseProvider {
                    github: Some(GitHub {}),
                    ..client(Some(""))
                },
            ),
            ("name with a capital", "GitHub", loose_github.clone()),
            ("name with a dot", "git.hub", loose_github.clone()),
            ("name ending in a dash", "github-", loose_github.clone()),
        ] {
            refused(&providers, &provider_resource, name, spec, case).await;
        }

        // Credentials: exactly one of passkey and external.
        let credential_resource = ApiResource::erase::<Credential>(&());
        let credentials: Api<Object<LooseCredential, NotUsed>> =
            Api::namespaced_with(env.admin.clone(), &env.namespace, &credential_resource);
        let external = ExternalId {
            issuer: Issuer::new("https://github.com").unwrap(),
            subject: Subject::new("1").unwrap(),
        };
        let passkey = Passkey {
            credential_id: "AAEC".into(),
            record: "{}".into(),
            backup_eligible: false,
            aaguid: None,
            label: None,
        };
        for (case, spec) in [
            (
                "neither",
                LooseCredential {
                    user: "alice".into(),
                    ..LooseCredential::default()
                },
            ),
            (
                "both",
                LooseCredential {
                    user: "alice".into(),
                    external: Some(external.clone()),
                    passkey: Some(passkey),
                },
            ),
        ] {
            refused(&credentials, &credential_resource, "c-refused", spec, case).await;
        }
        let linked = Credential::new(
            "c-linked",
            CredentialSpec {
                user: "alice".into(),
                kind: CredentialKind::External(external),
            },
        );
        env.admin_api::<Credential>()
            .create(&PostParams::default(), &linked)
            .await
            .unwrap();

        // Zeabur Identity reads providers and their one Secret, and writes neither.
        let as_identity: Api<UpstreamProvider> = env.zeabur_identity_api();
        assert!(as_identity.get("keycloak").await.is_ok());
        assert!(as_identity.list(&ListParams::default()).await.is_ok());
        let new = UpstreamProvider::new("other", github.clone());
        assert_eq!(
            status_code(
                &as_identity
                    .create(&PostParams::default(), &new)
                    .await
                    .unwrap_err()
            ),
            Some(403)
        );
        assert_eq!(
            status_code(
                &as_identity
                    .delete("github", &DeleteParams::default())
                    .await
                    .unwrap_err()
            ),
            Some(403)
        );
        let secrets: Api<Secret> = env.zeabur_identity_api();
        assert_eq!(
            status_code(&secrets.get(SECRET).await.unwrap_err()),
            Some(404)
        );
        let identity_credentials: Api<Credential> =
            Api::namespaced(env.identity.clone(), &env.namespace);
        // Zeabur Identity cannot change a credential; the account owner deletes it instead.
        let error = identity_credentials
            .patch(
                "c-linked",
                &PatchParams::default(),
                &Patch::Merge(&SpecPatch {
                    spec: UserPatch {
                        user: "mallory".into(),
                    },
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(status_code(&error), Some(403), "{error}");
        env.cleanup().await;
    }

    /// With the chart's RBAC, the watch publishes each added, changed and deleted provider, and
    /// the client secret is read fresh at each call.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "needs a Kubernetes cluster (KUBECONFIG)"]
    #[expect(clippy::too_many_lines, reason = "one watch and one rotation scenario")]
    async fn provider_changes_and_secret_rotation_are_seen_without_a_restart() {
        use k8s_openapi::ByteString;
        use kube::api::{Patch, PatchParams};
        use zeabur_identity_api::upstream_provider::{
            Mfa, OpenID, SECRET, UpstreamKind, UpstreamProvider, UpstreamProviderSpec,
        };
        use zeabur_identity_k8s::upstream;

        let env = Env::new().await;
        let (tx, mut rx) = watch::channel(None::<Vec<(String, Option<String>)>>);
        let watcher = tokio::spawn(upstream::watch(env.zeabur_identity_api(), move |objects| {
            let seen = objects
                .iter()
                .map(|o| {
                    let issuer = match &o.spec.kind {
                        UpstreamKind::OpenID(openid) => Some(openid.issuer.clone()),
                        UpstreamKind::GitHub(_) => None,
                    };
                    (o.name_any(), issuer)
                })
                .collect();
            tx.send_replace(Some(seen));
        }));
        let mut wait_for = async |expected: Vec<(&str, Option<&str>)>| {
            let expected: Vec<(String, Option<String>)> = expected
                .into_iter()
                .map(|(n, i)| (n.to_owned(), i.map(str::to_owned)))
                .collect();
            tokio::time::timeout(
                Duration::from_secs(30),
                rx.wait_for(|seen| seen.as_ref() == Some(&expected)),
            )
            .await
            .unwrap_or_else(|_| panic!("watch never published {expected:?}"))
            .unwrap();
        };
        wait_for(vec![]).await;

        let providers: Api<UpstreamProvider> = env.admin_api();
        let keycloak = |issuer: &str| -> UpstreamProvider {
            UpstreamProvider::new(
                "keycloak",
                UpstreamProviderSpec {
                    client_id: "identity".into(),
                    kind: UpstreamKind::OpenID(OpenID {
                        issuer: issuer.into(),
                        display_name: Some("Keycloak".into()),
                        scopes: None,
                        mfa: Mfa::default(),
                    }),
                },
            )
        };
        providers
            .create(
                &PostParams::default(),
                &keycloak("https://sso.example/realms/a"),
            )
            .await
            .unwrap();
        wait_for(vec![("keycloak", Some("https://sso.example/realms/a"))]).await;
        providers
            .patch(
                "keycloak",
                &PatchParams::default(),
                &Patch::Merge(&SpecPatch {
                    spec: OpenIdPatch {
                        openid: IssuerPatch {
                            issuer: "https://sso.example/realms/b".into(),
                        },
                    },
                }),
            )
            .await
            .unwrap();
        wait_for(vec![("keycloak", Some("https://sso.example/realms/b"))]).await;
        providers
            .delete("keycloak", &DeleteParams::default())
            .await
            .unwrap();
        wait_for(vec![]).await;
        watcher.abort();

        let identity_secrets: Api<Secret> = env.zeabur_identity_api();
        let missing = upstream::client_secret(&identity_secrets, "keycloak")
            .await
            .unwrap_err();
        assert!(missing.contains("does not exist"), "{missing}");
        let admin_secrets: Api<Secret> = env.admin_api();
        let secret = |value: &str| Secret {
            metadata: ObjectMeta {
                name: Some(SECRET.to_owned()),
                ..ObjectMeta::default()
            },
            data: Some(BTreeMap::from([(
                "keycloak".to_owned(),
                ByteString(value.as_bytes().to_vec()),
            )])),
            ..Secret::default()
        };
        admin_secrets
            .create(&PostParams::default(), &secret("first\n"))
            .await
            .unwrap();
        assert_eq!(
            upstream::client_secret(&identity_secrets, "keycloak")
                .await
                .unwrap(),
            "first"
        );
        let missing = upstream::client_secret(&identity_secrets, "github")
            .await
            .unwrap_err();
        assert!(missing.contains("has no key github"), "{missing}");
        admin_secrets
            .replace(SECRET, &PostParams::default(), &secret("second"))
            .await
            .unwrap();
        assert_eq!(
            upstream::client_secret(&identity_secrets, "keycloak")
                .await
                .unwrap(),
            "second"
        );
        env.cleanup().await;
    }

    fn kubectl(args: &[&str], stdin: &str) -> (bool, String) {
        use std::io::Write as _;
        use std::process::{Command, Stdio};
        let mut child = Command::new("kubectl")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("kubectl must be on PATH");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }

    /// The RBAC and admission policy in `docs/users/provisioning.mdx`, applied as written (with
    /// this test's namespace), bound a sync tool that writes with server-side apply and merge
    /// patches: PATCH reaches admission as CREATE or UPDATE.
    #[tokio::test]
    #[ignore = "needs a Kubernetes cluster (KUBECONFIG)"]
    #[expect(
        clippy::too_many_lines,
        reason = "one end-to-end scenario reads best top to bottom"
    )]
    async fn provisioning_guide_policy_bounds_the_sync_tool() {
        let env = Env::new().await;
        let ns = env.namespace.clone();
        let policy = format!("zeabur-identity-user-sync-{ns}");
        let guide = include_str!("../../../docs/users/provisioning.mdx");
        let manifests = guide
            .split("```yaml\n")
            .skip(1)
            .filter_map(|block| block.split("\n```").next())
            .collect::<Vec<_>>()
            .join("\n---\n")
            .replace("zeabur-identity", &ns)
            .replace("zeabur-identity-user-sync", &policy);
        let (ok, stderr) = kubectl(&["apply", "-f", "-"], &manifests);
        assert!(ok, "{stderr}");
        // The message of the guide's validation that starts with this expression.
        let rule = |expression: &str| {
            let (_, rest) = manifests
                .split_once(&format!("- expression: {expression}"))
                .unwrap_or_else(|| panic!("no validation {expression}"));
            let (_, message) = rest.split_once("message: ").unwrap();
            message.lines().next().unwrap().to_owned()
        };
        let created_only = rule("variables.wasManaged");
        let keeps_label = rule("variables.managed");
        // The User schema refuses it before the policy does.
        let name_is_username = "metadata.name must be the same as spec.username".to_owned();
        let allowlisted = rule("\"!has(object.spec.groups)");
        let admin = rule("variables.admin == variables.wasAdmin");

        // A user created by an admin, outside the tool's reach.
        env.admin_api::<User>()
            .create(
                &PostParams::default(),
                &User::new(
                    "root",
                    UserSpec {
                        username: "root".into(),
                        account_type: AccountType::Admin,
                        ..UserSpec::default()
                    },
                ),
            )
            .await
            .unwrap();

        let as_tool = format!("--as=system:serviceaccount:{ns}:user-sync");
        let user = |name: &str, username: &str, labelled: bool, spec: &str| {
            let labels = if labelled {
                "\n  labels: {identity.zeabur.com/source: directory}"
            } else {
                ""
            };
            format!(
                "apiVersion: identity.zeabur.com/v1alpha1\nkind: User\nmetadata:\n  name: {name}\n  namespace: {ns}{labels}\nspec: {{username: {username}{spec}}}\n"
            )
        };

        // `--force-conflicts`, as a compromised tool would: field ownership is not the boundary,
        // admission is.
        let apply = |manifest: &str| {
            kubectl(
                &[
                    "apply",
                    "--server-side",
                    "--force-conflicts",
                    "--field-manager=user-sync",
                    &as_tool,
                    "-f",
                    "-",
                ],
                manifest,
            )
        };

        // The policy takes a moment to reach the admission plugin: wait until it refuses.
        let mallory = user("mallory", "mallory", true, ", accountType: Admin");
        let mut refused = None;
        for _ in 0..60 {
            let (ok, stderr) = apply(&mallory);
            if !ok {
                refused = Some(stderr);
                break;
            }
            kubectl(&["-n", &ns, "delete", "zbuser", "mallory"], "");
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let refused = refused.expect("the policy never took effect");
        assert!(refused.contains(&admin), "{refused}");

        // Server-side apply: create (CREATE) and change (UPDATE) a managed user.
        let (ok, stderr) = apply(&user("ana", "ana", true, ", groups: [dev]"));
        assert!(ok, "{stderr}");
        let (ok, stderr) = apply(&user(
            "ana",
            "ana",
            true,
            ", groups: [dev, ops], disabled: true",
        ));
        assert!(ok, "{stderr}");

        for (manifest, message) in [
            (
                user("ana", "ana", true, ", groups: [finance]"),
                &allowlisted,
            ),
            (user("ana", "ana", false, ", groups: [dev]"), &keeps_label),
            (user("bob", "bob", false, ""), &keeps_label),
            (user("eve", "root", true, ""), &name_is_username),
            (user("root", "root", true, ", groups: [dev]"), &created_only),
        ] {
            let (ok, stderr) = apply(&manifest);
            assert!(!ok && stderr.contains(message), "{manifest}\n{stderr}");
        }

        // A merge patch is admitted as UPDATE too.
        let disable = json!({ "spec": { "disabled": true } }).to_string();
        let make_admin = json!({ "spec": { "accountType": "Admin" } }).to_string();
        let (ok, stderr) = kubectl(
            &[
                "-n",
                &ns,
                "patch",
                "zbuser",
                "root",
                &as_tool,
                "--type=merge",
                "-p",
                &disable,
            ],
            "",
        );
        assert!(!ok && stderr.contains(&created_only), "{stderr}");
        let (ok, stderr) = kubectl(
            &[
                "-n",
                &ns,
                "patch",
                "zbuser",
                "ana",
                &as_tool,
                "--type=merge",
                "-p",
                &make_admin,
            ],
            "",
        );
        assert!(!ok && stderr.contains(&admin), "{stderr}");

        // An admin may make a managed user an admin account. The tool's updates keep it and may
        // not change it back.
        let (ok, stderr) = kubectl(
            &[
                "-n",
                &ns,
                "patch",
                "zbuser",
                "ana",
                "--type=merge",
                "-p",
                &make_admin,
            ],
            "",
        );
        assert!(ok, "{stderr}");
        let (ok, stderr) = apply(&user("ana", "ana", true, ", groups: [dev]"));
        assert!(ok, "{stderr}");
        let manifest = user("ana", "ana", true, ", groups: [dev], accountType: Regular");
        let (ok, stderr) = apply(&manifest);
        assert!(!ok && stderr.contains(&admin), "{manifest}\n{stderr}");

        // RBAC: no delete, nothing but users.
        for args in [
            vec!["-n", &ns, "delete", "zbuser", "ana", &as_tool],
            vec!["-n", &ns, "get", "zbcred", &as_tool],
            vec!["-n", &ns, "get", "zbinvite", &as_tool],
            vec!["-n", &ns, "get", "secrets", &as_tool],
        ] {
            let (ok, stderr) = kubectl(&args, "");
            assert!(!ok && stderr.contains("Forbidden"), "{args:?}\n{stderr}");
        }

        let root = env.admin_api::<User>().get("root").await.unwrap();
        assert!(!root.spec.disabled);
        let ana = env.admin_api::<User>().get("ana").await.unwrap();
        assert_eq!(ana.spec.groups, ["dev"]);
        assert_eq!(ana.spec.account_type, AccountType::Admin);

        for kind in [
            "validatingadmissionpolicybinding",
            "validatingadmissionpolicy",
        ] {
            kubectl(&["delete", kind, &policy], "");
        }
        env.cleanup().await;
    }

    /// Against kube-apiserver: only a change of the spec raises the generation, the versions in a
    /// `Grant` are stored, and creation times order a credential and a session.
    #[tokio::test]
    #[ignore = "needs a Kubernetes cluster (KUBECONFIG)"]
    async fn a_session_ends_with_its_credential() {
        use zeabur_identity_core::clock::UnixTime;
        use zeabur_identity_k8s::credentials::KubeCredentialStore;
        use zeabur_identity_k8s::grants::KubeGrantStore;
        use zeabur_identity_store::{
            CreateGrant, CredentialStore as _, GrantStore as _, PasswordState, PasswordWrite,
            SetPassword,
        };

        let env = Env::new().await;
        let alice = stored_user(&env, "alice").await;
        let credentials = KubeCredentialStore::new(env.zeabur_identity_api());
        let grants: Api<Grant> = env.zeabur_identity_api();
        let store = KubeGrantStore::new(grants.clone(), env.zeabur_identity_api());
        let passkey = stored_passkey(&env, b"cred").await;
        let set = async |hash: &str, write: PasswordWrite<'_>| {
            let saved = credentials.set_password(&alice, hash, None, write).await;
            let SetPassword::Saved(version) = saved.unwrap() else {
                panic!("the password was not saved")
            };
            version
        };
        set("first", PasswordWrite::Add).await;
        let first = credentials.password(&alice).await.unwrap().unwrap();

        let t0 = now();
        let idle = UnixTime::from_secs(t0 + 1800);
        let names = ["1", "2", "3"].map(|digit| format!("g-{}", digit.repeat(64)));
        let [by_passkey, by_password, unversioned] = &names;
        for (name, credential) in [(by_passkey, &passkey), (by_password, &first.name)] {
            let grant = new_grant(&env, name, t0, credential).await;
            assert_eq!(
                store.create(&grant, idle).await.unwrap(),
                CreateGrant::Created
            );
        }
        let mut old = grants.get(by_password).await.unwrap();
        old.metadata = ObjectMeta {
            name: Some(unversioned.clone()),
            ..ObjectMeta::default()
        };
        old.spec.credential_version = None;
        grants.create(&PostParams::default(), &old).await.unwrap();
        let valid = async || {
            let mut valid = Vec::new();
            for name in &names {
                valid.push(store.get(name).await.unwrap().is_some());
            }
            valid
        };

        // What sign-ins write to the status changes nothing.
        let state = PasswordState {
            recovery_used: vec![0],
            ..PasswordState::default()
        };
        credentials.save_state(&first, &state).await.unwrap();
        credentials
            .touch(&passkey, UnixTime::from_secs(t0))
            .await
            .unwrap();
        assert_eq!(valid().await, [true, true, false]);

        let proof = store
            .get(by_password)
            .await
            .unwrap()
            .unwrap()
            .verification();
        let first = credentials.password(&alice).await.unwrap().unwrap();
        let version = set("second", PasswordWrite::Replace(&first)).await;
        assert_eq!(valid().await, [true, false, false]);
        let hash = zeabur_identity_api::token_hash(b"token-0");
        let renewed = store
            .renew_proof(by_password, &hash, &proof, &version)
            .await;
        assert!(renewed.unwrap());
        assert_eq!(valid().await, [true, true, false]);

        let second = credentials.password(&alice).await.unwrap().unwrap();
        credentials
            .remove_password(&alice, &second, &[&second.name, &passkey])
            .await
            .unwrap();
        set("third", PasswordWrite::Add).await;
        assert_eq!(valid().await, [true, false, false]);

        env.admin_api::<zeabur_identity_api::credential::Credential>()
            .delete(&passkey, &DeleteParams::default())
            .await
            .unwrap();
        assert_eq!(valid().await, [false, false, false]);
        env.cleanup().await;
    }
}
