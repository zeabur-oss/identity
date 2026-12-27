//! End to end on a real cluster: Zeabur Identity runs as a pod from its image, `kube-config`
//! prepares kube-apiserver, an admin enrols a passkey from a setup link and signs in, and
//! kube-apiserver accepts the resulting access token (`kubectl auth whoami`). Then cert-manager
//! renews the internal certificate and Zeabur Identity gets a new signing key: kube-apiserver
//! accepts a new token with the configuration it already has.
//!
//! Needs a k3s cluster with cert-manager whose kube-apiserver reads its
//! `AuthenticationConfiguration` from a directory on this machine, and the image in the
//! cluster's registry. CI sets this up (see the
//! `kubernetes` job, `scripts/ci/kubernetes.sh`):
//!
//! - `KUBECONFIG`: the cluster admin;
//! - `ZEABUR_IDENTITY_E2E_IMAGE`: the image name inside the cluster;
//! - `ZEABUR_IDENTITY_E2E_AUTHN_DIR`: the host directory mounted at kube-apiserver's configuration
//!   path.
//!
//! Run: `cargo nextest run --run-ignored only -E 'binary(e2e) and not test(keycloak)'`. The
//! Keycloak scenario needs Keycloak too: `scripts/keycloak-e2e.sh` runs it.

#[cfg(test)]
mod tests {
    use std::io::BufRead as _;
    use std::net::IpAddr;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use axum::body::Bytes;
    use axum::http::{HeaderMap, Method, Request, StatusCode, header};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use http_body_util::{BodyExt as _, Full};
    use hyper_util::rt::TokioIo;
    use k8s_openapi::api::apps::v1::{Deployment, DeploymentSpec};
    use k8s_openapi::api::authentication::v1::SelfSubjectReview;
    use k8s_openapi::api::core::v1::{
        ConfigMap, ConfigMapVolumeSource, Container, EnvVar, HTTPGetAction, Namespace, Node, Pod,
        PodSpec, PodTemplateSpec, Probe, Secret, SecretVolumeSource, Service, ServicePort,
        ServiceSpec, Volume, VolumeMount,
    };
    use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, Time};
    use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
    use k8s_openapi::{ClusterResourceScope, NamespaceResourceScope};
    use kube::api::{Api, DeleteParams, ListParams, ObjectMeta, Patch, PatchParams, PostParams};
    use kube::config::Kubeconfig;
    use kube::core::object::NotUsed;
    use kube::core::{GroupVersionKind, Object};
    use kube::discovery::pinned_kind;
    use kube::runtime::wait::await_condition;
    use kube::{Client, Resource, ResourceExt as _};
    use passkey::client::DefaultClientData;
    use passkey::types::webauthn::{CredentialCreationOptions, CredentialRequestOptions};
    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::{CertificateDer, ServerName};
    use serde::de::DeserializeOwned;
    use serde::{Deserialize, Serialize};
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;
    use url::Url;
    use zeabur_identity_api::client::{Algorithm, ClientType, OAuthClient, OAuthClientSpec};
    use zeabur_identity_api::credential::{Credential, CredentialKind};
    use zeabur_identity_api::upstream_provider::{
        OpenID, UpstreamKind, UpstreamProvider, UpstreamProviderSpec,
    };
    use zeabur_identity_api::user::{AccountType, User};
    use zeabur_identity_api::{USER_LABEL, definitions};
    use zeabur_identity_core::clock::{Clock as _, SystemClock, UnixTime};
    use zeabur_identity_core::config::BaseUrl;
    use zeabur_identity_core::protocol::JWKS_PATH;
    use zeabur_identity_k8s::keys::SecretKeyStore;
    use zeabur_identity_k8s::kube_config::{self, DiscoveryMode, Distro};
    use zeabur_identity_k8s::manifest::Manifest;
    use zeabur_identity_k8s::setup::issue_setup_link;
    use zeabur_identity_k8s::{KEY_SECRET, deployment, internal_tls, rbac};
    use zeabur_identity_keys::base64url;
    use zeabur_identity_keys::rotation::{KeyRecord, KeyRing};
    use zeabur_identity_keys::signing::SigningKey;
    use zeabur_identity_keys::store::{self, KeyStore as _, StoreError};
    use zeabur_identity_oauth::endpoints::FLOW_COOKIE;
    use zeabur_identity_signin::CEREMONY_COOKIE;
    use zeabur_identity_signin::account::SESSION_COOKIE;
    use zeabur_identity_signin::upstream::UPSTREAM_COOKIE;
    use zeabur_identity_test_support::{Device, device};

    const ISSUER: &str = "https://identity.e2e.invalid";
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    const REDIRECT: &str = "http://127.0.0.1:8000/";
    /// kube-apiserver re-reads the file about once a minute and then waits for discovery.
    const APISERVER_PICKUP: Duration = Duration::from_secs(180);
    const EMPTY_AUTHN: &str = "apiVersion: apiserver.config.k8s.io/v1\nkind: AuthenticationConfiguration\nanonymous:\n  enabled: false\njwt: []\n";

    fn env(name: &str) -> String {
        std::env::var(name).unwrap_or_else(|_| panic!("{name} must be set (see tests/e2e.rs)"))
    }

    /// Server-side apply of `object` through `api`.
    async fn apply_to<K>(api: &Api<K>, object: &K)
    where
        K: Resource + Serialize + DeserializeOwned + Clone + std::fmt::Debug + Sync,
    {
        api.patch(
            &object.name_any(),
            &PatchParams::apply("zeabur-identity-e2e").force(),
            &Patch::Apply(object),
        )
        .await
        .unwrap();
    }

    async fn apply_namespaced<K>(client: &Client, object: &K)
    where
        K: Resource<Scope = NamespaceResourceScope, DynamicType = ()>
            + Serialize
            + DeserializeOwned
            + Clone
            + std::fmt::Debug
            + Sync,
    {
        let api = Api::namespaced(client.clone(), object.namespace().as_deref().unwrap());
        apply_to(&api, object).await;
    }

    async fn apply_cluster<K>(client: &Client, object: &K)
    where
        K: Resource<Scope = ClusterResourceScope, DynamicType = ()>
            + Serialize
            + DeserializeOwned
            + Clone
            + std::fmt::Debug
            + Sync,
    {
        apply_to(&Api::all(client.clone()), object).await;
    }

    /// Server-side apply of one object of an installation.
    async fn apply(client: &Client, manifest: &Manifest) {
        match manifest {
            Manifest::Namespace(object) => apply_cluster(client, &**object).await,
            Manifest::ClusterRoleBinding(object) => apply_cluster(client, &**object).await,
            Manifest::ServiceAccount(object) => apply_namespaced(client, &**object).await,
            Manifest::Role(object) => apply_namespaced(client, &**object).await,
            Manifest::RoleBinding(object) => apply_namespaced(client, &**object).await,
            Manifest::Secret(object) => apply_namespaced(client, &**object).await,
            Manifest::Service(object) => apply_namespaced(client, &**object).await,
            Manifest::Deployment(object) => apply_namespaced(client, &**object).await,
        }
    }

    /// A JSON body with no members.
    type Empty = std::collections::BTreeMap<String, String>;

    #[derive(Serialize)]
    struct TokenBody<'a> {
        token: &'a str,
    }

    #[derive(Serialize)]
    struct SetupBody<'a, C> {
        token: &'a str,
        credential: &'a C,
        label: &'a str,
    }

    #[derive(Serialize)]
    struct CredentialBody<'a, C> {
        credential: &'a C,
    }

    #[derive(Serialize)]
    struct ProviderBody<'a> {
        provider: &'a str,
    }

    #[derive(Debug, Deserialize)]
    struct Tokens {
        #[serde(rename = "access_token")]
        access: String,
        #[serde(rename = "refresh_token")]
        refresh: String,
        #[serde(rename = "id_token")]
        id: Option<String>,
    }

    #[derive(Debug, Deserialize)]
    struct OAuthError {
        error: String,
    }

    #[derive(Debug, Deserialize)]
    struct Redirect {
        redirect_to: String,
    }

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    struct UserInfo {
        sub: String,
    }

    /// A merge patch of `spec`.
    #[derive(Debug, Serialize)]
    struct SpecPatch<S> {
        spec: S,
    }

    #[derive(Debug, Serialize)]
    struct DisabledPatch {
        disabled: bool,
    }

    #[derive(Debug, Serialize)]
    #[serde(rename_all = "camelCase")]
    struct AccountTypePatch {
        account_type: AccountType,
    }

    /// The members of kubelet's stats summary that the memory check reads.
    #[derive(Deserialize)]
    struct StatsSummary {
        pods: Vec<PodStats>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct PodStats {
        pod_ref: PodRef,
        memory: Option<PodMemory>,
    }

    #[derive(Deserialize)]
    struct PodRef {
        namespace: String,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct PodMemory {
        working_set_bytes: Option<u64>,
    }

    #[derive(Serialize)]
    struct Measurement {
        pod_working_set_bytes: u64,
    }

    /// A kubeconfig with one cluster and one bearer token.
    #[derive(Serialize)]
    #[serde(rename_all = "kebab-case")]
    struct TokenConfig {
        api_version: &'static str,
        kind: &'static str,
        clusters: Vec<Named<ClusterEntry>>,
        users: Vec<Named<UserEntry>>,
        contexts: Vec<Named<ContextEntry>>,
        current_context: &'static str,
    }

    #[derive(Serialize)]
    struct Named<T> {
        name: &'static str,
        #[serde(flatten)]
        entry: T,
    }

    #[derive(Serialize)]
    struct ClusterEntry {
        cluster: Cluster,
    }

    #[derive(Serialize)]
    #[serde(rename_all = "kebab-case")]
    struct Cluster {
        server: Option<String>,
        certificate_authority_data: Option<String>,
    }

    #[derive(Serialize)]
    struct UserEntry {
        user: TokenUser,
    }

    #[derive(Serialize)]
    struct TokenUser {
        token: String,
    }

    #[derive(Serialize)]
    struct ContextEntry {
        context: Context,
    }

    #[derive(Serialize)]
    struct Context {
        cluster: &'static str,
        user: &'static str,
    }

    /// A merge patch of a Deployment's pod template.
    #[derive(Debug, Serialize)]
    struct TemplatePatch {
        spec: TemplateSpecPatch,
    }

    #[derive(Debug, Serialize)]
    struct TemplateSpecPatch {
        template: PodPatch,
    }

    #[derive(Debug, Serialize)]
    struct PodPatch {
        spec: PodSpecPatch,
    }

    #[derive(Debug, Serialize)]
    struct PodSpecPatch {
        volumes: Vec<Volume>,
        containers: Vec<Container>,
    }

    /// cert-manager's Certificate, of which the tests read and write only the conditions.
    type Certificate = Object<CertificateSpec, CertificateStatus>;

    #[derive(Clone, Debug, Default, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct CertificateSpec {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secret_name: Option<String>,
    }

    #[derive(Clone, Debug, Default, Serialize, Deserialize)]
    struct CertificateStatus {
        #[serde(default)]
        conditions: Vec<CertificateCondition>,
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct CertificateCondition {
        #[serde(rename = "type")]
        kind: String,
        status: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        last_transition_time: Option<Time>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        observed_generation: Option<i64>,
    }

    #[derive(Debug, Serialize)]
    struct StatusPatch<S> {
        status: S,
    }

    async fn wait_for<F, Fut>(what: &str, timeout: Duration, mut check: F)
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = bool>,
    {
        let deadline = Instant::now() + timeout;
        while !check().await {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    /// Waits until the Deployment's rollout is complete, as `kubectl rollout status` decides: the
    /// controller saw the current generation, and every replica is updated and available.
    async fn rolled_out(deployments: &Api<Deployment>, name: &str, what: &str) {
        let completed = await_condition(deployments.clone(), name, |d: Option<&Deployment>| {
            d.is_some_and(|d| {
                let want = d.spec.as_ref().and_then(|s| s.replicas).unwrap_or(1);
                d.status.as_ref().is_some_and(|s| {
                    s.observed_generation >= d.metadata.generation
                        && s.updated_replicas.unwrap_or(0) == want
                        && s.replicas.unwrap_or(0) == want
                        && s.available_replicas.unwrap_or(0) == want
                })
            })
        });
        tokio::time::timeout(Duration::from_secs(180), completed)
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for {what}"))
            .unwrap();
    }

    /// Writes kube-apiserver's configuration atomically (it re-reads the file by path).
    fn write_authn(dir: &Path, contents: &str) {
        let staging = dir.join(".authn.yaml.tmp");
        std::fs::write(&staging, contents).unwrap();
        std::fs::rename(&staging, dir.join("authn.yaml")).unwrap();
    }

    struct Reply {
        status: StatusCode,
        headers: HeaderMap,
        body: Bytes,
    }

    impl Reply {
        fn json<T: DeserializeOwned>(&self) -> T {
            serde_json::from_slice(&self.body)
                .unwrap_or_else(|error| panic!("{error}: {:?}", self.body))
        }
        fn cookie(&self, name: &str) -> String {
            self.headers
                .get_all(header::SET_COOKIE)
                .iter()
                .find_map(|v| {
                    let value = v.to_str().ok()?.strip_prefix(&format!("{name}="))?;
                    Some(value.split(';').next()?.to_owned())
                })
                .unwrap_or_else(|| panic!("no {name} cookie"))
        }
    }

    /// One HTTP/1.1 request to Zeabur Identity's public listener (`address` is the node's IP and
    /// the `NodePort`).
    async fn http(
        address: &str,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<(&str, String)>,
    ) -> Reply {
        let stream = TcpStream::connect(address).await.unwrap();
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(connection);
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, address);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let payload = match body {
            Some((content_type, payload)) => {
                request = request.header(header::CONTENT_TYPE, content_type);
                payload
            }
            None => String::new(),
        };
        let response = sender
            .send_request(request.body(Full::new(Bytes::from(payload))).unwrap())
            .await
            .unwrap();
        let (parts, body) = response.into_parts();
        Reply {
            status: parts.status,
            headers: parts.headers,
            body: body.collect().await.unwrap().to_bytes(),
        }
    }

    async fn post_json(
        address: &str,
        path: &str,
        body: &(impl Serialize + Sync),
        cookies: &str,
    ) -> Reply {
        let mut headers = vec![("origin", ISSUER)];
        if !cookies.is_empty() {
            headers.push(("cookie", cookies));
        }
        http(
            address,
            Method::POST,
            path,
            &headers,
            Some(("application/json", serde_json::to_string(body).unwrap())),
        )
        .await
    }

    /// A kubeconfig with the cluster from `KUBECONFIG` and only a bearer token: no client
    /// certificate that kube-apiserver could authenticate first.
    fn token_kubeconfig(dir: &Path, label: &str, token: &str) -> PathBuf {
        let admin = Kubeconfig::read().unwrap();
        let context = admin.current_context.clone().unwrap();
        let cluster_name = admin
            .contexts
            .iter()
            .find(|c| c.name == context)
            .and_then(|c| c.context.as_ref())
            .map(|c| c.cluster.clone())
            .unwrap();
        let cluster = admin
            .clusters
            .iter()
            .find(|c| c.name == cluster_name)
            .and_then(|c| c.cluster.clone())
            .unwrap();
        let config = TokenConfig {
            api_version: "v1",
            kind: "Config",
            clusters: vec![Named {
                name: "e2e",
                entry: ClusterEntry {
                    cluster: Cluster {
                        server: cluster.server,
                        certificate_authority_data: cluster.certificate_authority_data,
                    },
                },
            }],
            users: vec![Named {
                name: "e2e",
                entry: UserEntry {
                    user: TokenUser {
                        token: token.to_owned(),
                    },
                },
            }],
            contexts: vec![Named {
                name: "e2e",
                entry: ContextEntry {
                    context: Context {
                        cluster: "e2e",
                        user: "e2e",
                    },
                },
            }],
            current_context: "e2e",
        };
        let path = dir.join(format!(
            "zeabur-identity-e2e-{label}-{}.json",
            std::process::id()
        ));
        std::fs::write(&path, serde_json::to_string(&config).unwrap()).unwrap();
        path
    }

    fn kubectl(kubeconfig: &Path, args: &[&str]) -> Result<String, String> {
        let output = Command::new("kubectl")
            .arg("--kubeconfig")
            .arg(kubeconfig)
            .args(args)
            .output()
            .map_err(|error| format!("running kubectl: {error}"))?;
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        } else {
            Err(String::from_utf8_lossy(&output.stderr).into_owned())
        }
    }

    /// `kubectl auth can-i`: "yes" or "no" (it exits non-zero for "no").
    fn can_i(kubeconfig: &Path, args: &[&str]) -> String {
        let output = Command::new("kubectl")
            .arg("--kubeconfig")
            .arg(kubeconfig)
            .args(["auth", "can-i"])
            .args(args)
            .output()
            .unwrap();
        String::from_utf8_lossy(&output.stdout).trim().to_owned()
    }

    /// `secret`'s `tls.crt`, as PEM.
    fn leaf_pem(secret: &Secret) -> Vec<u8> {
        secret.data.as_ref().unwrap()["tls.crt"].0.clone()
    }

    /// The first certificate of the PEM chain in `secret`'s `tls.crt`, as DER.
    fn leaf(secret: &Secret) -> Vec<u8> {
        CertificateDer::pem_slice_iter(&leaf_pem(secret))
            .next()
            .unwrap()
            .unwrap()
            .to_vec()
    }

    /// The certificate the internal listener presents, reached with `kubectl port-forward` and
    /// verified against `ca_pem` for the name `ip`, as kube-apiserver does.
    async fn served_certificate(
        namespace: &str,
        ip: IpAddr,
        ca_pem: &str,
    ) -> Result<Vec<u8>, String> {
        let mut forward = Command::new("kubectl")
            .args([
                "-n",
                namespace,
                "port-forward",
                &format!("deployment/{}", rbac::NAME),
                &format!(":{}", deployment::INTERNAL_PORT),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        // kubectl prints `Forwarding from 127.0.0.1:<port> -> 8443` when it listens. Keep the
        // pipe open: kubectl writes a line for each connection and fails if the pipe is closed.
        let mut output = std::io::BufReader::new(forward.stdout.take().unwrap());
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        let served = async {
            let port = line
                .split_once("127.0.0.1:")
                .and_then(|(_, rest)| rest.split_whitespace().next())
                .ok_or_else(|| format!("port-forward printed {line:?}"))?;
            let tcp = TcpStream::connect(format!("127.0.0.1:{port}"))
                .await
                .map_err(|error| format!("connect: {error}"))?;
            let mut roots = rustls::RootCertStore::empty();
            for cert in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
                let cert = cert.map_err(|error| format!("CA PEM: {error}"))?;
                roots.add(cert).map_err(|error| format!("CA: {error}"))?;
            }
            let config = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|error| format!("TLS config: {error}"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
            let tls = TlsConnector::from(Arc::new(config))
                .connect(ServerName::IpAddress(ip.into()), tcp)
                .await
                .map_err(|error| format!("handshake: {error}"))?;
            tls.get_ref()
                .1
                .peer_certificates()
                .and_then(|chain| chain.first())
                .map(|cert| cert.to_vec())
                .ok_or_else(|| "no peer certificate".to_owned())
        }
        .await;
        drop(forward.kill());
        drop(forward.wait());
        drop(output);
        served
    }

    /// Asks cert-manager to issue the Certificate again now, as `cmctl renew` does.
    async fn renew(client: &Client, namespace: &str, name: &str) {
        let gvk = GroupVersionKind::gvk("cert-manager.io", "v1", "Certificate");
        let (resource, _) = pinned_kind(client, &gvk).await.unwrap();
        let certificates: Api<Certificate> =
            Api::namespaced_with(client.clone(), namespace, &resource);
        let current = certificates.get(name).await.unwrap();
        let mut status = current.status.unwrap_or_default();
        status.conditions.push(CertificateCondition {
            kind: "Issuing".into(),
            status: "True".into(),
            reason: Some("ManuallyTriggered".into()),
            message: Some("Certificate re-issuance manually triggered".into()),
            last_transition_time: None,
            observed_generation: None,
        });
        certificates
            .patch_status(
                name,
                &PatchParams::default(),
                &Patch::Merge(&StatusPatch { status }),
            )
            .await
            .unwrap();
    }

    /// Installs the CRDs and everything `zeabur-identityctl manifests` prints into `namespace`,
    /// with `image`, and waits until Zeabur Identity is ready.
    async fn install(admin: &Client, namespace: &str, issuer: &BaseUrl, image: &str) {
        for crd in definitions() {
            apply_to(&Api::<CustomResourceDefinition>::all(admin.clone()), &crd).await;
        }
        for object in deployment::manifests(
            namespace,
            issuer,
            &deployment::Options {
                image: image.to_owned(),
                ..deployment::Options::default()
            },
        ) {
            apply(admin, &object).await;
        }
        let deployments: Api<Deployment> = Api::namespaced(admin.clone(), namespace);
        rolled_out(&deployments, rbac::NAME, "Zeabur Identity to become ready").await;
    }

    /// Reaches the public listener through a `NodePort` on the node's address. Returns the
    /// address and the node's name.
    async fn public_address(admin: &Client, namespace: &str) -> (String, String) {
        node_port(
            admin,
            namespace,
            "zeabur-identity-e2e-nodeport",
            rbac::NAME,
            deployment::HTTP_PORT,
        )
        .await
    }

    /// Exposes `port` of the pods labelled `app.kubernetes.io/name: <app>` through a `NodePort`
    /// Service `name`. Returns the node's address with the node port, and the node's name.
    async fn node_port(
        admin: &Client,
        namespace: &str,
        name: &str,
        app: &str,
        port: i32,
    ) -> (String, String) {
        let services: Api<Service> = Api::namespaced(admin.clone(), namespace);
        let node_port = services
            .create(
                &PostParams::default(),
                &Service {
                    metadata: ObjectMeta {
                        name: Some(name.into()),
                        ..ObjectMeta::default()
                    },
                    spec: Some(ServiceSpec {
                        type_: Some("NodePort".into()),
                        selector: Some([("app.kubernetes.io/name".into(), app.into())].into()),
                        ports: Some(vec![ServicePort {
                            port: 80,
                            target_port: Some(IntOrString::Int(port)),
                            ..ServicePort::default()
                        }]),
                        ..ServiceSpec::default()
                    }),
                    ..Service::default()
                },
            )
            .await
            .unwrap()
            .spec
            .unwrap()
            .ports
            .unwrap()[0]
            .node_port
            .unwrap();
        let node = Api::<Node>::all(admin.clone())
            .list(&ListParams::default())
            .await
            .unwrap()
            .items
            .remove(0);
        let node_name = node.name_any();
        let node_ip = node
            .status
            .and_then(|s| s.addresses)
            .unwrap()
            .into_iter()
            .find(|a| a.type_ == "InternalIP")
            .unwrap()
            .address;
        let address = format!("{node_ip}:{node_port}");
        accepts_connections(&address).await;
        (address, node_name)
    }

    /// Waits for the node to route the `NodePort`, which it does a moment after a pod is ready.
    async fn accepts_connections(address: &str) {
        wait_for(
            "the NodePort to accept connections",
            Duration::from_secs(60),
            || async { TcpStream::connect(address).await.is_ok() },
        )
        .await;
    }

    /// Issues a setup link for the user `admin` and enrols a passkey from it. Returns the device
    /// that holds the passkey.
    async fn enrol_admin(
        admin: &Client,
        namespace: &str,
        issuer: &BaseUrl,
        address: &str,
    ) -> Device {
        let link = issue_setup_link(
            admin.clone(),
            namespace,
            issuer,
            "admin",
            Duration::from_mins(10),
            false,
            SystemClock.now(),
        )
        .await
        .unwrap();
        let token = link.url.split_once("#token=").unwrap().1.to_owned();
        let origin = Url::parse(ISSUER).unwrap();
        let mut device = device();
        let reply = post_json(address, "/setup/options", &TokenBody { token: &token }, "").await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
        let options: CredentialCreationOptions = reply.json();
        let credential = device
            .register(&origin, options, DefaultClientData)
            .await
            .unwrap();
        let ceremony = reply.cookie(CEREMONY_COOKIE);
        let reply = post_json(
            address,
            "/setup",
            &SetupBody {
                token: &token,
                credential: &credential,
                label: "e2e",
            },
            &format!("{CEREMONY_COOKIE}={ceremony}"),
        )
        .await;
        assert_eq!(reply.status, StatusCode::CREATED, "{:?}", reply.body);
        device
    }

    /// Signs in with `device` through Zeabur Identity's public listener, as kubectl's OIDC plugin
    /// would (authorization request, passkey, code, token), and returns the token response.
    async fn sign_in(address: &str, device: &mut Device, scope: &str) -> Tokens {
        let origin = Url::parse(ISSUER).unwrap();
        let authorize = format!(
            "/authorize?client_id=kubectl&redirect_uri=http%3A%2F%2F127.0.0.1%3A8000%2F&response_type=code&scope={scope}&code_challenge={CHALLENGE}&code_challenge_method=S256&state=e2e"
        );
        let reply = http(address, Method::GET, &authorize, &[], None).await;
        assert_eq!(reply.status, StatusCode::SEE_OTHER);
        let flow = reply.cookie(FLOW_COOKIE);
        let reply = post_json(address, "/login/options", &Empty::new(), "").await;
        let ceremony = reply.cookie(CEREMONY_COOKIE);
        let options: CredentialRequestOptions = reply.json();
        let assertion = device
            .authenticate(&origin, options, DefaultClientData)
            .await
            .unwrap();
        let reply = post_json(
            address,
            "/login",
            &CredentialBody {
                credential: &assertion,
            },
            &format!("{FLOW_COOKIE}={flow}; {CEREMONY_COOKIE}={ceremony}"),
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
        let location = reply.json::<Redirect>().redirect_to;
        let code = form_urlencoded::parse(location.split_once('?').unwrap().1.as_bytes())
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .into_owned();
        let form = form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("code_verifier", VERIFIER),
                ("client_id", "kubectl"),
                ("redirect_uri", REDIRECT),
            ])
            .finish();
        let reply = http(
            address,
            Method::POST,
            "/token",
            &[],
            Some(("application/x-www-form-urlencoded", form)),
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
        reply.json()
    }

    async fn post_form(address: &str, path: &str, pairs: &[(&str, &str)]) -> Reply {
        let form = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs.iter().copied())
            .finish();
        http(
            address,
            Method::POST,
            path,
            &[],
            Some(("application/x-www-form-urlencoded", form)),
        )
        .await
    }

    async fn refresh(address: &str, token: &str) -> Reply {
        post_form(
            address,
            "/token",
            &[
                ("grant_type", "refresh_token"),
                ("client_id", "kubectl"),
                ("refresh_token", token),
            ],
        )
        .await
    }

    /// Exercises proof-gated deletion through the deployed server and Kubernetes grant store.
    /// Returns the latest rotated token so later reset checks exercise a live family.
    async fn guessed_refresh_secrets_preserve_session(address: &str, issued: &str) -> String {
        let (grant, _) = issued.split_once('.').unwrap();
        let guessed = format!("{grant}.{0}.{0}", "A".repeat(43));
        assert_ne!(guessed, issued);
        let revoked = post_form(
            address,
            "/revoke",
            &[("token", &guessed), ("client_id", "kubectl")],
        )
        .await;
        assert_eq!(revoked.status, StatusCode::OK);
        let refreshed = post_form(
            address,
            "/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", issued),
                ("client_id", "kubectl"),
            ],
        )
        .await;
        assert_eq!(refreshed.status, StatusCode::OK);
        let current = refreshed.json::<Tokens>().refresh;
        let (grant, _) = current.split_once('.').unwrap();
        let guessed = format!("{grant}.{0}.{0}", "A".repeat(43));
        assert_ne!(guessed, current);
        let wrong_client = post_form(
            address,
            "/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &guessed),
                ("client_id", "other-client"),
            ],
        )
        .await;
        assert_eq!(wrong_client.status, StatusCode::BAD_REQUEST);
        assert_eq!(wrong_client.json::<OAuthError>().error, "invalid_grant");
        let refreshed = post_form(
            address,
            "/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &current),
                ("client_id", "kubectl"),
            ],
        )
        .await;
        assert_eq!(refreshed.status, StatusCode::OK);
        refreshed.json::<Tokens>().refresh
    }

    #[tokio::test]
    #[ignore = "needs a prepared k3s cluster and the image (see the file comment)"]
    #[expect(clippy::too_many_lines, reason = "one scenario, read top to bottom")]
    async fn passkey_sign_in_then_kubectl_auth_whoami() {
        let image = env("ZEABUR_IDENTITY_E2E_IMAGE");
        let authn_dir = PathBuf::from(env("ZEABUR_IDENTITY_E2E_AUTHN_DIR"));
        let admin = Client::try_default().await.unwrap();
        let issuer = BaseUrl::parse("issuer", ISSUER).unwrap();
        let namespace = format!("zeabur-identity-e2e-{}", std::process::id());

        install(&admin, &namespace, &issuer, &image).await;

        // kube-apiserver side, exactly as `zeabur-identityctl kube-config --distro k3s` does it.
        let request = kube_config::Request {
            namespace: namespace.clone(),
            distro: Distro::K3s,
            issuer: issuer.clone(),
            discovery: DiscoveryMode::Internal,
            audiences: vec!["kubernetes".into()],
            max_token_lifetime: Duration::from_hours(1),
        };
        let configuration = kube_config::prepare(admin.clone(), &request).await.unwrap();
        write_authn(&authn_dir, &configuration);

        // The kubectl client, and a setup link for the first admin.
        let clients: Api<OAuthClient> = Api::namespaced(admin.clone(), &namespace);
        for client_id in ["kubectl", "other-client"] {
            clients
                .create(
                    &PostParams::default(),
                    &OAuthClient::new(
                        client_id,
                        OAuthClientSpec {
                            grant_types: None,
                            display_name: None,
                            kind: ClientType::Public,
                            redirect_uris: vec![REDIRECT.into()],
                            audiences: vec!["kubernetes".into()],
                            secret_hash: None,
                            id_token_signing_alg: None,
                            home_url: None,
                        },
                    ),
                )
                .await
                .unwrap();
        }
        let (address, node_name) = public_address(&admin, &namespace).await;
        let mut device = enrol_admin(&admin, &namespace, &issuer, &address).await;

        // Sign in as kubectl would: authorization request, passkey, code, token.
        let tokens = sign_in(&address, &mut device, "openid").await;
        let latest_refresh =
            guessed_refresh_secrets_preserve_session(&address, &tokens.refresh).await;
        let access_token = tokens.access.as_str();
        let id_token = tokens.id.as_deref().unwrap();

        // UserInfo resolves metadata by UID without changing the token contract, then checks
        // the latest user spec. A disable must take effect without waiting for a watch update.
        let users: Api<User> = Api::namespaced(admin.clone(), &namespace);
        let subject = users.get("admin").await.unwrap().uid().unwrap();
        let authorization = format!("Bearer {access_token}");
        let headers = [("authorization", authorization.as_str())];
        let info = http(&address, Method::GET, "/userinfo", &headers, None).await;
        assert_eq!(info.status, StatusCode::OK);
        assert_eq!(info.json::<UserInfo>(), UserInfo { sub: subject });
        users
            .patch(
                "admin",
                &PatchParams::default(),
                &Patch::Merge(&SpecPatch {
                    spec: DisabledPatch { disabled: true },
                }),
            )
            .await
            .unwrap();
        let disabled = http(&address, Method::GET, "/userinfo", &headers, None).await;
        assert_eq!(disabled.status, StatusCode::UNAUTHORIZED);
        users
            .patch(
                "admin",
                &PatchParams::default(),
                &Patch::Merge(&SpecPatch {
                    spec: DisabledPatch { disabled: false },
                }),
            )
            .await
            .unwrap();

        // kube-apiserver accepts the access token once it has loaded the configuration.
        let scratch = std::env::temp_dir();
        let as_user = token_kubeconfig(&scratch, "access", access_token);
        let mut whoami = String::new();
        wait_for(
            "kube-apiserver to accept the token",
            APISERVER_PICKUP,
            || {
                let result = kubectl(&as_user, &["auth", "whoami", "-o", "json"]);
                if let Ok(output) = &result {
                    whoami.clone_from(output);
                }
                async move { result.is_ok() }
            },
        )
        .await;
        let user = serde_json::from_str::<SelfSubjectReview>(&whoami)
            .unwrap()
            .status
            .unwrap()
            .user_info
            .unwrap();
        assert_eq!(user.username.as_deref(), Some("zeabur:admin"), "{user:?}");
        let groups = user.groups.clone().unwrap_or_default();
        assert!(groups.iter().any(|g| g == "zeabur:admins"), "{user:?}");
        assert!(
            groups.iter().any(|g| g == "system:authenticated"),
            "{user:?}"
        );
        assert!(!groups.iter().any(|g| g.starts_with("system:masters")));
        let extra = user.extra.clone().unwrap_or_default();
        assert_eq!(
            extra.get("identity.zeabur.com/client-id"),
            Some(&vec!["kubectl".to_owned()])
        );
        assert_eq!(
            extra.get("identity.zeabur.com/amr"),
            Some(&vec!["swk".to_owned(), "mfa".to_owned()])
        );
        assert!(user.uid.as_ref().is_some_and(|uid| !uid.is_empty()));

        // An admin account acts with full rights, with no second sign-in.
        assert_eq!(can_i(&as_user, &["*", "*", "--all-namespaces"]), "yes");

        // A refresh needs no passkey, as kubelogin uses it. The token follows the account type
        // at each refresh: as a regular account, the admin group and its rights are gone.
        let set_type = |account_type: AccountType| {
            let users = users.clone();
            async move {
                users
                    .patch(
                        "admin",
                        &PatchParams::default(),
                        &Patch::Merge(&SpecPatch {
                            spec: AccountTypePatch { account_type },
                        }),
                    )
                    .await
                    .unwrap();
            }
        };
        set_type(AccountType::Regular).await;
        let regular = refresh(&address, &latest_refresh).await;
        assert_eq!(regular.status, StatusCode::OK, "{:?}", regular.body);
        let regular = regular.json::<Tokens>();
        let as_regular = token_kubeconfig(&scratch, "regular", &regular.access);
        assert_eq!(
            can_i(&as_regular, &["list", "pods", "--all-namespaces"]),
            "no"
        );
        set_type(AccountType::Admin).await;
        let refreshed = refresh(&address, &regular.refresh).await;
        assert_eq!(refreshed.status, StatusCode::OK, "{:?}", refreshed.body);
        let refreshed = refreshed.json::<Tokens>();
        let as_admin = token_kubeconfig(&scratch, "admin", &refreshed.access);
        assert_eq!(can_i(&as_admin, &["*", "*", "--all-namespaces"]), "yes");
        let latest_refresh = refreshed.refresh;

        // ID tokens are for the client, not for the cluster.
        let as_id_token = token_kubeconfig(&scratch, "id", id_token);
        assert!(kubectl(&as_id_token, &["auth", "whoami"]).is_err());

        // Memory as the kubelet sees it (working set), after a full sign-in. The budget is
        // 30 MiB; the value is also written for CI's job summary.
        let summary: StatsSummary = serde_json::from_str(
            &admin
                .request_text(
                    Request::get(format!("/api/v1/nodes/{node_name}/proxy/stats/summary"))
                        .body(Vec::new())
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .unwrap();
        let working_set = summary
            .pods
            .iter()
            .find(|pod| pod.pod_ref.namespace == namespace)
            .and_then(|pod| pod.memory.as_ref()?.working_set_bytes)
            .unwrap();
        if let Ok(path) = std::env::var("ZEABUR_IDENTITY_E2E_MEASUREMENTS") {
            std::fs::write(
                path,
                serde_json::to_string(&Measurement {
                    pod_working_set_bytes: working_set,
                })
                .unwrap(),
            )
            .unwrap();
        }
        assert!(
            working_set <= 30 * 1024 * 1024,
            "working set {working_set} bytes exceeds 30 MiB"
        );

        // cert-manager renews the serving certificate. Zeabur Identity serves it without a
        // restart, and kube-apiserver's configuration stays the same.
        let secrets: Api<Secret> = Api::namespaced(admin.clone(), &namespace);
        let services: Api<Service> = Api::namespaced(admin.clone(), &namespace);
        let cluster_ip: IpAddr = services
            .get(rbac::NAME)
            .await
            .unwrap()
            .spec
            .unwrap()
            .cluster_ip
            .unwrap()
            .parse()
            .unwrap();
        let ca_secret = secrets.get(internal_tls::CA_SECRET).await.unwrap();
        let ca_pem = String::from_utf8(leaf_pem(&ca_secret)).unwrap();
        let first_leaf = leaf(&secrets.get(internal_tls::SECRET).await.unwrap());
        assert_eq!(
            served_certificate(&namespace, cluster_ip, &ca_pem).await,
            Ok(first_leaf.clone())
        );
        renew(&admin, &namespace, internal_tls::SECRET).await;
        wait_for(
            "cert-manager to renew the serving certificate",
            Duration::from_secs(120),
            || {
                let (secrets, first_leaf) = (secrets.clone(), first_leaf.clone());
                async move { leaf(&secrets.get(internal_tls::SECRET).await.unwrap()) != first_leaf }
            },
        )
        .await;
        let renewed_leaf = leaf(&secrets.get(internal_tls::SECRET).await.unwrap());
        wait_for(
            "Zeabur Identity to serve the renewed certificate",
            Duration::from_secs(120),
            || {
                let (namespace, ca_pem, renewed_leaf) =
                    (namespace.clone(), ca_pem.clone(), renewed_leaf.clone());
                async move {
                    served_certificate(&namespace, cluster_ip, &ca_pem).await == Ok(renewed_leaf)
                }
            },
        )
        .await;
        assert_eq!(
            kube_config::prepare(admin.clone(), &request).await.unwrap(),
            configuration
        );

        // Replace the CA by hand, as docs/operations/backup-restore.mdx says: delete the CA
        // Secret, then the leaf Secret, then install the new configuration. kube-apiserver then
        // trusts only the new CA and accepts tokens again.
        for name in [internal_tls::CA_SECRET, internal_tls::SECRET] {
            let old = leaf(&secrets.get(name).await.unwrap());
            secrets
                .delete(name, &DeleteParams::default())
                .await
                .unwrap();
            wait_for(
                &format!("cert-manager to issue {name} again"),
                Duration::from_secs(120),
                || {
                    let (secrets, old) = (secrets.clone(), old.clone());
                    async move {
                        secrets.get_opt(name).await.unwrap().is_some_and(|secret| {
                            !leaf_pem(&secret).is_empty() && leaf(&secret) != old
                        })
                    }
                },
            )
            .await;
        }
        let rotated_configuration = kube_config::prepare(admin.clone(), &request).await.unwrap();
        assert_ne!(rotated_configuration, configuration);
        write_authn(&authn_dir, &rotated_configuration);
        let rotated_ca = String::from_utf8(leaf_pem(
            &secrets.get(internal_tls::CA_SECRET).await.unwrap(),
        ))
        .unwrap();
        let rotated_leaf = leaf(&secrets.get(internal_tls::SECRET).await.unwrap());
        wait_for(
            "Zeabur Identity to serve the leaf from the new CA",
            Duration::from_secs(120),
            || {
                let (namespace, ca, rotated_leaf) =
                    (namespace.clone(), rotated_ca.clone(), rotated_leaf.clone());
                async move {
                    served_certificate(&namespace, cluster_ip, &ca).await == Ok(rotated_leaf)
                }
            },
        )
        .await;
        let rotated = sign_in(&address, &mut device, "openid").await;
        let as_rotated = token_kubeconfig(&scratch, "rotated", &rotated.access);
        wait_for(
            "kube-apiserver to trust the new CA",
            APISERVER_PICKUP,
            || {
                let result = kubectl(&as_rotated, &["auth", "whoami"]);
                async move { result.is_ok() }
            },
        )
        .await;

        // A partial reset can remove credentials while leaving a usable refresh-token family.
        // Prove the family's current token works, then retry reset with no credentials left.
        let refreshed = refresh(&address, &latest_refresh).await;
        assert_eq!(refreshed.status, StatusCode::OK, "{:?}", refreshed.body);
        let refreshed = refreshed.json::<Tokens>();
        let current_refresh = refreshed.refresh.as_str();
        let credentials: Api<Credential> = Api::namespaced(admin.clone(), &namespace);
        let selector = ListParams::default().labels(&format!("{USER_LABEL}=admin"));
        credentials
            .delete_collection(&DeleteParams::default(), &selector)
            .await
            .unwrap();
        assert!(credentials.list(&selector).await.unwrap().items.is_empty());
        issue_setup_link(
            admin.clone(),
            &namespace,
            &issuer,
            "admin",
            Duration::from_mins(10),
            true,
            SystemClock.now(),
        )
        .await
        .unwrap();
        let denied = refresh(&address, current_refresh).await;
        assert_eq!(denied.status, StatusCode::BAD_REQUEST, "{:?}", denied.body);
        assert_eq!(denied.json::<OAuthError>().error, "invalid_grant");

        // Clean up: forget the issuer, remove the namespace.
        write_authn(&authn_dir, EMPTY_AUTHN);
        for file in [as_user, as_regular, as_admin, as_id_token, as_rotated] {
            drop(std::fs::remove_file(file));
        }
        Api::<Namespace>::all(admin)
            .delete(&namespace, &DeleteParams::background())
            .await
            .unwrap();
    }

    /// Keycloak as the browser and the test reach it: TLS to `address`, trusting only the
    /// scenario's CA, for URLs on the issuer's host.
    struct Keycloak {
        issuer: String,
        address: String,
        tls: TlsConnector,
    }

    /// The realm's client secret and test users (`keycloak/realm.json`).
    const KEYCLOAK_SECRET: &str = "e2e-only-client-secret";
    const KC_ALICE: (&str, &str, &str) = (
        "kc-alice",
        "alice-e2e-password",
        "6f1c1d2e-0000-4000-8000-00000000a11c",
    );
    const KC_BOB: (&str, &str, &str) = (
        "kc-bob",
        "bob-e2e-password",
        "6f1c1d2e-0000-4000-8000-000000000b0b",
    );

    /// Every cookie a reply sets, as a `Cookie` header value.
    fn set_cookies(reply: &Reply) -> Vec<String> {
        reply
            .headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| Some(v.to_str().ok()?.split(';').next()?.to_owned()))
            .collect()
    }

    impl Keycloak {
        fn from_env() -> Self {
            let pem = std::fs::read(env("ZEABUR_IDENTITY_E2E_KEYCLOAK_CA")).unwrap();
            let mut roots = rustls::RootCertStore::empty();
            for cert in CertificateDer::pem_slice_iter(&pem) {
                roots.add(cert.unwrap()).unwrap();
            }
            let config = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
            Self {
                issuer: env("ZEABUR_IDENTITY_E2E_KEYCLOAK_ISSUER"),
                address: env("ZEABUR_IDENTITY_E2E_KEYCLOAK_ADDRESS"),
                tls: TlsConnector::from(Arc::new(config)),
            }
        }

        /// One HTTP/1.1 request over TLS to `url`.
        async fn request(
            &self,
            method: Method,
            url: &Url,
            cookies: &[String],
            form: Option<String>,
        ) -> Reply {
            let host = url.host_str().unwrap().to_owned();
            let stream = TcpStream::connect(&self.address).await.unwrap();
            let stream = self
                .tls
                .connect(ServerName::try_from(host.clone()).unwrap(), stream)
                .await
                .unwrap();
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .unwrap();
            tokio::spawn(connection);
            let path = url[url::Position::BeforePath..url::Position::AfterQuery].to_owned();
            let mut request = Request::builder().method(method).uri(path).header(
                header::HOST,
                format!("{host}:{}", url.port_or_known_default().unwrap()),
            );
            if !cookies.is_empty() {
                request = request.header(header::COOKIE, cookies.join("; "));
            }
            let payload = form.unwrap_or_default();
            if !payload.is_empty() {
                request = request.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
            }
            let response = sender
                .send_request(request.body(Full::new(Bytes::from(payload))).unwrap())
                .await
                .unwrap();
            let (parts, body) = response.into_parts();
            Reply {
                status: parts.status,
                headers: parts.headers,
                body: body.collect().await.unwrap().to_bytes(),
            }
        }

        /// Plays the browser at Keycloak: opens `authorize`, submits the login form as `user`,
        /// and returns where Keycloak sends the browser back to.
        async fn log_in(&self, authorize: &str, (user, password, _): (&str, &str, &str)) -> Url {
            let authorize = Url::parse(authorize).unwrap();
            assert!(authorize.as_str().starts_with(&self.issuer), "{authorize}");
            let page = self.request(Method::GET, &authorize, &[], None).await;
            assert_eq!(page.status, StatusCode::OK, "{:?}", page.body);
            let html = String::from_utf8_lossy(&page.body).into_owned();
            let form = html
                .get(html.find("id=\"kc-form-login\"").unwrap()..)
                .unwrap();
            let action = form.get(form.find("action=\"").unwrap() + 8..).unwrap();
            let action = action
                .get(..action.find('"').unwrap())
                .unwrap()
                .replace("&amp;", "&");
            let body = form_urlencoded::Serializer::new(String::new())
                .extend_pairs([
                    ("username", user),
                    ("password", password),
                    ("credentialId", ""),
                ])
                .finish();
            let reply = self
                .request(
                    Method::POST,
                    &Url::parse(&action).unwrap(),
                    &set_cookies(&page),
                    Some(body),
                )
                .await;
            assert_eq!(reply.status, StatusCode::FOUND, "{:?}", reply.body);
            let location = reply.headers[header::LOCATION].to_str().unwrap();
            Url::parse(location).unwrap()
        }
    }

    /// Follows Keycloak's redirect back to Zeabur Identity's callback with `cookies`.
    async fn callback(address: &str, back: &Url, cookies: &str) -> Reply {
        assert!(
            back.as_str()
                .starts_with(&format!("{ISSUER}/upstream/keycloak/callback?")),
            "{back}"
        );
        // RFC 9207: Keycloak names itself in the response, and Zeabur Identity checks it.
        assert!(back.query_pairs().any(|(k, _)| k == "iss"), "{back}");
        let path = format!("{}?{}", back.path(), back.query().unwrap());
        http(address, Method::GET, &path, &[("cookie", cookies)], None).await
    }

    /// The account session cookie after signing in to the account page with `device`.
    async fn account_session(address: &str, device: &mut Device) -> String {
        let origin = Url::parse(ISSUER).unwrap();
        let reply = post_json(address, "/account/session/options", &Empty::new(), "").await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
        let ceremony = reply.cookie(CEREMONY_COOKIE);
        let options: CredentialRequestOptions = reply.json();
        let assertion = device
            .authenticate(&origin, options, DefaultClientData)
            .await
            .unwrap();
        let reply = post_json(
            address,
            "/account/session",
            &CredentialBody {
                credential: &assertion,
            },
            &format!("{CEREMONY_COOKIE}={ceremony}"),
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
        format!("{SESSION_COOKIE}={}", reply.cookie(SESSION_COOKIE))
    }

    /// Links the Keycloak user `kc` from the account page.
    async fn link_from_account(
        address: &str,
        keycloak: &Keycloak,
        session: &str,
        kc: (&str, &str, &str),
    ) {
        let started = post_json(
            address,
            "/account/links/start",
            &ProviderBody {
                provider: "keycloak",
            },
            session,
        )
        .await;
        assert_eq!(started.status, StatusCode::OK, "{:?}", started.body);
        let upstream = started.cookie(UPSTREAM_COOKIE);
        let back = keycloak
            .log_in(&started.json::<Redirect>().redirect_to, kc)
            .await;
        let reply = callback(
            address,
            &back,
            &format!("{session}; {UPSTREAM_COOKIE}={upstream}"),
        )
        .await;
        assert_eq!(reply.status, StatusCode::SEE_OTHER, "{:?}", reply.body);
        assert_eq!(
            reply.headers[header::LOCATION],
            format!("{ISSUER}/account#notice=linked")
        );
    }

    /// Signs in as kubectl would, choosing Keycloak and logging in there as `kc`. Returns the
    /// callback reply.
    async fn keycloak_sign_in(address: &str, keycloak: &Keycloak, kc: (&str, &str, &str)) -> Reply {
        let authorize = format!(
            "/authorize?client_id=kubectl&redirect_uri=http%3A%2F%2F127.0.0.1%3A8000%2F&response_type=code&scope=openid&code_challenge={CHALLENGE}&code_challenge_method=S256&state=e2e"
        );
        let reply = http(address, Method::GET, &authorize, &[], None).await;
        assert_eq!(reply.status, StatusCode::SEE_OTHER);
        let flow = format!("{FLOW_COOKIE}={}", reply.cookie(FLOW_COOKIE));
        let started = post_json(address, "/upstream/keycloak/start", &Empty::new(), &flow).await;
        assert_eq!(started.status, StatusCode::OK, "{:?}", started.body);
        let upstream = started.cookie(UPSTREAM_COOKIE);
        let back = keycloak
            .log_in(&started.json::<Redirect>().redirect_to, kc)
            .await;
        callback(
            address,
            &back,
            &format!("{flow}; {UPSTREAM_COOKIE}={upstream}"),
        )
        .await
    }

    /// The `sub` that `/userinfo` returns for the code in a successful callback.
    async fn signed_in_subject(address: &str, reply: &Reply) -> String {
        assert_eq!(reply.status, StatusCode::SEE_OTHER, "{:?}", reply.body);
        let location = reply.headers[header::LOCATION].to_str().unwrap();
        assert!(location.starts_with(REDIRECT), "{location}");
        let code = form_urlencoded::parse(location.split_once('?').unwrap().1.as_bytes())
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .into_owned();
        let tokens = post_form(
            address,
            "/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("code_verifier", VERIFIER),
                ("client_id", "kubectl"),
                ("redirect_uri", REDIRECT),
            ],
        )
        .await;
        assert_eq!(tokens.status, StatusCode::OK, "{:?}", tokens.body);
        let authorization = format!("Bearer {}", tokens.json::<Tokens>().access);
        let info = http(
            address,
            Method::GET,
            "/userinfo",
            &[("authorization", &authorization)],
            None,
        )
        .await;
        assert_eq!(info.status, StatusCode::OK);
        info.json::<UserInfo>().sub
    }

    /// The checked-in OpenID scenario against Keycloak, which `scripts/keycloak-e2e.sh` serves
    /// with a CA of its own. Zeabur Identity is told to trust that CA as the "Add an upstream
    /// sign-in" guide says. Then a regular user links one Keycloak account from the account page
    /// and signs in with it as kubectl would, links a second, unlinks it, and that second account
    /// can no longer sign in while the first still can.
    #[tokio::test]
    #[ignore = "needs a prepared k3s cluster, the image and Keycloak (scripts/keycloak-e2e.sh)"]
    #[expect(clippy::too_many_lines, reason = "one scenario, read top to bottom")]
    async fn keycloak_links_signs_in_and_unlinks() {
        let image = env("ZEABUR_IDENTITY_E2E_IMAGE");
        let keycloak = Keycloak::from_env();
        let ca = std::fs::read_to_string(env("ZEABUR_IDENTITY_E2E_KEYCLOAK_CA")).unwrap();
        let admin = Client::try_default().await.unwrap();
        let issuer = BaseUrl::parse("issuer", ISSUER).unwrap();
        let namespace = format!("zeabur-identity-keycloak-{}", std::process::id());
        install(&admin, &namespace, &issuer, &image).await;

        // Trust the provider's CA: a ConfigMap, mounted, and the image's bundle kept.
        apply_namespaced(
            &admin,
            &ConfigMap {
                metadata: ObjectMeta {
                    name: Some("upstream-ca".into()),
                    namespace: Some(namespace.clone()),
                    ..ObjectMeta::default()
                },
                data: Some([("ca.crt".to_owned(), ca)].into()),
                ..ConfigMap::default()
            },
        )
        .await;
        let deployments: Api<Deployment> = Api::namespaced(admin.clone(), &namespace);
        deployments
            .patch(
                rbac::NAME,
                &PatchParams::default(),
                &Patch::Strategic(&TemplatePatch {
                    spec: TemplateSpecPatch {
                        template: PodPatch {
                            spec: PodSpecPatch {
                                volumes: vec![Volume {
                                    name: "upstream-ca".into(),
                                    config_map: Some(ConfigMapVolumeSource {
                                        name: "upstream-ca".into(),
                                        ..ConfigMapVolumeSource::default()
                                    }),
                                    ..Volume::default()
                                }],
                                containers: vec![Container {
                                    name: rbac::NAME.into(),
                                    env: Some(vec![
                                        EnvVar {
                                            name: "SSL_CERT_FILE".into(),
                                            value: Some(
                                                "/etc/ssl/certs/ca-certificates.crt".into(),
                                            ),
                                            ..EnvVar::default()
                                        },
                                        EnvVar {
                                            name: "SSL_CERT_DIR".into(),
                                            value: Some("/etc/zeabur-identity-upstream-ca".into()),
                                            ..EnvVar::default()
                                        },
                                    ]),
                                    volume_mounts: Some(vec![VolumeMount {
                                        name: "upstream-ca".into(),
                                        mount_path: "/etc/zeabur-identity-upstream-ca".into(),
                                        read_only: Some(true),
                                        ..VolumeMount::default()
                                    }]),
                                    ..Container::default()
                                }],
                            },
                        },
                    },
                }),
            )
            .await
            .unwrap();
        rolled_out(
            &deployments,
            rbac::NAME,
            "the Deployment to roll out with the CA",
        )
        .await;

        // The provider: its client secret, then the object.
        apply_namespaced(
            &admin,
            &Secret {
                metadata: ObjectMeta {
                    name: Some("zeabur-identity-upstream".into()),
                    namespace: Some(namespace.clone()),
                    ..ObjectMeta::default()
                },
                string_data: Some([("keycloak".to_owned(), KEYCLOAK_SECRET.to_owned())].into()),
                ..Secret::default()
            },
        )
        .await;
        let provider_resource = kube::api::ApiResource::erase::<UpstreamProvider>(&());
        let provider = Object::<UpstreamProviderSpec, NotUsed>::new(
            "keycloak",
            &provider_resource,
            UpstreamProviderSpec {
                client_id: "zeabur-identity".into(),
                kind: UpstreamKind::OpenID(OpenID {
                    issuer: keycloak.issuer.clone(),
                    display_name: Some("Keycloak".into()),
                    scopes: None,
                    mfa: zeabur_identity_api::upstream_provider::Mfa::default(),
                }),
            },
        )
        .within(&namespace);
        apply_to(
            &Api::namespaced_with(admin.clone(), &namespace, &provider_resource),
            &provider,
        )
        .await;
        let clients: Api<OAuthClient> = Api::namespaced(admin.clone(), &namespace);
        clients
            .create(
                &PostParams::default(),
                &OAuthClient::new(
                    "kubectl",
                    OAuthClientSpec {
                        grant_types: None,
                        display_name: None,
                        kind: ClientType::Public,
                        redirect_uris: vec![REDIRECT.into()],
                        audiences: vec!["kubernetes".into()],
                        secret_hash: None,
                        id_token_signing_alg: None,
                        home_url: None,
                    },
                ),
            )
            .await
            .unwrap();
        let (address, _) = public_address(&admin, &namespace).await;
        wait_for(
            "the sign-in page to offer Keycloak",
            Duration::from_secs(60),
            || {
                let address = address.clone();
                async move {
                    let page = http(&address, Method::GET, "/setup", &[], None).await;
                    String::from_utf8_lossy(&page.body).contains("data-provider=\"keycloak\"")
                }
            },
        )
        .await;

        // alice: a passkey from a setup link, then a regular account.
        let link = issue_setup_link(
            admin.clone(),
            &namespace,
            &issuer,
            "alice",
            Duration::from_mins(10),
            false,
            SystemClock.now(),
        )
        .await
        .unwrap();
        let token = link.url.split_once("#token=").unwrap().1.to_owned();
        let mut device = device();
        let origin = Url::parse(ISSUER).unwrap();
        let reply = post_json(&address, "/setup/options", &TokenBody { token: &token }, "").await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
        let options: CredentialCreationOptions = reply.json();
        let credential = device
            .register(&origin, options, DefaultClientData)
            .await
            .unwrap();
        let ceremony = reply.cookie(CEREMONY_COOKIE);
        let reply = post_json(
            &address,
            "/setup",
            &SetupBody {
                token: &token,
                credential: &credential,
                label: "e2e",
            },
            &format!("{CEREMONY_COOKIE}={ceremony}"),
        )
        .await;
        assert_eq!(reply.status, StatusCode::CREATED, "{:?}", reply.body);
        let users: Api<User> = Api::namespaced(admin.clone(), &namespace);
        users
            .patch(
                "alice",
                &PatchParams::default(),
                &Patch::Merge(&SpecPatch {
                    spec: AccountTypePatch {
                        account_type: AccountType::Regular,
                    },
                }),
            )
            .await
            .unwrap();
        let alice = users.get("alice").await.unwrap().uid().unwrap();

        // Before any link, Keycloak's kc-alice is nobody here.
        let reply = keycloak_sign_in(&address, &keycloak, KC_ALICE).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{:?}", reply.body);
        assert!(String::from_utf8_lossy(&reply.body).contains("account_unlinked (keycloak)"));

        // Link kc-alice from the account page; it signs in as alice.
        let session = account_session(&address, &mut device).await;
        link_from_account(&address, &keycloak, &session, KC_ALICE).await;
        let reply = keycloak_sign_in(&address, &keycloak, KC_ALICE).await;
        assert_eq!(signed_in_subject(&address, &reply).await, alice);

        // A second Keycloak account, linked to alice too, signs in as alice.
        link_from_account(&address, &keycloak, &session, KC_BOB).await;
        let reply = keycloak_sign_in(&address, &keycloak, KC_BOB).await;
        assert_eq!(signed_in_subject(&address, &reply).await, alice);

        // Unlink kc-bob: alice keeps her passkey and kc-alice.
        let credentials: Api<Credential> = Api::namespaced(admin.clone(), &namespace);
        let mine = credentials
            .list(&ListParams::default().labels(&format!("{USER_LABEL}=alice")))
            .await
            .unwrap()
            .items;
        let subject_of = |c: &Credential| match &c.spec.kind {
            CredentialKind::External(e) => Some(e.subject.as_str().to_owned()),
            CredentialKind::Passkey(_) | CredentialKind::Password(_) => None,
        };
        let bob = mine
            .iter()
            .find(|c| subject_of(c).as_deref() == Some(KC_BOB.2))
            .unwrap()
            .name_any();
        let reply = http(
            &address,
            Method::DELETE,
            &format!("/account/links/{bob}"),
            &[("origin", ISSUER), ("cookie", &session)],
            Some(("application/json", String::new())),
        )
        .await;
        assert!(reply.status.is_success(), "{:?}", reply.body);
        let left = credentials
            .list(&ListParams::default().labels(&format!("{USER_LABEL}=alice")))
            .await
            .unwrap()
            .items;
        assert!(left.iter().all(|c| c.name_any() != bob));
        assert!(
            left.iter()
                .any(|c| matches!(c.spec.kind, CredentialKind::Passkey(_)))
        );
        assert!(
            left.iter()
                .any(|c| subject_of(c).as_deref() == Some(KC_ALICE.2))
        );

        // kc-bob is nobody here again; kc-alice still signs in as alice.
        let reply = keycloak_sign_in(&address, &keycloak, KC_BOB).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{:?}", reply.body);
        assert!(String::from_utf8_lossy(&reply.body).contains("account_unlinked (keycloak)"));
        let reply = keycloak_sign_in(&address, &keycloak, KC_ALICE).await;
        assert_eq!(signed_in_subject(&address, &reply).await, alice);

        Api::<Namespace>::all(admin)
            .delete(&namespace, &DeleteParams::background())
            .await
            .unwrap();
    }

    /// The OIDC client of the signing rehearsal: oauth2-proxy checks bearer ID tokens with go-oidc
    /// v3.
    const RP_IMAGE: &str = "quay.io/oauth2-proxy/oauth2-proxy:v7.15.6";
    const RP: &str = "zeabur-identity-rehearsal-rp";
    const RP_PORT: i32 = 4180;
    /// How long before it signs the rehearsal publishes a key: longer than kube-apiserver keeps
    /// the JWK set (`max-age` 300 s, then go-oidc v2 waits 30 s more) plus one reconcile interval
    /// (60 s) of Zeabur Identity.
    const PUBLISH_AHEAD: Duration = Duration::from_secs(420);
    /// The longest time kube-apiserver can keep a JWK set it fetched, with margin.
    const APISERVER_JWKS_CACHE: Duration = Duration::from_secs(420);

    /// The protected header Zeabur Identity writes (`jws::sign_compact`).
    #[derive(Debug, Clone, Serialize, Deserialize)]
    struct Header {
        alg: String,
        kid: String,
        typ: String,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[serde(untagged)]
    enum Audience {
        One(String),
        Many(Vec<String>),
    }

    #[expect(
        clippy::disallowed_types,
        reason = "the other claims are copied unchanged, whatever their shape"
    )]
    type OtherClaims = std::collections::BTreeMap<String, serde_json::Value>;

    /// The claims the rehearsal changes; it copies the others as they are.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    struct Claims {
        iss: String,
        aud: Audience,
        iat: u64,
        exp: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nbf: Option<u64>,
        #[serde(flatten)]
        other: OtherClaims,
    }

    #[derive(Debug, Deserialize)]
    struct JwkSet {
        keys: Vec<PublishedKey>,
    }

    #[derive(Debug, Deserialize)]
    struct PublishedKey {
        kid: String,
    }

    #[derive(Debug, Serialize)]
    #[serde(rename_all = "camelCase")]
    struct IdTokenAlgPatch {
        id_token_signing_alg: Algorithm,
    }

    /// Part `index` (0: header, 1: claims) of a compact JWS.
    fn part<T: DeserializeOwned>(token: &str, index: usize) -> T {
        let segment = token.split('.').nth(index).unwrap();
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(segment).unwrap()).unwrap()
    }

    fn header(token: &str) -> Header {
        part(token, 0)
    }

    fn kid(token: &str) -> String {
        header(token).kid
    }

    /// Signs `header` and `claims` with `key`, whatever `header` says.
    fn mint(key: &SigningKey, header: &Header, claims: &Claims) -> String {
        let input = format!(
            "{}.{}",
            base64url(&serde_json::to_vec(header).unwrap()),
            base64url(&serde_json::to_vec(claims).unwrap())
        );
        let signature = key.sign(input.as_bytes()).unwrap();
        format!("{input}.{}", base64url(&signature))
    }

    /// The claims of `token`, issued now for 30 minutes, then `change`d.
    fn reissue(token: &str, change: impl FnOnce(&mut Claims)) -> Claims {
        let mut claims: Claims = part(token, 1);
        let now = SystemClock.now().as_secs();
        claims.iat = now;
        claims.exp = now + 1800;
        if claims.nbf.is_some() {
            claims.nbf = Some(now);
        }
        change(&mut claims);
        claims
    }

    /// The header of `token` with `key`'s algorithm and key ID.
    fn header_for(key: &SigningKey, token: &str) -> Header {
        Header {
            alg: key.alg().as_str().to_owned(),
            kid: key.kid().to_owned(),
            typ: header(token).typ,
        }
    }

    /// `token` signed again by `key`, issued now, then `change`d.
    fn resign(key: &SigningKey, token: &str, change: impl FnOnce(&mut Claims)) -> String {
        mint(key, &header_for(key, token), &reissue(token, change))
    }

    fn unchanged(_: &mut Claims) {}

    fn other_issuer(claims: &mut Claims) {
        claims.iss = "https://other.e2e.invalid".into();
    }

    fn other_audience(claims: &mut Claims) {
        claims.aud = Audience::One("other".into());
    }

    fn kube_accepts(token: &str) -> bool {
        let config = token_kubeconfig(&std::env::temp_dir(), "rehearsal", token);
        let accepted = kubectl(&config, &["auth", "whoami"]).is_ok();
        drop(std::fs::remove_file(config));
        accepted
    }

    async fn rp_accepts(address: &str, token: &str) -> bool {
        let authorization = format!("Bearer {token}");
        let reply = http(
            address,
            Method::GET,
            "/oauth2/auth",
            &[("authorization", authorization.as_str())],
            None,
        )
        .await;
        reply.status == StatusCode::ACCEPTED
    }

    async fn published_kids(address: &str) -> Vec<String> {
        let set: JwkSet = http(address, Method::GET, JWKS_PATH, &[], None)
            .await
            .json();
        set.keys.into_iter().map(|key| key.kid).collect()
    }

    async fn wait_published(address: &str, kids: &[&str], published: bool) {
        let kids: Vec<String> = kids.iter().map(|kid| (*kid).to_owned()).collect();
        wait_for("the JWK set to change", Duration::from_secs(150), || {
            let (address, kids) = (address.to_owned(), kids.clone());
            async move {
                let set = published_kids(&address).await;
                kids.iter().all(|kid| set.contains(kid) == published)
            }
        })
        .await;
    }

    async fn stored_rings(store: &SecretKeyStore) -> Vec<KeyRing> {
        store::decode(&store.load().await.unwrap().unwrap().keyset).unwrap()
    }

    /// Replaces the stored keys with `rings`, as an operator who edits or restores the Secret.
    async fn store_rings(store: &SecretKeyStore, rings: &[KeyRing]) {
        let keyset = store::encode(rings).unwrap();
        loop {
            let revision = store.load().await.unwrap().unwrap().revision;
            match store.save(&keyset, Some(&revision)).await {
                Ok(_) => return,
                Err(StoreError::Conflict) => {}
                Err(error) => panic!("{error}"),
            }
        }
    }

    /// `rings` with `change` applied to the records of `alg`.
    fn edit(
        rings: &[KeyRing],
        alg: Algorithm,
        change: impl FnOnce(&mut Vec<KeyRecord>),
    ) -> Vec<KeyRing> {
        let mut change = Some(change);
        rings
            .iter()
            .map(|ring| {
                if ring.alg() != alg {
                    return ring.clone();
                }
                let mut records = ring.published().to_vec();
                if let Some(change) = change.take() {
                    change(&mut records);
                }
                KeyRing::from_records(alg, records)
            })
            .collect()
    }

    fn new_key(alg: Algorithm, activates_at: UnixTime) -> KeyRecord {
        KeyRecord {
            key: Arc::new(SigningKey::generate(alg).unwrap()),
            created_at: SystemClock.now(),
            activates_at,
        }
    }

    fn active(rings: &[KeyRing], alg: Algorithm) -> Arc<SigningKey> {
        let ring = rings.iter().find(|ring| ring.alg() == alg).unwrap();
        Arc::clone(&ring.active(SystemClock.now()).unwrap().key)
    }

    /// Applies oauth2-proxy allowing `algs` and waits until the old pod, if any, is gone: while it
    /// stops, the `NodePort` can still send a request to it.
    async fn deploy_relying_party(admin: &Client, namespace: &str, jwks: &str, algs: &[&str]) {
        apply_namespaced(admin, &relying_party(namespace, jwks, algs)).await;
        rolled_out(
            &Api::namespaced(admin.clone(), namespace),
            RP,
            "oauth2-proxy to roll out",
        )
        .await;
        let pods: Api<Pod> = Api::namespaced(admin.clone(), namespace);
        let selector = ListParams::default().labels(&format!("app.kubernetes.io/name={RP}"));
        wait_for(
            "the old oauth2-proxy pod to stop",
            Duration::from_secs(120),
            || {
                let (pods, selector) = (pods.clone(), selector.clone());
                async move { pods.list(&selector).await.unwrap().items.len() == 1 }
            },
        )
        .await;
    }

    /// oauth2-proxy as a relying party of the client `kubectl`: it accepts bearer ID tokens that
    /// go-oidc v3 verifies with the keys at `jwks`, signed with one of `algs` (none: go-oidc's
    /// default, RS256 only).
    fn relying_party(namespace: &str, jwks: &str, algs: &[&str]) -> Deployment {
        let mut arguments = vec![
            "--provider=oidc".to_owned(),
            "--client-id=kubectl".to_owned(),
            "--client-secret=unused".to_owned(),
            "--cookie-secret=rehearsal-cookie-secret-32-bytes".to_owned(),
            "--email-domain=*".to_owned(),
            "--upstream=static://202".to_owned(),
            format!("--http-address=0.0.0.0:{RP_PORT}"),
            format!("--oidc-issuer-url={ISSUER}"),
            "--skip-oidc-discovery".to_owned(),
            format!("--login-url={ISSUER}/authorize"),
            format!("--redeem-url={ISSUER}/token"),
            format!("--oidc-jwks-url={jwks}"),
            "--provider-ca-file=/ca/tls.crt".to_owned(),
            "--redirect-url=http://127.0.0.1/oauth2/callback".to_owned(),
            "--skip-jwt-bearer-tokens".to_owned(),
            "--bearer-token-login-fallback=false".to_owned(),
            "--insecure-oidc-allow-unverified-email".to_owned(),
        ];
        arguments.extend(
            algs.iter()
                .map(|alg| format!("--oidc-enabled-signing-alg={alg}")),
        );
        let labels: std::collections::BTreeMap<String, String> =
            [("app.kubernetes.io/name".to_owned(), RP.to_owned())].into();
        Deployment {
            metadata: ObjectMeta {
                name: Some(RP.into()),
                namespace: Some(namespace.into()),
                ..ObjectMeta::default()
            },
            spec: Some(DeploymentSpec {
                selector: LabelSelector {
                    match_labels: Some(labels.clone()),
                    ..LabelSelector::default()
                },
                template: PodTemplateSpec {
                    metadata: Some(ObjectMeta {
                        labels: Some(labels),
                        ..ObjectMeta::default()
                    }),
                    spec: Some(PodSpec {
                        containers: vec![Container {
                            name: "oauth2-proxy".into(),
                            image: Some(RP_IMAGE.into()),
                            args: Some(arguments),
                            readiness_probe: Some(Probe {
                                http_get: Some(HTTPGetAction {
                                    path: Some("/ping".into()),
                                    port: IntOrString::Int(RP_PORT),
                                    ..HTTPGetAction::default()
                                }),
                                ..Probe::default()
                            }),
                            volume_mounts: Some(vec![VolumeMount {
                                name: "ca".into(),
                                mount_path: "/ca".into(),
                                read_only: Some(true),
                                ..VolumeMount::default()
                            }]),
                            ..Container::default()
                        }],
                        volumes: Some(vec![Volume {
                            name: "ca".into(),
                            secret: Some(SecretVolumeSource {
                                secret_name: Some(internal_tls::CA_SECRET.into()),
                                ..SecretVolumeSource::default()
                            }),
                            ..Volume::default()
                        }]),
                        ..PodSpec::default()
                    }),
                },
                ..DeploymentSpec::default()
            }),
            ..Deployment::default()
        }
    }

    async fn set_id_token_alg(clients: &Api<OAuthClient>, alg: Algorithm) {
        clients
            .patch(
                "kubectl",
                &PatchParams::default(),
                &Patch::Merge(&SpecPatch {
                    spec: IdTokenAlgPatch {
                        id_token_signing_alg: alg,
                    },
                }),
            )
            .await
            .unwrap();
    }

    /// Signs in until the ID token has `alg`: Zeabur Identity learns about a changed client from
    /// a watch.
    async fn sign_in_with_id_alg(address: &str, device: &mut Device, alg: Algorithm) -> Tokens {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let tokens = sign_in(address, device, "openid").await;
            if header(tokens.id.as_deref().unwrap()).alg == alg.as_str() {
                return tokens;
            }
            assert!(
                Instant::now() < deadline,
                "ID tokens are not {}",
                alg.as_str()
            );
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    /// Start with the previous image so kube-apiserver caches its real keys.
    async fn upgrade_signer(
        admin: &Client,
        namespace: &str,
        issuer: &BaseUrl,
        image: String,
        address: &str,
        device: &mut Device,
    ) {
        let before = sign_in(address, device, "openid").await;
        assert_eq!(header(&before.access).alg, "ES256");
        assert_eq!(header(before.id.as_deref().unwrap()).alg, "ES256");
        wait_for(
            "the old key in kube-apiserver",
            APISERVER_PICKUP,
            || async { kube_accepts(&before.access) },
        )
        .await;
        let old = kid(&before.access);
        let deployments = Api::namespaced(admin.clone(), namespace);
        let options = deployment::Options {
            image,
            ..deployment::Options::default()
        };
        apply_to(
            &deployments,
            &deployment::deployment(namespace, issuer, &options),
        )
        .await;
        rolled_out(&deployments, rbac::NAME, "the upgraded issuer").await;
        accepts_connections(address).await;
        let pending = sign_in(address, device, "openid").await;
        assert_eq!(kid(&pending.access), old);
        assert_eq!(kid(pending.id.as_deref().unwrap()), old);
        assert!(kube_accepts(&before.access));
        assert!(kube_accepts(&pending.access));

        let store = SecretKeyStore::new(Api::namespaced(admin.clone(), namespace), KEY_SECRET);
        let rings = stored_rings(&store).await;
        let next = rings
            .iter()
            .flat_map(KeyRing::published)
            .find(|record| record.key.alg() == Algorithm::Es384)
            .unwrap();
        assert_eq!(
            next.activates_at,
            next.created_at.saturating_add(Duration::from_hours(24))
        );
        let published = published_kids(address).await;
        assert!(published.contains(&old));
        assert!(published.contains(&next.key.kid().to_owned()));

        // Keep the real cache lifetime. Shorten only the wait for activation.
        let switch = SystemClock.now().saturating_add(PUBLISH_AHEAD);
        let shorter = edit(&rings, Algorithm::Es384, |keys| {
            keys.iter_mut()
                .find(|record| record.key.kid() == next.key.kid())
                .unwrap()
                .activates_at = switch;
        });
        store_rings(&store, &shorter).await;
        tokio::time::sleep(PUBLISH_AHEAD.saturating_sub(Duration::from_secs(30))).await;
        let last = sign_in(address, device, "openid").await;
        assert_eq!(kid(&last.access), old);
        assert!(kube_accepts(&last.access));
        tokio::time::sleep(Duration::from_secs(32)).await;
        let first = sign_in(address, device, "openid").await;
        assert_eq!(kid(&first.access), next.key.kid());
        assert_eq!(kid(first.id.as_deref().unwrap()), next.key.kid());
        assert!(kube_accepts(&first.access));
        assert!(kube_accepts(&last.access));
        assert!(published_kids(address).await.contains(&old));

        tokio::time::sleep(Duration::from_mins(10)).await;
        wait_published(address, &[&old], false).await;
        let after = sign_in(address, device, "openid").await;
        assert!(kube_accepts(&after.access));
    }

    /// Rehearses changes of the signing keys and of the ID-token algorithm against
    /// kube-apiserver and one OIDC client, oauth2-proxy (`docs/internal/signing-rehearsal.md`
    /// has the results). It edits the signing-key Secret as an operator who restores a backup
    /// would, and waits out kube-apiserver's JWK set cache twice: about 13 minutes in all.
    /// Run: `scripts/signing-rehearsal.sh`.
    #[tokio::test]
    #[ignore = "needs a prepared k3s cluster and the image; takes about 13 minutes (scripts/signing-rehearsal.sh)"]
    #[expect(clippy::too_many_lines, reason = "one rehearsal, read top to bottom")]
    async fn signing_rehearsal() {
        let image = env("ZEABUR_IDENTITY_E2E_IMAGE");
        let authn_dir = PathBuf::from(env("ZEABUR_IDENTITY_E2E_AUTHN_DIR"));
        let admin = Client::try_default().await.unwrap();
        let issuer = BaseUrl::parse("issuer", ISSUER).unwrap();
        let namespace = format!("zeabur-identity-rehearsal-{}", std::process::id());
        let previous = std::env::var("ZEABUR_IDENTITY_E2E_PREVIOUS_IMAGE").ok();
        install(
            &admin,
            &namespace,
            &issuer,
            previous.as_ref().unwrap_or(&image),
        )
        .await;
        let request = kube_config::Request {
            namespace: namespace.clone(),
            distro: Distro::K3s,
            issuer: issuer.clone(),
            discovery: DiscoveryMode::Internal,
            audiences: vec!["kubernetes".into()],
            max_token_lifetime: Duration::from_hours(1),
        };
        write_authn(
            &authn_dir,
            &kube_config::prepare(admin.clone(), &request).await.unwrap(),
        );

        let clients: Api<OAuthClient> = Api::namespaced(admin.clone(), &namespace);
        clients
            .create(
                &PostParams::default(),
                &OAuthClient::new(
                    "kubectl",
                    OAuthClientSpec {
                        grant_types: None,
                        display_name: None,
                        kind: ClientType::Public,
                        redirect_uris: vec![REDIRECT.into()],
                        audiences: vec!["kubernetes".into()],
                        secret_hash: None,
                        id_token_signing_alg: None,
                        home_url: None,
                    },
                ),
            )
            .await
            .unwrap();
        let (address, _) = public_address(&admin, &namespace).await;
        let mut device = enrol_admin(&admin, &namespace, &issuer, &address).await;

        if previous.is_some() {
            upgrade_signer(&admin, &namespace, &issuer, image, &address, &mut device).await;
        }
        // Without discovery, the relying party starts with RS256 only.
        set_id_token_alg(&clients, Algorithm::Rs256).await;

        // The OIDC client reads the JWK set from the internal listener, as kube-apiserver does.
        let cluster_ip = Api::<Service>::namespaced(admin.clone(), &namespace)
            .get(rbac::NAME)
            .await
            .unwrap()
            .spec
            .unwrap()
            .cluster_ip
            .unwrap();
        let jwks = format!("https://{cluster_ip}{JWKS_PATH}");
        deploy_relying_party(&admin, &namespace, &jwks, &[]).await;
        let (rp, _) = node_port(&admin, &namespace, RP, RP, RP_PORT).await;

        let first = sign_in_with_id_alg(&address, &mut device, Algorithm::Rs256).await;
        let first_id = first.id.clone().unwrap();
        assert_eq!(header(&first.access).alg, "ES384");
        assert_eq!(header(&first_id).alg, "RS256");
        wait_for(
            "kube-apiserver to accept the token",
            APISERVER_PICKUP,
            || {
                let accepted = kube_accepts(&first.access);
                async move { accepted }
            },
        )
        .await;
        assert!(rp_accepts(&rp, &first_id).await);

        // Rejections. The rehearsal reads the active keys from the Secret and signs tokens of
        // its own; each changes one thing from a token that verifies.
        let store = SecretKeyStore::new(Api::namespaced(admin.clone(), &namespace), KEY_SECRET);
        let before = stored_rings(&store).await;
        let es1 = active(&before, Algorithm::Es384);
        let rs1 = active(&before, Algorithm::Rs256);
        assert_eq!(es1.kid(), kid(&first.access));
        assert_eq!(rs1.kid(), kid(&first_id));
        assert!(kube_accepts(&resign(&es1, &first.access, unchanged)));
        assert!(rp_accepts(&rp, &resign(&rs1, &first_id, unchanged)).await);
        let stranger_es = SigningKey::generate(Algorithm::Es384).unwrap();
        let outsider_rs = SigningKey::generate(Algorithm::Rs256).unwrap();
        let rs256_on_es_kid = Header {
            alg: "RS256".into(),
            ..header_for(&es1, &first.access)
        };
        let none = Header {
            alg: "none".into(),
            ..header_for(&es1, &first.access)
        };
        let claims = reissue(&first.access, unchanged);
        for (what, token) in [
            ("another issuer", resign(&es1, &first.access, other_issuer)),
            (
                "another audience",
                resign(&es1, &first.access, other_audience),
            ),
            ("an ID token", resign(&rs1, &first_id, unchanged)),
            (
                "an unpublished key",
                resign(&stranger_es, &first.access, unchanged),
            ),
            (
                "RS256 under an ES384 key ID",
                mint(&rs1, &rs256_on_es_kid, &claims),
            ),
            (
                "alg none",
                format!(
                    "{}.{}.",
                    base64url(&serde_json::to_vec(&none).unwrap()),
                    base64url(&serde_json::to_vec(&claims).unwrap())
                ),
            ),
        ] {
            assert!(!kube_accepts(&token), "kube-apiserver accepted {what}");
        }
        for (what, token) in [
            (
                "ES384, which it does not allow",
                resign(&es1, &first_id, unchanged),
            ),
            ("another issuer", resign(&rs1, &first_id, other_issuer)),
            ("another audience", resign(&rs1, &first_id, other_audience)),
            (
                "an unpublished key",
                resign(&outsider_rs, &first_id, unchanged),
            ),
        ] {
            assert!(
                !rp_accepts(&rp, &token).await,
                "oauth2-proxy accepted {what}"
            );
        }

        // Pre-publication: new keys are published PUBLISH_AHEAD before they sign. kube-apiserver
        // fetches the JWK set when it meets an unknown key ID and its copy has expired; by then
        // every copy it can hold has the new keys.
        let activates_at = SystemClock.now().saturating_add(PUBLISH_AHEAD);
        let es2 = new_key(Algorithm::Es384, activates_at);
        let rs2 = new_key(Algorithm::Rs256, activates_at);
        let next = edit(&before, Algorithm::Es384, |keys| keys.push(es2.clone()));
        let next = edit(&next, Algorithm::Rs256, |keys| keys.push(rs2.clone()));
        store_rings(&store, &next).await;
        wait_published(&address, &[es2.key.kid(), rs2.key.kid()], true).await;
        let pending = sign_in(&address, &mut device, "openid").await;
        assert_eq!(kid(&pending.access), es1.kid());
        assert_eq!(kid(pending.id.as_deref().unwrap()), rs1.kid());
        let wait = Duration::from_secs(activates_at.as_secs() - SystemClock.now().as_secs() + 2);
        tokio::time::sleep(wait).await;
        let second = sign_in(&address, &mut device, "openid").await;
        let second_id = second.id.clone().unwrap();
        assert_eq!(kid(&second.access), es2.key.kid());
        assert_eq!(kid(&second_id), rs2.key.kid());
        assert!(
            kube_accepts(&second.access),
            "kube-apiserver refused a pre-published key"
        );
        assert!(rp_accepts(&rp, &second_id).await);
        // Overlap: tokens from the old keys verify until they expire.
        assert!(kube_accepts(&resign(&es1, &first.access, unchanged)));
        assert!(rp_accepts(&rp, &resign(&rs1, &first_id, unchanged)).await);

        // Rollback: the old keys sign again from now on, and the new keys stay published as
        // retired keys. Verifiers already hold the old keys, so nothing waits.
        let now = SystemClock.now();
        let rolled_back = edit(&stored_rings(&store).await, Algorithm::Es384, |keys| {
            keys.iter_mut()
                .filter(|record| record.key.kid() == es1.kid())
                .for_each(|record| record.activates_at = now);
        });
        let rolled_back = edit(&rolled_back, Algorithm::Rs256, |keys| {
            keys.iter_mut()
                .filter(|record| record.key.kid() == rs1.kid())
                .for_each(|record| record.activates_at = now);
        });
        store_rings(&store, &rolled_back).await;
        let deadline = Instant::now() + Duration::from_secs(90);
        let third = loop {
            let tokens = sign_in(&address, &mut device, "openid").await;
            if kid(&tokens.access) == es1.kid() {
                break tokens;
            }
            assert!(Instant::now() < deadline, "the old key does not sign again");
            tokio::time::sleep(Duration::from_secs(2)).await;
        };
        assert_eq!(kid(third.id.as_deref().unwrap()), rs1.kid());
        assert!(
            kube_accepts(&third.access),
            "kube-apiserver refused the rolled-back key"
        );
        assert!(rp_accepts(&rp, third.id.as_deref().unwrap()).await);
        assert!(kube_accepts(&resign(&es2.key, &first.access, unchanged)));
        assert!(rp_accepts(&rp, &resign(&rs2.key, &first_id, unchanged)).await);

        // A stale cache: a key that signs at once, as after restoring an old backup over newer
        // keys. kube-apiserver fetched the JWK set within the last minutes and refuses the key
        // until its copy expires; go-oidc v3 fetches the set on any unknown key ID.
        let instant_es = new_key(Algorithm::Es384, SystemClock.now());
        let surprise_rs = new_key(Algorithm::Rs256, SystemClock.now());
        let sudden = edit(&stored_rings(&store).await, Algorithm::Es384, |keys| {
            keys.push(instant_es.clone());
        });
        let sudden = edit(&sudden, Algorithm::Rs256, |keys| {
            keys.push(surprise_rs.clone());
        });
        let stale_since = Instant::now();
        store_rings(&store, &sudden).await;
        wait_published(
            &address,
            &[instant_es.key.kid(), surprise_rs.key.kid()],
            true,
        )
        .await;
        let sudden_access = resign(&instant_es.key, &first.access, unchanged);
        assert!(
            !kube_accepts(&sudden_access),
            "kube-apiserver accepted a key it cannot have fetched yet"
        );
        assert!(
            rp_accepts(&rp, &resign(&surprise_rs.key, &first_id, unchanged)).await,
            "oauth2-proxy refused a key published moments ago"
        );
        wait_for(
            "kube-apiserver to fetch the JWK set again",
            APISERVER_JWKS_CACHE,
            || {
                let accepted = kube_accepts(&sudden_access);
                async move { accepted }
            },
        )
        .await;
        eprintln!(
            "kube-apiserver refused the new key for {} s",
            stale_since.elapsed().as_secs()
        );

        // Retirement: the keys of the second step leave the JWK set. A verifier keeps trusting a
        // key it holds until it fetches the set again: kube-apiserver after its copy expires and a
        // token with an unknown key ID arrives, go-oidc v3 on any unknown key ID.
        let retired = edit(&stored_rings(&store).await, Algorithm::Es384, |keys| {
            keys.retain(|record| record.key.kid() != es2.key.kid());
        });
        let retired = edit(&retired, Algorithm::Rs256, |keys| {
            keys.retain(|record| record.key.kid() != rs2.key.kid());
        });
        store_rings(&store, &retired).await;
        wait_published(&address, &[es2.key.kid(), rs2.key.kid()], false).await;
        assert!(kube_accepts(&resign(&es2.key, &first.access, unchanged)));
        let retired_id = resign(&rs2.key, &first_id, unchanged);
        assert!(rp_accepts(&rp, &retired_id).await);
        assert!(!rp_accepts(&rp, &resign(&outsider_rs, &first_id, unchanged)).await);
        assert!(
            !rp_accepts(&rp, &retired_id).await,
            "oauth2-proxy still trusts a retired key after fetching the JWK set"
        );

        // The ID-token algorithm, changed in the wrong order: the client does not allow ES384
        // yet, so sign-in breaks until the change is rolled back.
        set_id_token_alg(&clients, Algorithm::Es384).await;
        let es_tokens = sign_in_with_id_alg(&address, &mut device, Algorithm::Es384).await;
        assert!(!rp_accepts(&rp, es_tokens.id.as_deref().unwrap()).await);
        set_id_token_alg(&clients, Algorithm::Rs256).await;
        let rs_tokens = sign_in_with_id_alg(&address, &mut device, Algorithm::Rs256).await;
        assert!(rp_accepts(&rp, rs_tokens.id.as_deref().unwrap()).await);

        // In the right order: the client allows both, Zeabur Identity switches, the client drops
        // RS256.
        deploy_relying_party(&admin, &namespace, &jwks, &["RS256", "ES384"]).await;
        assert!(rp_accepts(&rp, rs_tokens.id.as_deref().unwrap()).await);
        set_id_token_alg(&clients, Algorithm::Es384).await;
        let es_tokens = sign_in_with_id_alg(&address, &mut device, Algorithm::Es384).await;
        assert!(rp_accepts(&rp, es_tokens.id.as_deref().unwrap()).await);
        assert!(rp_accepts(&rp, rs_tokens.id.as_deref().unwrap()).await);
        deploy_relying_party(&admin, &namespace, &jwks, &["ES384"]).await;
        assert!(rp_accepts(&rp, es_tokens.id.as_deref().unwrap()).await);
        assert!(!rp_accepts(&rp, rs_tokens.id.as_deref().unwrap()).await);

        write_authn(&authn_dir, EMPTY_AUTHN);
        Api::<Namespace>::all(admin)
            .delete(&namespace, &DeleteParams::background())
            .await
            .unwrap();
    }
}
