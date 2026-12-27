//! The in-cluster listener kube-apiserver fetches discovery and keys from.
//!
//! It serves only the internal metadata document (whose `jwks_uri` points back here) and the JWK
//! set, over TLS with the certificate from the Secret that cert-manager issues
//! ([`zeabur_identity_k8s::internal_tls`]). Startup binds the socket before spawning this task, as
//! [Dex] does for its listeners: a bind error stops the process, not just internal discovery.
//! The empty resolver rejects TLS handshakes until a usable certificate is loaded; polling
//! replaces it without restarting the listener. Readiness depends only on signing keys.
//!
//! [Dex]: https://github.com/dexidp/dex/blob/05a2750/cmd/dex/serve.go
//!
//! The internal document differs from the public one only in `jwks_uri`: its `issuer` stays the
//! public issuer, because kube-apiserver requires the fetched document to name its configured
//! `issuer.url` ([`zeabur_identity_k8s::kube_config`] explains the mechanism). No authorization,
//! token or sign-in endpoint is reachable here; this listener is the only one that terminates TLS
//! itself.

use std::sync::Arc;
use std::time::Duration;

use k8s_openapi::api::core::v1::Secret;
use kube::Api;
use rustls::client::verify_server_name;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::server::ParsedCertificate;
use tokio::sync::watch;
use zeabur_identity_core::config::BaseUrl;
use zeabur_identity_k8s::internal_tls;
use zeabur_identity_keys::manager::PublishedKeys;
use zeabur_identity_oauth::discovery::ProviderMetadata;
use zeabur_identity_oauth::metadata::{AppState, router};
use zeabur_identity_tls::listener::{Resolver, TlsListener};

/// How often the certificate Secret is re-read.
const RELOAD_INTERVAL: Duration = Duration::from_mins(1);

/// Settings of the internal listener.
#[derive(Debug, Clone)]
pub struct InternalConfig {
    /// The public issuer (the internal document keeps it).
    pub issuer: BaseUrl,
    /// Overrides the URL recorded in the Secret.
    pub url: Option<BaseUrl>,
    /// `Cache-Control: max-age` for the documents.
    pub max_age: Duration,
}

/// Serves an already-bound socket until `shutdown`, polling for initial and renewed TLS material.
pub async fn run(
    listener: TlsListener,
    resolver: Arc<Resolver>,
    config: InternalConfig,
    secrets: Api<Secret>,
    keys: PublishedKeys,
    mut shutdown: watch::Receiver<bool>,
) {
    let (metadata_tx, metadata_rx) =
        watch::channel(ProviderMetadata::new(&config.issuer, &config.issuer));
    let server = start(listener, &config, metadata_rx, keys, &shutdown);
    tokio::pin!(server);
    tokio::select! {
        () = &mut server => return,
        _ = reload(resolver, config, secrets, metadata_tx) => return,
        _ = shutdown.changed() => {}
    }
    server.await;
}

/// Whether the certificate is valid for the host of `url`.
fn covers(leaf: &CertificateDer<'_>, url: &BaseUrl) -> bool {
    let Ok(uri) = url.as_str().parse::<axum::http::Uri>() else {
        return false;
    };
    let Some(host) = uri.host() else {
        return false;
    };
    let Ok(name) = ServerName::try_from(host.trim_matches(['[', ']'])) else {
        return false;
    };
    ParsedCertificate::try_from(leaf).is_ok_and(|cert| verify_server_name(&cert, &name).is_ok())
}

async fn reload(
    resolver: Arc<Resolver>,
    config: InternalConfig,
    secrets: Api<Secret>,
    metadata_tx: watch::Sender<ProviderMetadata>,
) -> ! {
    let mut serving = false;
    let mut failure = None;
    let mut interval = tokio::time::interval(RELOAD_INTERVAL);
    loop {
        interval.tick().await;
        let mut report = |reason| failure.replace(reason) != Some(reason);
        let action = if serving {
            "keeping the last working certificate and key"
        } else {
            "waiting for a usable certificate and key"
        };
        let secret = match secrets.get_opt(internal_tls::SECRET).await {
            Ok(Some(secret)) => secret,
            Ok(None) => {
                if report("certificate_unavailable") {
                    tracing::info!(
                        reason = "certificate_unavailable",
                        "internal listener: {action}. Run `zeabur-identityctl kube-config`"
                    );
                }
                continue;
            }
            Err(error) => {
                if report("certificate_read_failed") {
                    tracing::warn!(
                        reason = "certificate_read_failed", %error,
                        "internal listener: reading the certificate failed, {action}"
                    );
                }
                continue;
            }
        };
        let material = match internal_tls::parse(&secret) {
            Ok(material) => material,
            Err(error) => {
                if report("invalid_certificate") {
                    tracing::warn!(reason = "invalid_certificate", %error,
                        "internal listener: unusable certificate or key, {action}");
                }
                continue;
            }
        };
        let Some(url) = config.url.as_ref().or(material.url.as_ref()) else {
            if report("certificate_url_missing") {
                tracing::warn!(
                    reason = "certificate_url_missing",
                    "internal listener: missing discovery URL, {action}"
                );
            }
            continue;
        };
        let Some(leaf) = material.key.cert.first() else {
            continue;
        };
        if !covers(leaf, url) {
            if report("certificate_host_mismatch") {
                tracing::warn!(reason = "certificate_host_mismatch", %url,
                    "internal listener: certificate does not cover the discovery host, {action}");
            }
            continue;
        }
        failure = None;
        serving = true;
        let document = ProviderMetadata::new(&config.issuer, url);
        // Publish metadata before enabling the first successful TLS handshake.
        metadata_tx.send_if_modified(|current| {
            let changed = *current != document;
            if changed {
                *current = document;
            }
            changed
        });
        resolver.set(material.key);
    }
}

fn start(
    listener: TlsListener,
    config: &InternalConfig,
    metadata: watch::Receiver<ProviderMetadata>,
    keys: PublishedKeys,
    shutdown: &watch::Receiver<bool>,
) -> impl Future<Output = ()> + Send + 'static + use<> {
    let app = router(AppState::dynamic(metadata, keys, config.max_age));
    let mut shutdown = shutdown.clone();
    async move {
        let stopped = async move {
            drop(shutdown.wait_for(|stop| *stop).await);
        };
        if let Err(error) = axum::serve(listener, app)
            .with_graceful_shutdown(stopped)
            .await
        {
            tracing::error!(%error, reason = "http_failed", "internal listener stopped");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use k8s_openapi::ByteString;
    use rustls::pki_types::pem::PemObject as _;
    use rustls::{ClientConfig, RootCertStore};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsConnector;
    use zeabur_identity_k8s::internal_tls::internal_url;
    use zeabur_identity_test_support::certificate::{Ca, Issued};
    use zeabur_identity_tls::certificate::certified_key;
    use zeabur_identity_tls::listener::server_config;

    use super::*;

    #[derive(Debug)]
    struct FixedTime;

    impl rustls::time_provider::TimeProvider for FixedTime {
        fn current_time(&self) -> Option<rustls::pki_types::UnixTime> {
            Some(rustls::pki_types::UnixTime::since_unix_epoch(
                Duration::from_hours(500_000),
            ))
        }
    }

    fn client(ca_pem: &str) -> TlsConnector {
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let config = ClientConfig::builder_with_details(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
            Arc::new(FixedTime),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        TlsConnector::from(Arc::new(config))
    }

    fn load(issued: &Issued) -> Arc<rustls::sign::CertifiedKey> {
        certified_key(issued.cert_pem.as_bytes(), issued.key_pem.as_bytes()).unwrap()
    }

    fn secret(cert: &str, key: Option<&str>) -> Secret {
        let mut data = std::collections::BTreeMap::new();
        data.insert("tls.crt".into(), ByteString(cert.as_bytes().to_vec()));
        if let Some(key) = key {
            data.insert("tls.key".into(), ByteString(key.as_bytes().to_vec()));
        }
        Secret {
            data: Some(data),
            ..Secret::default()
        }
    }

    async fn expect_certificate(resolver: &Arc<Resolver>, ca: &Ca, issued: &Issued) {
        let acceptor =
            tokio_rustls::TlsAcceptor::from(server_config(Arc::clone(resolver)).unwrap());
        let connector = client(ca.pem());
        let (server, peer) = tokio::io::duplex(8192);
        let (_, tls) = tokio::try_join!(
            acceptor.accept(server),
            connector.connect(ServerName::try_from("discovery.example.com").unwrap(), peer)
        )
        .unwrap();
        assert_eq!(
            tls.get_ref().1.peer_certificates().unwrap(),
            load(issued).cert
        );
    }

    async fn check_reload(ca: &Ca, bad: Secret, reason: &str) {
        use tracing::instrument::WithSubscriber as _;
        use zeabur_identity_test_support::logging::Capture;

        let first = ca.issue(&["discovery.example.com"]).unwrap();
        let renewed = ca.issue(&["discovery.example.com"]).unwrap();
        let resolver = Arc::new(Resolver::default());
        let (read, mut reads) = tokio::sync::mpsc::channel(1);
        let api = axum::Router::new().fallback(move || {
            let read = read.clone();
            async move {
                let (tx, rx) = tokio::sync::oneshot::channel::<Secret>();
                read.send(tx).await.unwrap();
                axum::Json(rx.await.unwrap())
            }
        });
        let secrets = Api::default_namespaced(kube::Client::new(api, "identity"));
        let config = InternalConfig {
            issuer: BaseUrl::parse("issuer", "https://login.example.com").unwrap(),
            url: Some(BaseUrl::parse("internal", "https://discovery.example.com:8443").unwrap()),
            max_age: Duration::from_mins(5),
        };
        let unread = ProviderMetadata::new(&config.issuer, &config.issuer);
        let (metadata, document) = watch::channel(unread.clone());
        let capture = Capture::new();
        let scenario = async {
            reads
                .recv()
                .await
                .unwrap()
                .send(secret(&first.cert_pem, Some(&first.key_pem)))
                .unwrap();
            let next = reads.recv().await.unwrap();
            let original = document.borrow().clone();
            assert_ne!(original, unread);
            next.send(bad.clone()).unwrap();
            reads.recv().await.unwrap().send(bad).unwrap();
            let next = reads.recv().await.unwrap();
            expect_certificate(&resolver, ca, &first).await;
            assert_eq!(*document.borrow(), original);
            next.send(secret(&renewed.cert_pem, Some(&renewed.key_pem)))
                .unwrap();
            reads
                .recv()
                .await
                .unwrap()
                .send(secret(&renewed.cert_pem, Some(&renewed.key_pem)))
                .unwrap();
            let _pending = reads.recv().await.unwrap();
            expect_certificate(&resolver, ca, &renewed).await;
            let records = capture.records();
            let warnings: Vec<_> = records
                .iter()
                .filter(|r| r.field("reason") == Some(reason))
                .collect();
            let [warning] = warnings.as_slice() else {
                panic!("unexpected warnings: {warnings:?}")
            };
            assert!(warning.field("message").unwrap().contains("keeping"));
            if reason == "certificate_host_mismatch" {
                assert_eq!(
                    warning.field("url"),
                    Some("https://discovery.example.com:8443")
                );
            }
        };
        tokio::select! {
            _ = reload(Arc::clone(&resolver), config, secrets, metadata).with_subscriber(capture.dispatch()) => unreachable!(),
            result = tokio::time::timeout(Duration::from_mins(8), scenario) => result.unwrap(),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn reload_keeps_the_working_certificate_when_the_key_does_not_match() {
        let ca = Ca::new().unwrap();
        let first = ca.issue(&["discovery.example.com"]).unwrap();
        let second = ca.issue(&["discovery.example.com"]).unwrap();
        check_reload(
            &ca,
            secret(&first.cert_pem, Some(&second.key_pem)),
            "invalid_certificate",
        )
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn an_incomplete_or_broken_renewal_keeps_the_working_pair() {
        let ca = Ca::new().unwrap();
        let pair = ca.issue(&["discovery.example.com"]).unwrap();
        check_reload(&ca, secret(&pair.cert_pem, None), "invalid_certificate").await;
        let mut key_only = secret(&pair.cert_pem, Some(&pair.key_pem));
        key_only.data.as_mut().unwrap().remove("tls.crt").unwrap();
        check_reload(&ca, key_only, "invalid_certificate").await;
        check_reload(
            &ca,
            secret("broken", Some(&pair.key_pem)),
            "invalid_certificate",
        )
        .await;
    }

    #[test]
    fn certificate_names_include_service_ips_and_omit_ports() {
        let pair = Ca::new()
            .unwrap()
            .issue(&["127.0.0.1", "fd00::53", "login.example.com"])
            .unwrap();
        let key = load(&pair);
        let leaf = key.cert.first().unwrap();
        for url in [
            "https://127.0.0.1",
            "https://[fd00::53]:8443",
            "https://login.example.com:8443",
        ] {
            assert!(covers(leaf, &BaseUrl::parse("url", url).unwrap()));
        }
        assert!(!covers(
            leaf,
            &BaseUrl::parse("url", "https://[fd00::54]").unwrap()
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_checks_the_configured_discovery_host() {
        let ca = Ca::new().unwrap();
        let pair = ca.issue(&["login.example.com"]).unwrap();
        check_reload(
            &ca,
            secret(&pair.cert_pem, Some(&pair.key_pem)),
            "certificate_host_mismatch",
        )
        .await;
    }

    /// Before a certificate is loaded, TLS is refused. Loading one enables discovery on the same
    /// pre-bound listener. A renewed certificate from the same CA replaces it without a restart,
    /// and a client that trusts only that CA keeps working.
    #[tokio::test]
    async fn serves_metadata_with_the_issued_certificate_and_renews_in_place() {
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let ca = Ca::new().unwrap();
        let first = ca.issue(&["127.0.0.1"]).unwrap();
        let url = internal_url(ip).unwrap();
        let resolver = Arc::new(Resolver::default());

        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap();
        let listener =
            TlsListener::new(tcp, server_config(Arc::clone(&resolver)).unwrap()).unwrap();
        let issuer = BaseUrl::parse("issuer", "https://login.example.com").unwrap();
        let metadata = ProviderMetadata::new(&issuer, &url);
        let (_keys_tx, keys) = watch::channel(None);
        let (_metadata_tx, metadata) = watch::channel(metadata);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let config = InternalConfig {
            issuer,
            url: None,
            max_age: Duration::from_mins(5),
        };
        let server = tokio::spawn(start(listener, &config, metadata, keys, &shutdown_rx));

        let fetch = |ca: String| async move {
            let tcp = TcpStream::connect(address).await.unwrap();
            let name = ServerName::IpAddress(ip.into());
            let mut tls = client(&ca).connect(name, tcp).await?;
            tls.write_all(
                b"GET /.well-known/openid-configuration HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            )
            .await?;
            let mut response = String::new();
            tls.read_to_string(&mut response).await?;
            std::io::Result::Ok(response)
        };

        assert!(fetch(ca.pem().to_owned()).await.is_err());
        resolver.set(load(&first));
        let response = fetch(ca.pem().to_owned()).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.contains(r#""issuer":"https://login.example.com""#));
        assert!(response.contains(r#""jwks_uri":"https://127.0.0.1/jwks""#));

        // cert-manager renews the certificate with a new key under the same CA.
        resolver.set(load(&ca.issue(&["127.0.0.1"]).unwrap()));
        assert!(
            fetch(ca.pem().to_owned())
                .await
                .unwrap()
                .starts_with("HTTP/1.1 200")
        );

        // A certificate from another CA is refused by a client trusting the first.
        let other = Ca::new().unwrap();
        resolver.set(load(&other.issue(&["127.0.0.1"]).unwrap()));
        assert!(fetch(ca.pem().to_owned()).await.is_err());
        assert!(
            fetch(other.pem().to_owned())
                .await
                .unwrap()
                .starts_with("HTTP/1.1 200")
        );
        shutdown_tx.send_replace(true);
        server.await.unwrap();
    }
}
