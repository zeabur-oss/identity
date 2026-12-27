use std::future::pending;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::http::{Method, Uri};
use axum::{Json, Router};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::DeleteOptions;
use serde_json::json;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::time::{self, Instant};
use zeabur_identity_api::EXPIRES_AT_ANNOTATION;
use zeabur_identity_api::grant::Grant;
use zeabur_identity_core::clock::SystemClock;
use zeabur_identity_core::config::BaseUrl;
use zeabur_identity_k8s::gc;
use zeabur_identity_keys::manager::KeyManager;
use zeabur_identity_keys::rotation::RotationPolicy;
use zeabur_identity_keys::store::MemoryKeyStore;
use zeabur_identity_oauth::discovery::ProviderMetadata;
use zeabur_identity_oauth::metadata::{AppState, router};

use super::*;

async fn ready_app() -> Router {
    let manager = KeyManager::new(
        MemoryKeyStore::default(),
        SystemClock,
        RotationPolicy::DEFAULT,
    );
    manager.reconcile().await.unwrap();
    let issuer = BaseUrl::parse("issuer", "https://login.example.com").unwrap();
    router(AppState::new(
        ProviderMetadata::new(&issuer, &issuer),
        manager.subscribe(),
        Duration::from_mins(5),
    ))
}

async fn request(addr: SocketAddr, path: &str) -> String {
    let mut socket = TcpStream::connect(addr).await.unwrap();
    socket
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut response = String::new();
    socket.read_to_string(&mut response).await.unwrap();
    response
}

#[tokio::test(start_paused = true)]
async fn idle_watch_and_failed_cleanup_stay_ready_until_stream_ends() {
    let mut workers = Workers::default();
    let (events, mut stream) = mpsc::channel::<()>(1);
    workers.spawn("providers", Role::Required, async move {
        while stream.recv().await.is_some() {}
    });
    workers.spawn("grant_gc", Role::Cleanup, async {
        panic!("collector failed")
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, _) = watch::channel(false);
    let server = tokio::spawn(workers.serve(listener, ready_app().await, stop, pending()));
    time::advance(Duration::from_hours(1)).await;
    assert!(request(addr, "/readyz").await.starts_with("HTTP/1.1 200"));
    drop(events);
    assert!(matches!(
        server.await.unwrap(),
        Err(ServeError::Worker("providers"))
    ));
    assert!(TcpStream::connect(addr).await.is_err());
}

#[tokio::test(start_paused = true)]
async fn required_panic_triggers_shutdown_without_a_signal() {
    let mut workers = Workers::default();
    workers.spawn("key_rotation", Role::Required, async {
        panic!("rotation failed")
    });
    let (stop, stopped) = watch::channel(false);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let result = workers
        .serve(listener, Router::new(), stop, pending())
        .await;
    assert!(matches!(result, Err(ServeError::Worker("key_rotation"))));
    assert!(*stopped.borrow());
}

#[tokio::test]
async fn accepted_request_finishes_after_workers_receive_shutdown() {
    let entered = Arc::new(Notify::new());
    let handler = Arc::clone(&entered);
    let (stop, mut stopped) = watch::channel(false);
    let app = Router::new().route(
        "/",
        axum::routing::get(move || async move {
            handler.notify_one();
            stopped.changed().await.unwrap();
            "finished"
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Workers::default().serve(listener, app, stop, entered.notified());
    let (outcome, response) = tokio::join!(server, request(addr, "/"));
    outcome.unwrap();
    assert!(response.ends_with("finished"));
}

#[tokio::test]
async fn stalled_delete_shares_deadline_with_http_and_restart_relists() {
    let (sent, mut deletes) = mpsc::unbounded_channel();
    let (first, mut received) = watch::channel(false);
    let api = Router::new().fallback(move |method: Method, uri: Uri, body: bytes::Bytes| {
        let sent = sent.clone();
        let first = first.clone();
        async move {
            if method == Method::DELETE {
                sent.send(serde_json::from_slice::<DeleteOptions>(&body).unwrap())
                    .unwrap();
                if !first.send_replace(true) {
                    pending::<()>().await;
                }
                return Json(json!({"kind":"Status","apiVersion":"v1","status":"Success"}));
            }
            if uri.query().unwrap_or_default().contains("watch=true") {
                pending::<()>().await;
            }
            let version = if *first.borrow() { "2" } else { "1" };
            Json(
                json!({"kind":"PartialObjectMetadataList","apiVersion":"meta.k8s.io/v1",
                "metadata":{"resourceVersion":version},
                "items":[{"metadata":{"name":"expired","uid":"original","resourceVersion":version,
                    "annotations":{(EXPIRES_AT_ANNOTATION):"1"}}}]}),
            )
        }
    });
    let mock = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = mock.local_addr().unwrap();
    let api_server = tokio::spawn(async move { axum::serve(mock, api).await.unwrap() });
    let client =
        kube::Client::try_from(kube::Config::new(format!("http://{addr}").parse().unwrap()))
            .unwrap();
    let mut workers = Workers::default();
    let (stop, shutdown) = watch::channel(false);
    workers.spawn(
        "grant_gc",
        Role::Cleanup,
        gc::run::<Grant, _>(client.clone(), "demo", SystemClock, shutdown),
    );
    time::timeout(Duration::from_secs(10), received.changed())
        .await
        .unwrap()
        .unwrap();
    let entered = Arc::new(Notify::new());
    let handler = Arc::clone(&entered);
    let app = ready_app().await.route(
        "/",
        axum::routing::get(move || async move {
            handler.notify_one();
            time::sleep(Duration::from_secs(8)).await;
            "done"
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public = listener.local_addr().unwrap();
    let (signal, exit) = oneshot::channel();
    let server =
        tokio::spawn(workers.serve(listener, app, stop, async move { exit.await.unwrap() }));
    assert!(request(public, "/readyz").await.starts_with("HTTP/1.1 200"));
    let http = tokio::spawn(request(public, "/"));
    entered.notified().await;
    time::pause();
    let start = Instant::now();
    signal.send(()).unwrap();
    assert!(http.await.unwrap().ends_with("done"));
    let outcome = server.await.unwrap();
    assert!(matches!(outcome, Err(ServeError::Timeout(tasks)) if tasks == ["grant_gc"]));
    // Tokio rounds deadlines up to the next millisecond.
    assert!((DRAIN..=DRAIN + Duration::from_millis(1)).contains(&start.elapsed()));
    time::resume();

    let (stop, shutdown) = watch::channel(false);
    let restarted = tokio::spawn(gc::run::<Grant, _>(client, "demo", SystemClock, shutdown));
    for version in ["1", "2"] {
        let delete = time::timeout(Duration::from_secs(10), deletes.recv())
            .await
            .unwrap()
            .unwrap();
        let preconditions = delete.preconditions.unwrap();
        assert_eq!(preconditions.uid.as_deref(), Some("original"));
        assert_eq!(preconditions.resource_version.as_deref(), Some(version));
    }
    stop.send_replace(true);
    restarted.await.unwrap();
    api_server.abort();
}
