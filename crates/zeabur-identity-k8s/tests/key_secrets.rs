//! Key storage through the Kubernetes client.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use axum::extract::State;
    use axum::routing::get;
    use axum::{Json, Router};
    use k8s_openapi::ByteString;
    use k8s_openapi::api::core::v1::Secret;
    use kube::api::{Api, ObjectMeta};
    use zeabur_identity_k8s::{KEY_SECRET, keys, password_key};
    use zeabur_identity_keys::store::KeyStore as _;

    type Stored = Arc<Mutex<Secret>>;

    async fn read(State(stored): State<Stored>) -> Json<Secret> {
        Json(stored.lock().unwrap().clone())
    }

    async fn write(State(stored): State<Stored>, Json(secret): Json<Secret>) -> Json<Secret> {
        *stored.lock().unwrap() = secret.clone();
        Json(secret)
    }

    fn api(name: &str, kind: &str, data: BTreeMap<String, ByteString>) -> (Api<Secret>, Stored) {
        let stored = Arc::new(Mutex::new(Secret {
            metadata: ObjectMeta {
                name: Some(name.into()),
                resource_version: Some("1".into()),
                ..ObjectMeta::default()
            },
            type_: Some(kind.into()),
            data: Some(data),
            ..Secret::default()
        }));
        let mock = Router::new()
            .route(
                &format!("/api/v1/namespaces/test/secrets/{name}"),
                get(read).put(write),
            )
            .with_state(Arc::clone(&stored));
        (
            Api::namespaced(kube::Client::new(mock, "test"), "test"),
            stored,
        )
    }

    fn extra() -> BTreeMap<String, ByteString> {
        BTreeMap::from([("other".into(), ByteString(vec![7]))])
    }

    #[tokio::test]
    async fn a_missing_signing_secret_needs_the_installer_or_a_backup() {
        let mock = Router::new().fallback(|| async {
            (
                axum::http::StatusCode::NOT_FOUND,
                Json(kube::core::Status::failure("missing", "NotFound").with_code(404)),
            )
        });
        let api = Api::namespaced(kube::Client::new(mock, "test"), "test");
        let store = keys::SecretKeyStore::new(api, KEY_SECRET);
        let error = store.load().await.err().unwrap();
        assert!(error.to_string().contains(KEY_SECRET));
    }

    #[tokio::test]
    async fn a_populated_password_secret_requires_its_key() {
        let (api, stored) = api(password_key::SECRET, password_key::SECRET_TYPE, extra());
        let result = password_key::load_or_init(&api).await;
        assert_eq!(stored.lock().unwrap().data, Some(extra()));
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains(password_key::SECRET)
        );
    }

    #[tokio::test]
    async fn a_populated_signing_secret_requires_its_keyset() {
        let (api, _) = api(KEY_SECRET, keys::SECRET_TYPE, extra());
        let store = keys::SecretKeyStore::new(api, KEY_SECRET);
        let error = store.load().await.err().unwrap();
        assert!(error.to_string().contains(keys::DATA_KEY));
    }

    #[tokio::test]
    async fn signing_updates_keep_other_data() {
        let (api, stored) = api(KEY_SECRET, keys::SECRET_TYPE, BTreeMap::new());
        let store = keys::SecretKeyStore::new(api, KEY_SECRET);
        let initial = store.load().await.unwrap().unwrap();
        store
            .save(&initial.keyset, Some(&initial.revision))
            .await
            .unwrap();
        stored
            .lock()
            .unwrap()
            .data
            .as_mut()
            .unwrap()
            .extend(extra());
        let loaded = store.load().await.unwrap().unwrap();
        store
            .save(&loaded.keyset, Some(&loaded.revision))
            .await
            .unwrap();
        let data = stored.lock().unwrap().data.clone().unwrap();
        assert_eq!(data.get("other"), extra().get("other"));
        assert!(data.contains_key(keys::DATA_KEY));
    }

    #[tokio::test]
    async fn an_empty_password_secret_is_initialized_once() {
        let (api, _) = api(
            password_key::SECRET,
            password_key::SECRET_TYPE,
            BTreeMap::new(),
        );
        let key = password_key::load_or_init(&api).await.unwrap();
        assert_eq!(password_key::load_or_init(&api).await.unwrap(), key);
    }
}
