//! Signing keys in a Kubernetes Secret.
//!
//! One Secret holds the whole keyset as JSON. Writes are compare-and-swap on `resourceVersion`,
//! so only one writer can install a new key. The service account needs only `get` and `update`
//! on this one Secret name; the installer creates the (empty) Secret, because RBAC cannot limit
//! `create` to a name.
//!
//! Eight replicas racing to initialise the empty Secret all end up publishing the winner's keys
//! (tested against a real API server); a restart loads them.

use k8s_openapi::ByteString;
use k8s_openapi::api::core::v1::Secret;
use kube::api::{Api, PostParams};
use zeabur_identity_keys::store::{
    KeyStore, Loaded, Revision, SCHEMA_VERSION, StoreError, StoredKeyset,
};

use super::objects::status_code;

/// The Secret `type` of the key Secret.
pub const SECRET_TYPE: &str = "identity.zeabur.com/signing-keys";

/// The data key holding the keyset.
pub const DATA_KEY: &str = "keyset.json";

pub(crate) async fn key_secret(api: &Api<Secret>, name: &str) -> Result<Secret, StoreError> {
    api.get_opt(name).await.map_err(StoreError::backend)?.ok_or_else(|| {
        StoreError::Backend(format!("Secret {name} is missing. Check the installation or restore the Secret from backup."))
    })
}

/// Only an empty Secret is ready for initialization.
pub(crate) fn key_data<'a>(
    secret: &'a Secret,
    name: &str,
    kind: &str,
    field: &str,
) -> Result<Option<&'a ByteString>, StoreError> {
    if secret.type_.as_deref() != Some(kind) {
        return Err(StoreError::Backend(format!(
            "Secret {name} has type {:?}, expected {kind}",
            secret.type_
        )));
    }
    let Some(data) = secret.data.as_ref().filter(|data| !data.is_empty()) else {
        return Ok(None);
    };
    data.get(field).map(Some).ok_or_else(|| {
        StoreError::Backend(format!(
            "Secret {name} has data but no {field}. Check the restored Secret."
        ))
    })
}

/// A [`KeyStore`] backed by one Secret.
#[derive(Clone)]
pub struct SecretKeyStore {
    api: Api<Secret>,
    name: String,
}

impl std::fmt::Debug for SecretKeyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretKeyStore")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl SecretKeyStore {
    /// Uses the Secret `name` through `api` (which fixes the namespace).
    #[must_use]
    pub fn new(api: Api<Secret>, name: impl Into<String>) -> Self {
        Self {
            api,
            name: name.into(),
        }
    }
}

impl KeyStore for SecretKeyStore {
    async fn load(&self) -> Result<Option<Loaded>, StoreError> {
        let secret = key_secret(&self.api, &self.name).await?;
        let revision = Revision(secret.metadata.resource_version.clone().unwrap_or_default());
        let keyset = match key_data(&secret, &self.name, SECRET_TYPE, DATA_KEY)? {
            Some(bytes) => serde_json::from_slice(&bytes.0).map_err(StoreError::backend)?,
            None => StoredKeyset {
                version: SCHEMA_VERSION,
                keys: Vec::new(),
            },
        };
        Ok(Some(Loaded { keyset, revision }))
    }

    async fn save(
        &self,
        keyset: &StoredKeyset,
        expected: Option<&Revision>,
    ) -> Result<Revision, StoreError> {
        let revision = expected.ok_or(StoreError::Conflict)?;
        let mut secret = key_secret(&self.api, &self.name).await?;
        if secret.metadata.resource_version.as_deref() != Some(revision.0.as_str()) {
            return Err(StoreError::Conflict);
        }
        let json = serde_json::to_vec(keyset).map_err(StoreError::backend)?;
        secret
            .data
            .get_or_insert_default()
            .insert(DATA_KEY.to_owned(), ByteString(json));
        let result = self
            .api
            .replace(&self.name, &PostParams::default(), &secret)
            .await;
        match result {
            Ok(saved) => Ok(Revision(
                saved.metadata.resource_version.unwrap_or_default(),
            )),
            // 409: someone else wrote first. 404: the Secret was deleted since we read it.
            Err(error) if matches!(status_code(&error), Some(409 | 404)) => {
                Err(StoreError::Conflict)
            }
            Err(error) => Err(StoreError::backend(error)),
        }
    }
}
