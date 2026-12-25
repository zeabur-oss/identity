//! [`GrantStore`] backed by `Grant` objects.
//!
//! Creating a family is one write (the first token's hash is in `spec`); each rotation is one
//! compare-and-swap on `status`. A rotation that loses a race re-reads the object and is
//! classified again, so a concurrent reuse of the same token is reported as a replay.
//!
//! Every read of a family also reads the `Credential` of its last proof, and a family whose proof
//! no longer holds is not there ([`Grant::proof_holds`]). So removing or changing a credential
//! ends its sessions with that one write.

use std::collections::BTreeMap;
use std::future::Future;

use kube::ResourceExt as _;
use kube::api::{Api, DeleteParams, ListParams, ObjectMeta};
use zeabur_identity_api::credential::Credential;
use zeabur_identity_api::grant::{Grant as GrantObject, GrantReauth, GrantSpec, GrantStatus};
use zeabur_identity_api::{CLIENT_LABEL, EXPIRES_AT_ANNOTATION, EXPIRY_BUCKET_LABEL, USER_LABEL};
use zeabur_identity_core::clock::UnixTime;
use zeabur_identity_core::crypto::ct_eq;
use zeabur_identity_store::{
    Classification, CreateGrant, Grant, GrantStore, NewGrant, Rotation, StoreError,
    StoredCredential, User, Verification, classify, retry_on_conflict, rotated,
};

use super::credentials::stored;
use super::objects::{
    CreateOutcome, ReplaceOutcome, create_once, list_all, replace_status_if_unchanged, status_code,
};
use super::users::{owned_by_another, user_owner};

/// Refresh-token families as `Grant` objects.
#[derive(Clone)]
pub struct KubeGrantStore {
    api: Api<GrantObject>,
    credentials: Api<Credential>,
}

impl std::fmt::Debug for KubeGrantStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KubeGrantStore")
    }
}

impl KubeGrantStore {
    /// Uses the given (namespaced) APIs.
    #[must_use]
    pub const fn new(api: Api<GrantObject>, credentials: Api<Credential>) -> Self {
        Self { api, credentials }
    }

    /// The family `name`, if its last proof holds. Every method that reads one family starts here.
    async fn read(&self, name: &str) -> Result<Option<(GrantObject, Grant)>, StoreError> {
        let Some(object) = self.api.get_opt(name).await.map_err(StoreError::backend)? else {
            return Ok(None);
        };
        let grant = from_object(&object);
        let holds = self.proof_holds(&grant, created_at(&object)).await?;
        Ok(holds.then_some((object, grant)))
    }

    async fn proof_holds(
        &self,
        grant: &Grant,
        created_at: Option<UnixTime>,
    ) -> Result<bool, StoreError> {
        let Some(name) = grant.verification().credential else {
            return Ok(grant.proof_holds(created_at, None));
        };
        let credential = self
            .credentials
            .get_opt(&name)
            .await
            .map_err(StoreError::backend)?;
        Ok(grant.proof_holds(created_at, credential.as_ref().map(stored).as_ref()))
    }

    /// Writes `verification` as the latest authentication of `object`, if nothing changed it.
    async fn write_reauth(
        &self,
        mut object: GrantObject,
        mut grant: Grant,
        verification: Verification,
    ) -> Result<Option<bool>, StoreError> {
        grant.reauth = Some(verification);
        object.status = Some(status(&grant));
        match replace_status_if_unchanged(&self.api, &object)
            .await
            .map_err(StoreError::backend)?
        {
            ReplaceOutcome::Replaced(_) => Ok(Some(true)),
            ReplaceOutcome::NotFound => Ok(Some(false)),
            ReplaceOutcome::Conflict => Ok(None),
        }
    }
}

fn secs(time: UnixTime) -> i64 {
    i64::try_from(time.as_secs()).unwrap_or(i64::MAX)
}

fn time(secs: i64) -> UnixTime {
    UnixTime::from_secs(u64::try_from(secs).unwrap_or(0))
}

fn created_at(object: &GrantObject) -> Option<UnixTime> {
    let created = object.metadata.creation_timestamp.as_ref();
    created.map(|t| time(t.0.as_second()))
}

fn to_object(grant: &NewGrant, idle_expires_at: UnixTime) -> GrantObject {
    let expires = grant.expires_at.as_secs();
    GrantObject {
        metadata: ObjectMeta {
            name: Some(grant.name.clone()),
            labels: Some(BTreeMap::from([
                (USER_LABEL.to_owned(), grant.user.clone()),
                (CLIENT_LABEL.to_owned(), grant.client.clone()),
                (EXPIRY_BUCKET_LABEL.to_owned(), (expires / 3600).to_string()),
                (
                    super::MANAGED_BY.0.to_owned(),
                    super::MANAGED_BY.1.to_owned(),
                ),
            ])),
            // The collector deletes at the absolute expiry; idle expiry is enforced on read.
            annotations: Some(BTreeMap::from([(
                EXPIRES_AT_ANNOTATION.to_owned(),
                expires.to_string(),
            )])),
            ..ObjectMeta::default()
        },
        spec: GrantSpec {
            user: grant.user.clone(),
            client: grant.client.clone(),
            audience: grant.audience.clone(),
            auth_time: secs(grant.auth_time),
            scopes: grant.scopes.clone(),
            amr: grant.amr.clone(),
            expires_at: secs(grant.expires_at),
            initial_idle_expires_at: secs(idle_expires_at),
            initial_hash: grant.initial_hash.clone(),
            subject: grant.subject.clone(),
            credential: grant.credential.clone(),
            credential_version: grant.credential_version.clone(),
            user_verified: grant.user_verified,
            device_bound: grant.device_bound,
        },
        status: None,
    }
}

fn status(grant: &Grant) -> GrantStatus {
    GrantStatus {
        rotation: i64::try_from(grant.rotation).unwrap_or(i64::MAX),
        current_hash: grant.current_hash.clone(),
        previous_hash: grant.previous_hash.clone(),
        idle_expires_at: secs(grant.idle_expires_at),
        reauth: grant.reauth.as_ref().map(|reauth| GrantReauth {
            auth_time: secs(reauth.at),
            credential: reauth.credential.clone(),
            credential_version: reauth.credential_version.clone(),
            user_verified: reauth.user_verified,
        }),
    }
}

fn from_object(object: &GrantObject) -> Grant {
    let spec = &object.spec;
    let new = NewGrant {
        name: object.name_any(),
        user: spec.user.clone(),
        client: spec.client.clone(),
        audience: spec.audience.clone(),
        scopes: spec.scopes.clone(),
        auth_time: time(spec.auth_time),
        amr: spec.amr.clone(),
        expires_at: time(spec.expires_at),
        initial_hash: spec.initial_hash.clone(),
        subject: spec.subject.clone(),
        credential: spec.credential.clone(),
        credential_version: spec.credential_version.clone(),
        user_verified: spec.user_verified,
        device_bound: spec.device_bound,
    };
    match &object.status {
        None => Grant {
            current_hash: spec.initial_hash.clone(),
            spec: new,
            rotation: 0,
            previous_hash: None,
            idle_expires_at: time(spec.initial_idle_expires_at),
            reauth: None,
        },
        Some(status) => Grant {
            spec: new,
            rotation: u64::try_from(status.rotation).unwrap_or(0),
            current_hash: status.current_hash.clone(),
            previous_hash: status.previous_hash.clone(),
            idle_expires_at: time(status.idle_expires_at),
            reauth: status.reauth.as_ref().map(|reauth| Verification {
                at: time(reauth.auth_time),
                credential: reauth.credential.clone(),
                credential_version: reauth.credential_version.clone(),
                user_verified: reauth.user_verified,
            }),
        },
    }
}

impl GrantStore for KubeGrantStore {
    fn create(
        &self,
        grant: &NewGrant,
        idle_expires_at: UnixTime,
    ) -> impl Future<Output = Result<CreateGrant, StoreError>> + Send {
        let (store, api) = (self.clone(), self.api.clone());
        let mut object = to_object(grant, idle_expires_at);
        async move {
            if !store.proof_holds(&from_object(&object), None).await? {
                return Ok(CreateGrant::CredentialChanged);
            }
            object.metadata.owner_references = user_owner(&api, &object.spec.user)
                .await?
                .map(|owner| vec![owner]);
            match create_once(&api, &object)
                .await
                .map_err(StoreError::backend)?
            {
                CreateOutcome::Created(_) => Ok(CreateGrant::Created),
                CreateOutcome::AlreadyExists => Ok(CreateGrant::AlreadyExists),
            }
        }
    }

    async fn get(&self, name: &str) -> Result<Option<Grant>, StoreError> {
        Ok(self.read(name).await?.map(|(_, grant)| grant))
    }

    fn rotate(
        &self,
        name: &str,
        presented_hash: &str,
        next_hash: &str,
        now: UnixTime,
        idle_expires_at: UnixTime,
    ) -> impl Future<Output = Result<Rotation, StoreError>> + Send {
        let store = self.clone();
        let (name, presented, next) = (
            name.to_owned(),
            presented_hash.to_owned(),
            next_hash.to_owned(),
        );
        async move {
            let (store, name, presented, next) = (&store, &name, &presented, &next);
            retry_on_conflict(|| async move {
                let Some((mut object, current)) = store.read(name).await? else {
                    return Ok(Some(Rotation::NotFound));
                };
                match classify(&current, presented, now) {
                    Classification::Expired => return Ok(Some(Rotation::Expired)),
                    Classification::Previous => return Ok(Some(Rotation::Replay)),
                    Classification::Unknown => return Ok(Some(Rotation::Invalid)),
                    Classification::Current => {}
                }
                let after = rotated(&current, next, idle_expires_at);
                object.status = Some(status(&after));
                match replace_status_if_unchanged(&store.api, &object)
                    .await
                    .map_err(StoreError::backend)?
                {
                    ReplaceOutcome::Replaced(_) => Ok(Some(Rotation::Rotated(Box::new(after)))),
                    ReplaceOutcome::NotFound => Ok(Some(Rotation::NotFound)),
                    // Someone rotated first; re-read and classify the presented token again.
                    ReplaceOutcome::Conflict => Ok(None),
                }
            })
            .await
        }
    }

    fn revoke(&self, name: &str) -> impl Future<Output = Result<(), StoreError>> + Send {
        let api = self.api.clone();
        let name = name.to_owned();
        async move {
            match api.delete(&name, &DeleteParams::background()).await {
                Ok(_) => Ok(()),
                Err(error) if status_code(&error) == Some(404) => Ok(()),
                Err(error) => Err(StoreError::backend(error)),
            }
        }
    }

    async fn get_for_user(&self, user: &User, name: &str) -> Result<Option<Grant>, StoreError> {
        // A path parameter must be a single Kubernetes object name.
        if name.len() > 253
            || !name.split('.').all(|part| {
                !part.is_empty()
                    && !part.starts_with('-')
                    && !part.ends_with('-')
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
        {
            return Ok(None);
        }
        Ok(self
            .read(name)
            .await?
            .filter(|(object, _)| {
                object.labels().get(USER_LABEL) == Some(&user.name)
                    && !owned_by_another(&object.metadata, &user.subject)
            })
            .map(|(_, grant)| grant)
            .filter(|grant| grant.spec.name == name && grant.belongs_to(user)))
    }

    /// Two lists: the user's families and the user's credentials, both by label.
    fn list(&self, user: &User) -> impl Future<Output = Result<Vec<Grant>, StoreError>> + Send {
        let (api, credentials) = (self.api.clone(), self.credentials.clone());
        let user = user.clone();
        async move {
            let params = ListParams::default().labels(&format!("{USER_LABEL}={}", user.name));
            let objects = list_all(&api, params.clone())
                .await
                .map_err(StoreError::backend)?;
            // Read after the families, so a credential that was removed in between is gone.
            let credentials: BTreeMap<String, StoredCredential> = list_all(&credentials, params)
                .await
                .map_err(StoreError::backend)?
                .iter()
                .map(|credential| (credential.name_any(), stored(credential)))
                .collect();
            let mut grants: Vec<Grant> = objects
                .iter()
                .filter(|object| !owned_by_another(&object.metadata, &user.subject))
                .map(|object| (created_at(object), from_object(object)))
                .filter(|(created_at, grant)| {
                    let proof = grant.verification().credential;
                    let credential = proof.and_then(|name| credentials.get(&name));
                    grant.belongs_to(&user) && grant.proof_holds(*created_at, credential)
                })
                .map(|(_, grant)| grant)
                .collect();
            grants.sort_by(|a, b| a.spec.name.cmp(&b.spec.name));
            Ok(grants)
        }
    }

    fn reauthenticate(
        &self,
        name: &str,
        current_hash: &str,
        verification: &Verification,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        let store = self.clone();
        let (name, current_hash, verification) = (
            name.to_owned(),
            current_hash.to_owned(),
            verification.clone(),
        );
        async move {
            let (store, name, current_hash, verification) =
                (&store, &name, &current_hash, &verification);
            retry_on_conflict(|| async move {
                let Some((object, grant)) = store.read(name).await? else {
                    return Ok(Some(false));
                };
                if !ct_eq(grant.current_hash.as_bytes(), current_hash.as_bytes()) {
                    return Ok(Some(false));
                }
                let verification = verification.clone();
                store.write_reauth(object, grant, verification).await
            })
            .await
        }
    }

    fn renew_proof(
        &self,
        name: &str,
        current_hash: &str,
        proof: &Verification,
        version: &str,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        let store = self.clone();
        let (name, current_hash, proof) = (name.to_owned(), current_hash.to_owned(), proof.clone());
        let renewed = Verification {
            credential_version: Some(version.to_owned()),
            ..proof.clone()
        };
        async move {
            let (store, name, current_hash, proof, renewed) =
                (&store, &name, &current_hash, &proof, &renewed);
            retry_on_conflict(|| async move {
                let object = store.api.get_opt(name).await.map_err(StoreError::backend)?;
                let Some(object) = object else {
                    return Ok(Some(false));
                };
                let grant = from_object(&object);
                if grant.verification() != *proof
                    || !ct_eq(grant.current_hash.as_bytes(), current_hash.as_bytes())
                {
                    return Ok(Some(false));
                }
                store.write_reauth(object, grant, renewed.clone()).await
            })
            .await
        }
    }
}
