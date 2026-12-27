//! [`CredentialStore`] backed by `Credential` objects.
//!
//! Renaming and last-use times go to `status`. The spec of a passkey and of a linked account is
//! immutable. A password, its authenticator and its recovery codes change in one replace of the
//! same object, so a change is stored completely or not at all. What sign-ins count (failures, the
//! last code, the used recovery codes) is in `status` with the generation it belongs to, so it
//! starts empty after a change.
//! A linked upstream account carries an owner reference with the UID of its `User`. Sign-in
//! accepts the account only for a `User` with that UID: see [`LinkedAccount::signs_in_as`].
//! Concurrent removals must preserve the last working passkey and the last working credential.
//! See [`KubeCredentialStore::remove`], [`KubeCredentialStore::unlink`] and
//! [`KubeCredentialStore::remove_password`].

use std::collections::BTreeMap;
use std::future::Future;
use std::time::Duration;

use k8s_openapi::api::core::v1::{Event, EventSource, ObjectReference};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use k8s_openapi::jiff::Timestamp;
use kube::ResourceExt as _;
use kube::api::{Api, ListParams, ObjectMeta, Patch, PatchParams, PostParams};
use zeabur_identity_api::credential::{
    Credential, CredentialKind, CredentialSpec, CredentialStatus, GuessCount, Guesses,
    KnownGuessCount, Passkey, Password, RecoveryHash, Totp,
};
use zeabur_identity_api::{GROUP, USER_LABEL};
use zeabur_identity_core::clock::UnixTime;
use zeabur_identity_core::guessing::{Count, Counts, Known};
use zeabur_identity_store::{
    AccountEvent, CreateCredential, CredentialStore, LinkedAccount, LinkedSummary, NewExternal,
    NewPasskey, PasskeySummary, PasswordRemoval, PasswordState, PasswordWrite, Removal, Rename,
    Saved, SetPassword, StoreError, StoredPasskey, StoredPassword, StoredTotp, Unlink, User,
    WRITE_ATTEMPTS, password_credential_name, retry_on_conflict,
};

use super::MANAGED_BY;
use super::objects::{
    CreateOutcome, DeleteOutcome, ReplaceOutcome, create_once, delete_if_unchanged, list_all,
    replace_if_unchanged, replace_status_if_unchanged, status_code,
};
use super::users::{owned_by_another, user_owner, user_owner_uid};

/// Passkeys as `Credential` objects named by their credential ID.
#[derive(Clone)]
pub struct KubeCredentialStore {
    api: Api<Credential>,
    events: Option<Api<Event>>,
}

impl std::fmt::Debug for KubeCredentialStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KubeCredentialStore")
    }
}

impl KubeCredentialStore {
    /// Uses the given (namespaced) API. Account events go to core `Event`s in the same
    /// namespace.
    #[must_use]
    pub fn new(api: Api<Credential>) -> Self {
        let events = api
            .namespace()
            .map(|namespace| Api::namespaced(api.clone().into_client(), namespace));
        Self { api, events }
    }
}

fn secs(time: UnixTime) -> i64 {
    i64::try_from(time.as_secs()).unwrap_or(i64::MAX)
}

fn time(secs: i64) -> UnixTime {
    UnixTime::from_secs(u64::try_from(secs).unwrap_or(0))
}

/// The user's passkeys, read from the API server: by label, then by `spec.user`, then without
/// those owned by another `User` UID.
async fn owned_passkeys(api: &Api<Credential>, user: &User) -> Result<Vec<Credential>, StoreError> {
    let params = ListParams::default().labels(&format!("{USER_LABEL}={}", user.name));
    let list = list_all(api, params).await.map_err(StoreError::backend)?;
    Ok(list
        .into_iter()
        .filter(|object| {
            object.spec.user == user.name
                && matches!(object.spec.kind, CredentialKind::Passkey(_))
                && !owned_by_another(&object.metadata, &user.subject)
        })
        .collect())
}

/// The user's linked accounts, read from the API server: by label, then by `spec.user`, then
/// only those owned by the user's UID (see [`LinkedAccount::signs_in_as`]).
async fn owned_externals(
    api: &Api<Credential>,
    user: &User,
) -> Result<Vec<Credential>, StoreError> {
    let params = ListParams::default().labels(&format!("{USER_LABEL}={}", user.name));
    let list = list_all(api, params).await.map_err(StoreError::backend)?;
    Ok(list
        .into_iter()
        .filter(|object| {
            object.spec.user == user.name
                && matches!(object.spec.kind, CredentialKind::External(_))
                && user_owner_uid(&object.metadata) == Some(user.subject.as_str())
        })
        .collect())
}

/// Deletes `target` only if no credential in `keep` changed since the caller listed it.
///
/// 1. Bump `status.revision` on each credential in `keep`, with a compare-and-swap on its listed
///    `resourceVersion`.
/// 2. Delete `target` with preconditions on its listed UID and `resourceVersion`.
///
/// Returns `false` if a step lost a race. Then `target` is not deleted, but some revisions can
/// be bumped. A bump changes nothing that sign-in reads.
async fn delete_keeping(
    api: &Api<Credential>,
    target: &Credential,
    keep: &[&Credential],
) -> Result<bool, StoreError> {
    let (Some(uid), Some(version)) = (
        target.metadata.uid.as_deref(),
        target.metadata.resource_version.as_deref(),
    ) else {
        return Err(StoreError::Backend(
            "the credential has no uid or resourceVersion".to_owned(),
        ));
    };
    for other in keep {
        let mut other = (*other).clone();
        let mut status = other.status.take().unwrap_or_default();
        status.revision = status.revision.saturating_add(1);
        other.status = Some(status);
        match replace_status_if_unchanged(api, &other)
            .await
            .map_err(StoreError::backend)?
        {
            ReplaceOutcome::Replaced(_) => {}
            ReplaceOutcome::Conflict | ReplaceOutcome::NotFound => return Ok(false),
        }
    }
    match delete_if_unchanged(api, &target.name_any(), uid, version)
        .await
        .map_err(StoreError::backend)?
    {
        DeleteOutcome::Deleted => Ok(true),
        DeleteOutcome::Changed | DeleteOutcome::NotFound => Ok(false),
    }
}

/// The user's password `Credential`: named by the user's UID, for the user's name, owned by the
/// user's UID.
async fn owned_password(
    api: &Api<Credential>,
    user: &User,
) -> Result<Option<Credential>, StoreError> {
    let object = api
        .get_opt(&password_credential_name(&user.subject))
        .await
        .map_err(StoreError::backend)?;
    Ok(object.filter(|object| {
        object.spec.user == user.name
            && matches!(object.spec.kind, CredentialKind::Password(_))
            && user_owner_uid(&object.metadata) == Some(user.subject.as_str())
    }))
}

/// The object's generation. An absent one counts as the first.
fn generation(object: &Credential) -> i64 {
    object.metadata.generation.unwrap_or(1)
}

/// The credential UID and generation change only on replacement or a spec change.
pub(crate) fn credential_version(object: &Credential) -> String {
    let uid = object.metadata.uid.as_deref().unwrap_or_default();
    format!("{uid}/{}", generation(object))
}

/// [`StoredPassword::version`]: the object's UID, generation and `resourceVersion`.
fn version(object: &Credential) -> String {
    let resource_version = object.metadata.resource_version.as_deref();
    format!(
        "{}/{}",
        credential_version(object),
        resource_version.unwrap_or_default()
    )
}

/// The generation and `resourceVersion` in a [`version`].
fn read_at(version: &str) -> Option<(i64, &str)> {
    let (_, rest) = version.split_once('/')?;
    let (generation, resource_version) = rest.split_once('/')?;
    Some((generation.parse().ok()?, resource_version))
}

fn count_from(count: &GuessCount) -> Count {
    Count {
        since: time(count.since),
        failures: u32::try_from(count.failures).unwrap_or(u32::MAX),
        held_until: (count.held_until > 0).then(|| time(count.held_until)),
    }
}

fn count_to(count: &Count) -> GuessCount {
    GuessCount {
        since: secs(count.since),
        failures: i64::from(count.failures),
        held_until: count.held_until.map_or(0, secs),
    }
}

fn counts_from(guesses: Option<&Guesses>) -> Counts {
    let Some(guesses) = guesses else {
        return Counts::default();
    };
    Counts {
        unknown: count_from(&guesses.unknown),
        known: guesses
            .known
            .iter()
            .map(|k| Known {
                device: k.device.clone(),
                count: count_from(&k.count),
            })
            .collect(),
    }
}

/// What sign-ins counted for the password as it is now.
fn state_from(object: &Credential) -> PasswordState {
    let current =
        |status: &&CredentialStatus| status.observed_generation.unwrap_or(1) == generation(object);
    let Some(status) = object.status.as_ref().filter(current) else {
        return PasswordState::default();
    };
    PasswordState {
        guesses: counts_from(status.guesses.as_ref()),
        totp_last_step: status.totp_last_step.and_then(|s| u64::try_from(s).ok()),
        recovery_used: status
            .recovery_used
            .iter()
            .filter_map(|&i| usize::try_from(i).ok())
            .collect(),
    }
}

fn counts_to(counts: &Counts) -> Guesses {
    Guesses {
        unknown: count_to(&counts.unknown),
        known: counts
            .known
            .iter()
            .map(|k| KnownGuessCount {
                device: k.device.clone(),
                count: count_to(&k.count),
            })
            .collect(),
    }
}

fn summary(object: &Credential) -> Option<PasskeySummary> {
    let CredentialKind::Passkey(passkey) = &object.spec.kind else {
        return None;
    };
    let status = object.status.as_ref();
    Some(PasskeySummary {
        name: object.name_any(),
        credential_id: passkey.credential_id.clone(),
        record: passkey.record.clone(),
        label: status
            .and_then(|s| s.label.clone())
            .or_else(|| passkey.label.clone()),
        aaguid: passkey.aaguid.clone(),
        created_at: object
            .metadata
            .creation_timestamp
            .as_ref()
            .map(|t| time(t.0.as_second())),
        last_used_at: status.and_then(|s| s.last_used_at).map(time),
    })
}

async fn create_credential(
    api: &Api<Credential>,
    object: &Credential,
    dry_run: bool,
) -> Result<CreateOutcome<Credential>, StoreError> {
    if dry_run {
        let params = PostParams {
            dry_run: true,
            ..PostParams::default()
        };
        return match api.create(&params, object).await {
            Ok(checked) => Ok(CreateOutcome::Created(checked)),
            Err(error) if status_code(&error) == Some(409) => Ok(CreateOutcome::AlreadyExists),
            Err(error) => Err(StoreError::backend(error)),
        };
    }

    let mut attempts = 0;
    retry_on_conflict(|| {
        attempts += 1;
        let attempt = attempts;
        async move {
            if attempt > 1 {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            let result =
                tokio::time::timeout(Duration::from_secs(5), create_once(api, object)).await;
            match result {
                Ok(Ok(CreateOutcome::AlreadyExists)) if attempt > 1 => {
                    // A previous create may have succeeded without a reply.
                    let stored = api
                        .get_opt(&object.name_any())
                        .await
                        .map_err(StoreError::backend)?;
                    if let Some(stored) = stored
                        && let Some(owner) = user_owner_uid(&object.metadata)
                        && user_owner_uid(&stored.metadata) == Some(owner)
                        && stored.spec == object.spec
                    {
                        return Ok(Some(CreateOutcome::Created(stored)));
                    }
                    Ok(Some(CreateOutcome::AlreadyExists))
                }
                Ok(Ok(outcome)) => Ok(Some(outcome)),
                Ok(Err(error))
                    if attempt < WRITE_ATTEMPTS
                        && matches!(status_code(&error), None | Some(429 | 500..=599)) =>
                {
                    Ok(None)
                }
                Ok(Err(error)) => Err(StoreError::backend(error)),
                Err(_) if attempt < WRITE_ATTEMPTS => Ok(None),
                Err(error) => Err(StoreError::backend(error)),
            }
        }
    })
    .await
}

impl CredentialStore for KubeCredentialStore {
    fn create(
        &self,
        passkey: &NewPasskey,
        dry_run: bool,
    ) -> impl Future<Output = Result<CreateCredential, StoreError>> + Send {
        let api = self.api.clone();
        let mut object = Credential {
            metadata: ObjectMeta {
                name: Some(passkey.name.clone()),
                labels: Some(BTreeMap::from([
                    (USER_LABEL.to_owned(), passkey.user.clone()),
                    (MANAGED_BY.0.to_owned(), MANAGED_BY.1.to_owned()),
                ])),
                ..ObjectMeta::default()
            },
            spec: CredentialSpec {
                user: passkey.user.clone(),
                kind: CredentialKind::Passkey(Passkey {
                    credential_id: passkey.credential_id.clone(),
                    record: passkey.record.clone(),
                    backup_eligible: passkey.backup_eligible,
                    aaguid: passkey.aaguid.clone(),
                    label: passkey.label.clone(),
                }),
            },
            status: None,
        };
        async move {
            let owner = user_owner(&api, &object.spec.user)
                .await?
                .filter(|owner| owner.uid == passkey.user_subject)
                .ok_or_else(|| {
                    StoreError::Backend("the user changed during registration".to_owned())
                })?;
            object.metadata.owner_references = Some(vec![owner]);
            match create_credential(&api, &object, dry_run).await? {
                CreateOutcome::Created(_) => Ok(CreateCredential::Created),
                CreateOutcome::AlreadyExists => Ok(CreateCredential::AlreadyExists),
            }
        }
    }

    fn get(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<Option<StoredPasskey>, StoreError>> + Send {
        let api = self.api.clone();
        let name = name.to_owned();
        async move {
            let object = api.get_opt(&name).await.map_err(StoreError::backend)?;
            Ok(object.and_then(|object| {
                let version = credential_version(&object);
                let last_used_at = object
                    .status
                    .as_ref()
                    .and_then(|s| s.last_used_at)
                    .map(time);
                let CredentialKind::Passkey(passkey) = object.spec.kind else {
                    return None;
                };
                Some(StoredPasskey {
                    version,
                    user: object.spec.user,
                    record: passkey.record,
                    last_used_at,
                })
            }))
        }
    }

    fn link(
        &self,
        external: &NewExternal,
        dry_run: bool,
    ) -> impl Future<Output = Result<CreateCredential, StoreError>> + Send {
        let api = self.api.clone();
        let mut object = Credential {
            metadata: ObjectMeta {
                name: Some(external.name()),
                labels: Some(BTreeMap::from([
                    (USER_LABEL.to_owned(), external.user.clone()),
                    (MANAGED_BY.0.to_owned(), MANAGED_BY.1.to_owned()),
                ])),
                ..ObjectMeta::default()
            },
            spec: CredentialSpec {
                user: external.user.clone(),
                kind: CredentialKind::External(external.id.clone()),
            },
            status: None,
        };
        let user_subject = external.user_subject.clone();
        async move {
            // If the User was replaced after the caller read it, the link would bind to the new
            // User. Refuse it.
            let owner = user_owner(&api, &object.spec.user)
                .await?
                .filter(|owner| owner.uid == user_subject)
                .ok_or_else(|| StoreError::Backend("the user changed during linking".to_owned()))?;
            object.metadata.owner_references = Some(vec![owner]);
            match create_credential(&api, &object, dry_run).await? {
                CreateOutcome::Created(_) => Ok(CreateCredential::Created),
                CreateOutcome::AlreadyExists => Ok(CreateCredential::AlreadyExists),
            }
        }
    }

    fn linked_account(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<Option<LinkedAccount>, StoreError>> + Send {
        let api = self.api.clone();
        let name = name.to_owned();
        async move {
            let object = api.get_opt(&name).await.map_err(StoreError::backend)?;
            Ok(object
                .filter(|o| matches!(o.spec.kind, CredentialKind::External(_)))
                .map(|o| LinkedAccount {
                    version: credential_version(&o),
                    user_subject: user_owner_uid(&o.metadata).map(str::to_owned),
                    user: o.spec.user,
                }))
        }
    }

    fn passkeys(
        &self,
        user: &User,
    ) -> impl Future<Output = Result<Vec<PasskeySummary>, StoreError>> + Send {
        let api = self.api.clone();
        let user = user.clone();
        async move {
            let mut list: Vec<PasskeySummary> = owned_passkeys(&api, &user)
                .await?
                .iter()
                .filter_map(summary)
                .collect();
            list.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.name.cmp(&b.name)));
            Ok(list)
        }
    }

    fn rename(
        &self,
        user: &User,
        name: &str,
        label: &str,
    ) -> impl Future<Output = Result<Rename, StoreError>> + Send {
        let api = self.api.clone();
        let (user, name, label) = (user.clone(), name.to_owned(), label.to_owned());
        async move {
            let (api, user, name, label) = (&api, &user, &name, &label);
            retry_on_conflict(|| async move {
                let Some(mut object) = owned_passkeys(api, user)
                    .await?
                    .into_iter()
                    .find(|object| object.name_any() == *name)
                else {
                    return Ok(Some(Rename::NotFound));
                };
                let mut status = object.status.take().unwrap_or_default();
                status.label = Some(label.clone());
                status.revision = status.revision.saturating_add(1);
                object.status = Some(status);
                match replace_status_if_unchanged(api, &object)
                    .await
                    .map_err(StoreError::backend)?
                {
                    ReplaceOutcome::Replaced(_) => Ok(Some(Rename::Renamed)),
                    ReplaceOutcome::NotFound => Ok(Some(Rename::NotFound)),
                    ReplaceOutcome::Conflict => Ok(None),
                }
            })
            .await
        }
    }

    /// Each removal bumps the other working passkeys and deletes its target at the listed
    /// version. Two removals of the last two working passkeys cannot both win.
    fn remove(
        &self,
        user: &User,
        name: &str,
        working: &[&str],
    ) -> impl Future<Output = Result<Removal, StoreError>> + Send {
        let api = self.api.clone();
        let (user, name) = (user.clone(), name.to_owned());
        async move {
            let passkeys = owned_passkeys(&api, &user).await?;
            let Some(target) = passkeys.iter().find(|object| object.name_any() == name) else {
                return Ok(Removal::NotFound);
            };
            let keep: Vec<&Credential> = passkeys
                .iter()
                .filter(|object| {
                    object
                        .metadata
                        .name
                        .as_deref()
                        .is_some_and(|other| other != name && working.contains(&other))
                })
                .collect();
            if working.contains(&name.as_str()) && keep.is_empty() {
                return Ok(Removal::LastPasskey);
            }
            if delete_keeping(&api, target, &keep).await? {
                Ok(Removal::Removed)
            } else {
                Ok(Removal::Conflict)
            }
        }
    }

    fn linked_accounts(
        &self,
        user: &User,
    ) -> impl Future<Output = Result<Vec<LinkedSummary>, StoreError>> + Send {
        let api = self.api.clone();
        let user = user.clone();
        async move {
            let mut list: Vec<LinkedSummary> = owned_externals(&api, &user)
                .await?
                .iter()
                .filter_map(|object| {
                    let CredentialKind::External(external) = &object.spec.kind else {
                        return None;
                    };
                    Some(LinkedSummary {
                        name: object.name_any(),
                        issuer: external.issuer.clone(),
                        created_at: object
                            .metadata
                            .creation_timestamp
                            .as_ref()
                            .map(|t| time(t.0.as_second())),
                    })
                })
                .collect();
            list.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.name.cmp(&b.name)));
            Ok(list)
        }
    }

    /// Protects every other working credential as in [`KubeCredentialStore::remove`].
    fn unlink(
        &self,
        user: &User,
        name: &str,
        working: &[&str],
    ) -> impl Future<Output = Result<Unlink, StoreError>> + Send {
        let api = self.api.clone();
        let (user, name) = (user.clone(), name.to_owned());
        async move {
            let externals = owned_externals(&api, &user).await?;
            let Some(target) = externals.iter().find(|object| object.name_any() == name) else {
                return Ok(Unlink::NotFound);
            };
            let passkeys = owned_passkeys(&api, &user).await?;
            let password = owned_password(&api, &user).await?;
            let keep: Vec<&Credential> = passkeys
                .iter()
                .chain(password.iter())
                .chain(externals.iter())
                .filter(|object| {
                    object
                        .metadata
                        .name
                        .as_deref()
                        .is_some_and(|other| other != name && working.contains(&other))
                })
                .collect();
            if working.contains(&name.as_str()) && keep.is_empty() {
                return Ok(Unlink::LastCredential);
            }
            if delete_keeping(&api, target, &keep).await? {
                Ok(Unlink::Unlinked)
            } else {
                Ok(Unlink::Conflict)
            }
        }
    }

    fn touch(
        &self,
        name: &str,
        now: UnixTime,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let api = self.api.clone();
        let name = name.to_owned();
        // A merge patch without a resourceVersion: it never conflicts with, or undoes, a rename,
        // and losing one to a race costs only a slightly older time.
        let patch = Touch {
            status: LastUsed {
                last_used_at: secs(now),
            },
        };
        async move {
            match api
                .patch_status(&name, &PatchParams::default(), &Patch::Merge(patch))
                .await
            {
                Ok(_) => Ok(()),
                Err(error) if status_code(&error) == Some(404) => Ok(()),
                Err(error) => Err(StoreError::backend(error)),
            }
        }
    }

    fn record(&self, event: &AccountEvent) -> impl Future<Output = Result<(), StoreError>> + Send {
        let events = self.events.clone();
        let namespace = self.api.namespace().map(str::to_owned);
        let at = Timestamp::from_second(secs(event.at)).ok().map(Time);
        let object = Event {
            metadata: ObjectMeta {
                generate_name: Some(format!("{}.", event.user)),
                labels: Some(BTreeMap::from([
                    (USER_LABEL.to_owned(), event.user.clone()),
                    (MANAGED_BY.0.to_owned(), MANAGED_BY.1.to_owned()),
                ])),
                ..ObjectMeta::default()
            },
            involved_object: ObjectReference {
                api_version: Some(format!("{GROUP}/v1alpha1")),
                kind: Some("User".to_owned()),
                name: Some(event.user.clone()),
                namespace,
                uid: Some(event.subject.clone()),
                ..ObjectReference::default()
            },
            reason: Some(event.reason.to_owned()),
            message: Some(event.note.clone()),
            type_: Some("Normal".to_owned()),
            count: Some(1),
            first_timestamp: at.clone(),
            last_timestamp: at,
            source: Some(EventSource {
                component: Some(MANAGED_BY.1.to_owned()),
                host: None,
            }),
            reporting_component: Some(MANAGED_BY.1.to_owned()),
            ..Event::default()
        };
        async move {
            let events = events
                .ok_or_else(|| StoreError::Backend("events need a namespaced API".to_owned()))?;
            events
                .create(&PostParams::default(), &object)
                .await
                .map(|_| ())
                .map_err(StoreError::backend)
        }
    }

    fn password(
        &self,
        user: &User,
    ) -> impl Future<Output = Result<Option<StoredPassword>, StoreError>> + Send {
        let api = self.api.clone();
        let user = user.clone();
        async move {
            Ok(owned_password(&api, &user).await?.and_then(|object| {
                let CredentialKind::Password(password) = &object.spec.kind else {
                    return None;
                };
                Some(StoredPassword {
                    name: object.name_any(),
                    hash: password.hash.clone(),
                    totp: password.totp.as_ref().map(|totp| StoredTotp {
                        secret: totp.secret.clone(),
                        recovery: totp.recovery.iter().map(|h| h.0.clone()).collect(),
                        enrolled_step: u64::try_from(totp.enrolled_step).unwrap_or(u64::MAX),
                    }),
                    state: state_from(&object),
                    version: version(&object),
                    credential_version: credential_version(&object),
                })
            }))
        }
    }

    /// One write: a create, or a replace of the object that was read. If it fails, the old
    /// password still works. Two changes racing leave one; the other gets
    /// [`SetPassword::Conflict`].
    fn set_password(
        &self,
        user: &User,
        hash: &str,
        totp: Option<&StoredTotp>,
        write: PasswordWrite<'_>,
    ) -> impl Future<Output = Result<SetPassword, StoreError>> + Send {
        let api = self.api.clone();
        let user = user.clone();
        let dry_run = matches!(write, PasswordWrite::Check);
        let replacing = match write {
            PasswordWrite::Replace(read) => Some(read.version.clone()),
            PasswordWrite::Check | PasswordWrite::Add => None,
        };
        let mut object = Credential {
            metadata: ObjectMeta {
                name: Some(password_credential_name(&user.subject)),
                labels: Some(BTreeMap::from([
                    (USER_LABEL.to_owned(), user.name.clone()),
                    (MANAGED_BY.0.to_owned(), MANAGED_BY.1.to_owned()),
                ])),
                ..ObjectMeta::default()
            },
            spec: CredentialSpec {
                user: user.name.clone(),
                kind: CredentialKind::Password(Password {
                    hash: hash.to_owned(),
                    totp: totp.map(|totp| Totp {
                        secret: totp.secret.clone(),
                        recovery: totp.recovery.iter().cloned().map(RecoveryHash).collect(),
                        enrolled_step: i64::try_from(totp.enrolled_step).unwrap_or(i64::MAX),
                    }),
                }),
            },
            status: None,
        };
        async move {
            let name = object.name_any();
            let current = if replacing.is_some() {
                api.get_opt(&name).await.map_err(StoreError::backend)?
            } else {
                None
            };
            if replacing != current.as_ref().map(version) {
                return Ok(SetPassword::Conflict);
            }
            let owner = user_owner(&api, &user.name)
                .await?
                .filter(|owner| owner.uid == user.subject)
                .ok_or_else(|| {
                    StoreError::Backend("the user changed while setting a password".to_owned())
                })?;
            object.metadata.owner_references = Some(vec![owner]);
            let Some(current) = current else {
                return match create_credential(&api, &object, dry_run).await? {
                    CreateOutcome::Created(made) => {
                        Ok(SetPassword::Saved(credential_version(&made)))
                    }
                    CreateOutcome::AlreadyExists => Ok(SetPassword::Conflict),
                };
            };
            object.metadata.uid = current.metadata.uid;
            object.metadata.resource_version = current.metadata.resource_version;
            match replace_if_unchanged(&api, &object)
                .await
                .map_err(StoreError::backend)?
            {
                ReplaceOutcome::Replaced(now) => Ok(SetPassword::Saved(credential_version(&now))),
                ReplaceOutcome::Conflict | ReplaceOutcome::NotFound => Ok(SetPassword::Conflict),
            }
        }
    }

    fn save_state(
        &self,
        stored: &StoredPassword,
        state: &PasswordState,
    ) -> impl Future<Output = Result<Saved, StoreError>> + Send {
        let api = self.api.clone();
        let name = stored.name.clone();
        // A merge patch with a resourceVersion is a compare-and-swap: the API server refuses it
        // with 409 if the object changed.
        let patch = read_at(&stored.version).map(|(generation, resource_version)| Save {
            metadata: Version {
                resource_version: resource_version.to_owned(),
            },
            status: Progress {
                observed_generation: generation,
                guesses: counts_to(&state.guesses),
                totp_last_step: &state.totp_last_step,
                recovery_used: &state.recovery_used,
            },
        });
        async move {
            let Some(patch) = patch else {
                return Ok(Saved::Conflict);
            };
            match api
                .patch_status(&name, &PatchParams::default(), &Patch::Merge(patch))
                .await
            {
                Ok(_) => Ok(Saved::Saved),
                Err(error) if matches!(status_code(&error), Some(404 | 409)) => Ok(Saved::Conflict),
                Err(error) => Err(StoreError::backend(error)),
            }
        }
    }

    /// Checks the password version and protects the same credentials as an unlink.
    fn remove_password(
        &self,
        user: &User,
        stored: &StoredPassword,
        working: &[&str],
    ) -> impl Future<Output = Result<PasswordRemoval, StoreError>> + Send {
        let api = self.api.clone();
        let (user, read) = (user.clone(), stored.version.clone());
        async move {
            let Some(target) = owned_password(&api, &user)
                .await?
                .filter(|object| version(object) == read)
            else {
                return Ok(PasswordRemoval::Conflict);
            };
            let passkeys = owned_passkeys(&api, &user).await?;
            let externals = owned_externals(&api, &user).await?;
            let keep: Vec<&Credential> = passkeys
                .iter()
                .chain(externals.iter())
                .filter(|object| {
                    object
                        .metadata
                        .name
                        .as_deref()
                        .is_some_and(|other| working.contains(&other))
                })
                .collect();
            if working.contains(&stored.name.as_str()) && keep.is_empty() {
                return Ok(PasswordRemoval::LastCredential);
            }
            if delete_keeping(&api, &target, &keep).await? {
                Ok(PasswordRemoval::Removed)
            } else {
                Ok(PasswordRemoval::Conflict)
            }
        }
    }
}

#[derive(Debug, serde::Serialize)]
struct Touch {
    status: LastUsed,
}

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct LastUsed {
    last_used_at: i64,
}

#[derive(Debug, serde::Serialize)]
struct Save<'a> {
    metadata: Version,
    status: Progress<'a>,
}

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Version {
    resource_version: String,
}

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Progress<'a> {
    observed_generation: i64,
    guesses: Guesses,
    totp_last_step: &'a Option<u64>,
    recovery_used: &'a Vec<usize>,
}
