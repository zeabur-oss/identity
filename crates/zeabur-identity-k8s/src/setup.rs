//! The one-time setup token in a Secret, and the cluster admin's side of issuing it.
//!
//! The cluster admin runs `zeabur-identityctl setup-link` with their own kubeconfig. It creates the
//! `User` as an admin account (`accountType: Admin`). With `--reset` the `User` must exist, and the
//! command also removes the user's pending links, credentials and sessions. It writes the Secret
//! `zeabur-identity-setup` holding only the SHA-256 of a fresh 256-bit token. Zeabur Identity's
//! service account can only `get` and `delete` that Secret, so it can redeem a token but never
//! create one.
//!
//! The Secret and each invitation carry an owner reference with the UID of their `User`. A token
//! enrols only a `User` with that UID ([`SetupToken::is_for`]). A token left over from a deleted
//! `User` does not enrol a new `User` with the same name.
//!
//! Redeeming is a delete with `uid` and `resourceVersion` preconditions. Exactly one of any number
//! of concurrent redemptions succeeds. Issuing a new link (which replaces the Secret) invalidates
//! every earlier one. Redeeming a link first deletes the user's other links. The token travels in
//! the URL fragment, which browsers do not send to servers or proxies.
//!
//! A user who already has credentials gets a setup link or an invitation only with
//! `--reset`, which also deletes the user's credentials and grants. Otherwise the link's holder
//! could add a passkey to an account that someone else controls. A credential owned by an earlier
//! `User` of the same name does not count.
//!
//! A link stays valid for at most [`MAX_VALID_FOR`]. A link sent through chat or email can leak.
//!
//! Each issued link is recorded as an `Event` on the `User`, and Zeabur Identity records each
//! redemption the same way. The `Event` of a link is written before the link is stored. If the
//! `Event` fails, no link is stored.
//!
//! Reset deletes the user's setup Secret and invitations first, then credentials, then grants. Each
//! invitation, credential and grant is deleted by UID. Objects owned by a different User UID
//! and objects created after their kind was listed stay. A setup Secret of another user stays.
//! A retry repeats all three steps. No link is issued until every deletion succeeds.
//! An enrolment already in progress can still store a credential after the list.
//! `kubectl get zbcred -l identity.zeabur.com/user=<name>` shows such a credential. The reset
//! revokes refresh tokens on a security event, as [RFC 9700 §4.14.2] permits.
//!
//! [RFC 9700 §4.14.2]: https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14.2

use std::collections::BTreeMap;
use std::future::Future;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use k8s_openapi::ByteString;
use k8s_openapi::api::core::v1::Secret;
use kube::api::{Api, ListParams, ObjectMeta, PostParams};
use kube::{Client, Resource, ResourceExt as _};
use thiserror::Error;
use zeabur_identity_api::credential::Credential;
use zeabur_identity_api::grant::Grant;
use zeabur_identity_api::invitation::Invitation;
use zeabur_identity_api::user::{AccountType, User, UserSpec};
use zeabur_identity_api::{EXPIRES_AT_ANNOTATION, USER_LABEL, token_hash};
use zeabur_identity_core::clock::UnixTime;
use zeabur_identity_core::config::BaseUrl;
use zeabur_identity_core::crypto::random;
use zeabur_identity_core::protocol::SETUP_PATH;
use zeabur_identity_store::{
    AccountEvent, Consume, CredentialStore as _, SetupStore, SetupToken, StoreError,
    invitation_name, retry_on_conflict,
};

use super::MANAGED_BY;
use super::credentials::KubeCredentialStore;
use super::objects::{DeleteOutcome, delete_if_unchanged, delete_same, list_all};
use super::users::{owned_by_another, user_owner_uid, username_conflict};

/// Name of the setup Secret.
pub const SETUP_SECRET: &str = "zeabur-identity-setup";
/// Its `type`.
pub const SECRET_TYPE: &str = "identity.zeabur.com/setup";

/// The longest a setup link or an invitation stays valid.
pub const MAX_VALID_FOR: Duration = Duration::from_hours(7 * 24);

const USER_KEY: &str = "user";
const HASH_KEY: &str = "token-hash";

/// Reads and consumes the setup token and, when enabled, invitations.
#[derive(Clone)]
pub struct KubeSetupStore {
    api: Api<Secret>,
    invitations: Option<Api<Invitation>>,
}

impl std::fmt::Debug for KubeSetupStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KubeSetupStore")
    }
}

impl KubeSetupStore {
    /// Uses the given (namespaced) API.
    #[must_use]
    pub const fn new(api: Api<Secret>) -> Self {
        Self {
            api,
            invitations: None,
        }
    }

    /// Also redeems invitations from the given (namespaced) API.
    #[must_use]
    pub fn with_invitations(mut self, invitations: Api<Invitation>) -> Self {
        self.invitations = Some(invitations);
        self
    }
}

fn data(secret: &Secret, key: &str) -> Option<String> {
    let bytes = secret.data.as_ref()?.get(key)?;
    String::from_utf8(bytes.0.clone()).ok()
}

async fn load_setup(api: &Api<Secret>) -> Result<Option<SetupToken>, StoreError> {
    let Some(secret) = api
        .get_opt(SETUP_SECRET)
        .await
        .map_err(StoreError::backend)?
    else {
        return Ok(None);
    };
    if secret.type_.as_deref() != Some(SECRET_TYPE) {
        return Err(StoreError::Backend(format!(
            "Secret {SETUP_SECRET} has the wrong type"
        )));
    }
    let expires_at = secret
        .annotations()
        .get(EXPIRES_AT_ANNOTATION)
        .and_then(|v| v.parse::<u64>().ok())
        .map(UnixTime::from_secs);
    let (Some(user), Some(token_hash), Some(expires_at), Some(uid), Some(rv)) = (
        data(&secret, USER_KEY),
        data(&secret, HASH_KEY),
        expires_at,
        secret.uid(),
        secret.resource_version(),
    ) else {
        return Err(StoreError::Backend(format!(
            "Secret {SETUP_SECRET} is malformed"
        )));
    };
    Ok(Some(SetupToken {
        user,
        user_subject: user_owner_uid(&secret.metadata).map(str::to_owned),
        token_hash,
        expires_at,
        version: format!("{SETUP_SECRET}/{uid}/{rv}"),
    }))
}

async fn load_invitation(
    api: &Api<Invitation>,
    name: &str,
) -> Result<Option<SetupToken>, StoreError> {
    let Some(invitation) = api.get_opt(name).await.map_err(StoreError::backend)? else {
        return Ok(None);
    };
    let (Some(uid), Some(rv)) = (invitation.uid(), invitation.resource_version()) else {
        return Ok(None);
    };
    Ok(Some(SetupToken {
        user: invitation.spec.user.clone(),
        user_subject: user_owner_uid(&invitation.metadata).map(str::to_owned),
        token_hash: invitation.spec.token_hash.clone(),
        expires_at: UnixTime::from_secs(u64::try_from(invitation.spec.expires_at).unwrap_or(0)),
        version: format!("{INVITATION_VERSION}{name}/{uid}/{rv}"),
    }))
}

/// Prefix of an invitation token's version.
const INVITATION_VERSION: &str = "invitation:";

impl SetupStore for KubeSetupStore {
    fn load(
        &self,
        presented: &str,
    ) -> impl Future<Output = Result<Option<SetupToken>, StoreError>> + Send {
        let api = self.api.clone();
        let invitations = self.invitations.clone();
        let invitation = invitation_name(presented).map(str::to_owned);
        async move {
            match (invitation, invitations) {
                (Some(name), Some(invitations)) => load_invitation(&invitations, &name).await,
                // Invitations are disabled: such a token refers to nothing.
                (Some(_), None) => Ok(None),
                (None, _) => load_setup(&api).await,
            }
        }
    }

    fn consume(
        &self,
        token: &SetupToken,
    ) -> impl Future<Output = Result<Consume, StoreError>> + Send {
        let api = self.api.clone();
        let invitations = self.invitations.clone();
        let token = token.clone();
        async move {
            let version = &token.version;
            let malformed = || StoreError::Backend("malformed enrolment token version".to_owned());
            let (name, rest) = version.split_once('/').ok_or_else(malformed)?;
            let (uid, rv) = rest.split_once('/').ok_or_else(malformed)?;
            // The delete is the single-use gate: with uid and resourceVersion preconditions,
            // exactly one concurrent redemption succeeds, and a regenerated token is never
            // consumed by a redemption that read the old one.
            let own = name.strip_prefix(INVITATION_VERSION);
            let others = other_links(&api, invitations.as_ref(), &token, own).await?;
            // Read after the others. A reset deletes this link before it issues a new one, so if
            // this link is still stored, no link issued by a later reset is among the others.
            let stored = match (own, &invitations) {
                (Some(name), Some(invitations)) => load_invitation(invitations, name).await?,
                _ => load_setup(&api).await?,
            };
            if stored.is_none_or(|stored| stored.version != token.version) {
                return Ok(Consume::AlreadyUsed);
            }
            others.delete(&api, invitations.as_ref()).await?;
            let outcome = match own {
                Some(invitation) => {
                    let api = invitations.ok_or_else(malformed)?;
                    delete_if_unchanged(&api, invitation, uid, rv).await
                }
                None if name == SETUP_SECRET => {
                    delete_if_unchanged(&api, SETUP_SECRET, uid, rv).await
                }
                None => return Err(malformed()),
            };
            match outcome.map_err(StoreError::backend)? {
                DeleteOutcome::Deleted => Ok(Consume::Consumed),
                DeleteOutcome::Changed | DeleteOutcome::NotFound => Ok(Consume::AlreadyUsed),
            }
        }
    }
}

/// The links of one user other than the one being redeemed.
struct OtherLinks {
    setup: Option<Secret>,
    invitations: Vec<Invitation>,
}

/// Reads the links of the user of `token` other than `token` itself, which is the invitation
/// `own` or else the setup Secret.
async fn other_links(
    secrets: &Api<Secret>,
    invitations: Option<&Api<Invitation>>,
    token: &SetupToken,
    own: Option<&str>,
) -> Result<OtherLinks, StoreError> {
    let mut others = OtherLinks {
        setup: None,
        invitations: Vec::new(),
    };
    if own.is_some() {
        let secret = secrets.get_opt(SETUP_SECRET).await;
        others.setup = secret.map_err(StoreError::backend)?.filter(|secret| {
            let owner = user_owner_uid(&secret.metadata);
            owner.is_some() && owner == token.user_subject.as_deref()
        });
    }
    if let Some(invitations) = invitations {
        let of_user = ListParams::default().fields(&format!("spec.user={}", token.user));
        let links = list_all(invitations, of_user).await;
        others.invitations = links.map_err(StoreError::backend)?;
        others.invitations.retain(|link| {
            link.metadata.name.as_deref() != own
                && !owned_by_another(
                    &link.metadata,
                    token.user_subject.as_deref().unwrap_or_default(),
                )
        });
    }
    Ok(others)
}

impl OtherLinks {
    /// Deletes the links as they were read. A setup Secret that changed since then holds a newer
    /// link, which stays.
    ///
    /// This comes before the redeemed link is consumed. Thus of two links redeemed at the same
    /// time, at most one is consumed, and a failure here leaves the link in use for another try.
    async fn delete(
        self,
        secrets: &Api<Secret>,
        invitations: Option<&Api<Invitation>>,
    ) -> Result<(), StoreError> {
        if let Some(secret) = self.setup {
            let uid = secret.uid().unwrap_or_default();
            let version = secret.resource_version().unwrap_or_default();
            delete_if_unchanged(secrets, SETUP_SECRET, &uid, &version)
                .await
                .map_err(StoreError::backend)?;
        }
        if let Some(api) = invitations {
            for link in &self.invitations {
                delete_same(api, link).await.map_err(StoreError::backend)?;
            }
        }
        Ok(())
    }
}

/// Why a setup link or an invitation could not be issued.
#[derive(Debug, Error)]
pub enum LinkError {
    /// The Kubernetes API failed (often: the kubeconfig lacks the rights).
    #[error("Kubernetes API request failed: {0}")]
    Kubernetes(#[from] kube::Error),
    /// The setup Secret changed at every attempt to delete it.
    #[error("unable to end the earlier setup link: {0}")]
    Store(#[from] StoreError),
    /// Another `User` already has the requested username.
    #[error(
        "User {user} already has the username {username}. Use --username {user} for that person's link or choose another username."
    )]
    UsernameTaken {
        /// The requested username.
        username: String,
        /// The name of the existing `User` object.
        user: String,
    },
    /// The user can already sign in; a link would let its holder add another passkey.
    #[error(
        "user {user} can already sign in (passkeys and linked accounts: {count}); pass --reset to remove them, their sessions, and pending invitations"
    )]
    HasCredentials {
        /// User object name.
        user: String,
        /// How many credentials exist.
        count: usize,
    },
    /// A disabled user cannot redeem the new link.
    #[error(
        "user {user} is disabled, so nothing was reset. Check the account before enabling it and trying again."
    )]
    Disabled {
        /// User object name.
        user: String,
    },
    /// A reset of a user who does not exist.
    #[error(
        "no user has the name {user}, so nothing was reset; check the name, or run the command without --reset to create the user (setup-link creates an administrator)"
    )]
    NoSuchUser {
        /// User object name.
        user: String,
    },
    /// The requested lifetime is longer than [`MAX_VALID_FOR`].
    #[error(
        "a link stays valid for at most {} days; pass a shorter --valid-for",
        MAX_VALID_FOR.as_secs() / 86_400
    )]
    TooLong,
    /// Randomness failed.
    #[error("unable to generate the token")]
    Crypto,
    /// The `Event` on the `User` failed, so the link was not stored.
    #[error("unable to record the link as an Event on the user, so no link was made: {0}")]
    Event(StoreError),
}

/// The CRD requires the username as the object name, so concurrent creates compete for one name.
/// With an older CRD, the directory refuses a conflicting account when it reads the user.
pub(crate) async fn create_user(users: &Api<User>, user: &User) -> Result<User, LinkError> {
    let username = &user.spec.username;
    if let Some(owner) = username_conflict(users, username, None).await? {
        return Err(LinkError::UsernameTaken {
            username: username.clone(),
            user: owner,
        });
    }
    Ok(users.create(&PostParams::default(), user).await?)
}

/// Refuses a lifetime longer than [`MAX_VALID_FOR`].
pub(crate) fn check_valid_for(valid_for: Duration) -> Result<(), LinkError> {
    if valid_for > MAX_VALID_FOR {
        return Err(LinkError::TooLong);
    }
    Ok(())
}

/// Records a link as an `Event` on `user`. Call it before the link is stored, so that no link
/// exists without its `Event`.
pub(crate) async fn record_issued(
    client: &Client,
    namespace: &str,
    user: &User,
    reason: &'static str,
    note: String,
    now: UnixTime,
) -> Result<(), LinkError> {
    let store = KubeCredentialStore::new(Api::namespaced(client.clone(), namespace));
    let event = AccountEvent {
        user: user.name_any(),
        subject: user.uid().unwrap_or_default(),
        reason,
        at: now,
        note,
    };
    store.record(&event).await.map_err(LinkError::Event)
}

/// The `Event` note for an issued link.
pub(crate) fn issued_note(link: Option<&str>, expires_at: UnixTime, reset: bool) -> String {
    let invitation = link.map_or_else(String::new, |name| format!("invitation={name} "));
    let reset = if reset { " reset=true" } else { "" };
    format!("{invitation}expires_at={}{reset}", expires_at.as_secs())
}

/// Deletes the setup Secret if it belongs to the `User` with UID `subject`. A Secret that changed
/// since it was read can hold a new link of another user, so its owner is read again.
async fn delete_setup_secret(
    client: &Client,
    namespace: &str,
    subject: &str,
) -> Result<(), LinkError> {
    let secrets: Api<Secret> = Api::namespaced(client.clone(), namespace);
    retry_on_conflict(async || {
        let Some(secret) = secrets.get_opt(SETUP_SECRET).await? else {
            return Ok(Some(()));
        };
        if user_owner_uid(&secret.metadata) != Some(subject) {
            return Ok(Some(()));
        }
        let uid = secret.metadata.uid.as_deref().unwrap_or_default();
        let version = secret.metadata.resource_version.as_deref();
        match delete_if_unchanged(&secrets, SETUP_SECRET, uid, version.unwrap_or_default()).await? {
            DeleteOutcome::Deleted | DeleteOutcome::NotFound => Ok(Some(())),
            DeleteOutcome::Changed => Ok(None),
        }
    })
    .await
}

async fn objects_of<K>(
    api: &Api<K>,
    selector: &ListParams,
    subject: &str,
) -> Result<Vec<K>, LinkError>
where
    K: Resource + Clone + serde::de::DeserializeOwned + std::fmt::Debug,
{
    let mut objects = list_all(api, selector.clone()).await?;
    objects.retain(|object| !owned_by_another(object.meta(), subject));
    Ok(objects)
}

/// Refuses a link for `user` if the user can already sign in, unless `reset` is true. With
/// `reset`, deletes the user's setup Secret and invitations, then credentials, then grants.
pub(crate) async fn prepare_enrolment(
    client: &Client,
    namespace: &str,
    user: &User,
    reset: bool,
) -> Result<(), LinkError> {
    let username = user.name_any();
    let subject = user.uid().unwrap_or_default();
    let selector = ListParams::default().labels(&format!("{USER_LABEL}={username}"));
    let credentials: Api<Credential> = Api::namespaced(client.clone(), namespace);
    if !reset {
        let count = objects_of(&credentials, &selector, &subject).await?.len();
        return if count == 0 {
            Ok(())
        } else {
            Err(LinkError::HasCredentials {
                user: username,
                count,
            })
        };
    }
    if user.spec.disabled {
        return Err(LinkError::Disabled { user: username });
    }
    // Pending links first: each could enrol a passkey into the recovered account.
    delete_setup_secret(client, namespace, &subject).await?;
    let invitations: Api<Invitation> = Api::namespaced(client.clone(), namespace);
    for invitation in objects_of(&invitations, &selector, &subject).await? {
        delete_same(&invitations, &invitation).await?;
    }
    for credential in objects_of(&credentials, &selector, &subject).await? {
        delete_same(&credentials, &credential).await?;
    }
    // End the user's refresh-token families too: whoever held the old passkeys is out.
    let grants: Api<Grant> = Api::namespaced(client.clone(), namespace);
    for grant in objects_of(&grants, &selector, &subject).await? {
        delete_same(&grants, &grant).await?;
    }
    Ok(())
}

/// A freshly issued setup link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupLink {
    /// `https://<issuer>/setup#token=<token>`. The token is in the fragment, so it never reaches
    /// server or proxy logs.
    pub url: String,
    /// When the link stops working.
    pub expires_at: UnixTime,
}

/// Issues a setup link for `username` using the caller's (cluster admin's) credentials.
///
/// # Errors
///
/// [`LinkError::UsernameTaken`] if a new user's username belongs to another `User`.
/// [`LinkError`] if `valid_for` is longer than [`MAX_VALID_FOR`], the API calls fail, or the user
/// already has passkeys or linked accounts and `reset` is false, or does not exist and `reset` is
/// true. Records a `SetupLinkIssued` `Event` on the `User`.
pub async fn issue_setup_link(
    client: Client,
    namespace: &str,
    issuer: &BaseUrl,
    username: &str,
    valid_for: Duration,
    reset: bool,
    now: UnixTime,
) -> Result<SetupLink, LinkError> {
    let token = URL_SAFE_NO_PAD.encode(random::<32>().map_err(|_crypto| LinkError::Crypto)?);
    let expires_at = store_setup_token(
        client,
        namespace,
        username,
        &token_hash(token.as_bytes()),
        valid_for,
        reset,
        now,
    )
    .await?;
    Ok(SetupLink {
        url: format!("{}#token={token}", issuer.join(SETUP_PATH)),
        expires_at,
    })
}

/// Stores a setup token that the caller made, as [`issue_setup_link`] does.
///
/// `token_hash` is `sha256:<hex>`. A Helm chart makes the token and shows the link in its notes,
/// and this stores only the hash. Returns when the token expires.
///
/// # Errors
///
/// As [`issue_setup_link`].
pub async fn store_setup_token(
    client: Client,
    namespace: &str,
    username: &str,
    token_hash: &str,
    valid_for: Duration,
    reset: bool,
    now: UnixTime,
) -> Result<UnixTime, LinkError> {
    check_valid_for(valid_for)?;
    let pp = PostParams::default();
    let users: Api<User> = Api::namespaced(client.clone(), namespace);
    let user = if let Some(user) = users.get_opt(username).await? {
        user
    } else if reset {
        return Err(LinkError::NoSuchUser {
            user: username.to_owned(),
        });
    } else {
        let user = User::new(
            username,
            UserSpec {
                username: username.to_owned(),
                display_name: None,
                groups: Vec::new(),
                disabled: false,
                account_type: AccountType::Admin,
            },
        );
        create_user(&users, &user).await?
    };

    prepare_enrolment(&client, namespace, &user, reset).await?;

    let expires_at = now.saturating_add(valid_for);
    let secrets: Api<Secret> = Api::namespaced(client.clone(), namespace);
    let mut secret = Secret {
        metadata: ObjectMeta {
            name: Some(SETUP_SECRET.to_owned()),
            owner_references: user.owner_ref(&()).map(|owner| vec![owner]),
            labels: Some(BTreeMap::from([(
                MANAGED_BY.0.to_owned(),
                MANAGED_BY.1.to_owned(),
            )])),
            annotations: Some(BTreeMap::from([(
                EXPIRES_AT_ANNOTATION.to_owned(),
                expires_at.as_secs().to_string(),
            )])),
            ..ObjectMeta::default()
        },
        type_: Some(SECRET_TYPE.to_owned()),
        data: Some(BTreeMap::from([
            (
                USER_KEY.to_owned(),
                ByteString(username.as_bytes().to_vec()),
            ),
            (
                HASH_KEY.to_owned(),
                ByteString(token_hash.as_bytes().to_vec()),
            ),
        ])),
        ..Secret::default()
    };
    let note = issued_note(None, expires_at, reset);
    record_issued(&client, namespace, &user, "SetupLinkIssued", note, now).await?;
    // Replacing the Secret changes its UID or resourceVersion, which invalidates any earlier link.
    match secrets.get_opt(SETUP_SECRET).await? {
        Some(current) => {
            secret.metadata.resource_version = current.resource_version();
            secrets.replace(SETUP_SECRET, &pp, &secret).await?;
        }
        None => {
            secrets.create(&pp, &secret).await?;
        }
    }
    Ok(expires_at)
}
