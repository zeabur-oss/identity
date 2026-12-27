//! `/account`: where a signed-in user sees and changes their own passkeys and sessions.
//!
//! Signing in here creates an account session, stored as a `Grant` named `s-…` with client
//! [`ACCOUNT_CLIENT`]: one write, revoked like any grant (by the user, by an admin deleting it,
//! by a reset) and collected when it expires. The browser holds `<name>.<secret>` in an
//! `HttpOnly` cookie; only the secret's hash is stored. Every request reads the session and its
//! user again, and the session must name the user's current UID, so a deleted and recreated
//! user of the same name does not inherit it.
//!
//! Every change is one write to the user's own objects, which the stores find by the session's
//! user and UID, never by a name from the request. Changes need the session cookie, the
//! same-origin and JSON checks of the other endpoints (`crate::request`). Adding or
//! removing a passkey also needs a user-verified passkey assertion from the last
//! [`REAUTH_WINDOW`], made with one of the user's own passkeys and recorded on the session.
//! Removing a passkey revokes every session and grant that signed in or re-authenticated with
//! it, and the last working passkey cannot be removed (see `CredentialStore::remove`).
//!
//! Linking an upstream account starts here and finishes at the provider's callback (see
//! [`crate::upstream`]). The start needs the same fresh confirmation as adding a passkey.
//! Unlinking needs it too. It revokes every session and grant that signed in with the account,
//! and the user's last working credential cannot be unlinked (see `CredentialStore::unlink`).
//!
//! Adding a password needs the same fresh confirmation. Changing or removing it needs the current
//! password instead, checked as at sign-in. Replacing the authenticator or its recovery codes needs
//! the current password and a code, or a fresh confirmation (see [`crate::password`]). Each of
//! these revokes every other session and grant of the user.

use std::time::Duration;

use axum::Router;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{delete, get, patch, post, put};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use webauthn_rs::prelude::{
    DiscoverableAuthentication, Passkey, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Uuid,
};
use zeabur_identity_api::token_hash;
use zeabur_identity_core::account::{Method, Settings, allows};
use zeabur_identity_core::clock::UnixTime;
use zeabur_identity_core::crypto::{CryptoError, hex, random};
use zeabur_identity_core::protocol::ACCOUNT_PATH;
use zeabur_identity_oauth::Use;
use zeabur_identity_oauth::authorize::Authentication;
use zeabur_identity_oauth::standing::{self, Failure, SignIn as Recorded};
use zeabur_identity_store::{
    AccountEvent, Classification, CreateCredential, CreateGrant, CredentialStore, Directory, Grant,
    GrantStore, LinkedSummary, NewGrant, PasskeySummary, Removal, Rename, StoredPassword, Unlink,
    User, Verification, classify,
};
use zeabur_identity_ui::pages::{
    AccountView, ErrorReason, LinkedRow, PasskeyRow, PasswordView, ProviderButton, SessionRow,
    Storage, WorkingMethod, account_page, error_page, page_lang,
};

use crate::audit::Record;
use crate::device::Requester;
use crate::method::SignInMethod;
use crate::passkeys::{BackupFlags, backup_flags};
use crate::problem::{Problem, Step};
use crate::request::{Body, SameOrigin};
use crate::upstream::provider::{Descriptor, GITHUB_ISSUER, GOOGLE_ISSUER};
use crate::{
    Accepted, BAD_REQUEST, Backend, CEREMONY_COOKIE, CEREMONY_EXPIRED, CEREMONY_LIFETIME, Ceremony,
    PASSKEY_FAILED, Refused, SignIn, Verified, accepted, check_account, clean_label, clear_cookie,
    cookie, json, new_passkey, open, seal, set_cookie, set_cookie_with, touch, verify_assertion,
};

/// Cookie holding the account session, `<grant name>.<secret>` (`SameSite=Lax`, so a link to
/// `/account` from another site still shows the signed-in page; changes are refused unless
/// same-origin).
pub const SESSION_COOKIE: &str = "__Host-zeabur-identity-session";
pub use zeabur_identity_store::ACCOUNT_CLIENT;
/// How long an account session lasts. It is not extended.
pub const SESSION_LIFETIME: Duration = Duration::from_hours(1);
/// How recent a passkey confirmation must be to add or remove a passkey.
pub const REAUTH_WINDOW: Duration = Duration::from_mins(5);

const SIGN_IN_PURPOSE: &str = "zeabur-identity/account-sign-in/v1";
const REAUTH_PURPOSE: &str = "zeabur-identity/reauth/v1";
const REGISTRATION_PURPOSE: &str = "zeabur-identity/account-registration/v1";

pub(crate) const SIGNED_OUT: Problem = Problem::new(
    StatusCode::UNAUTHORIZED,
    "signed-out",
    "Your session ended. Sign in again.",
)
.detail(|m| m.signed_out_error);
const REAUTH_REQUIRED: Problem = Problem::new(
    StatusCode::FORBIDDEN,
    "reauth-required",
    "Confirm with a passkey first.",
)
.next(Step::Reauth);
const NOT_FOUND: Problem = Problem::new(
    StatusCode::NOT_FOUND,
    "not-found",
    "No such passkey or session.",
)
.detail(|m| m.passkey_gone_error)
.refresh();
const LAST_PASSKEY: Problem = Problem::new(
    StatusCode::CONFLICT,
    "last-passkey",
    "This is the only passkey you can still sign in with. Add another one first.",
)
.detail(|m| m.last_passkey_error)
.refresh();
const CONFLICT: Problem = Problem::new(
    StatusCode::CONFLICT,
    "conflict",
    "Your passkeys changed meanwhile. Reload and try again.",
)
.detail(|m| m.changed_error)
.refresh();
const PASSKEY_EXISTS: Problem = Problem::new(
    StatusCode::CONFLICT,
    "passkey-exists",
    "This passkey is already registered.",
)
.detail(|m| m.passkey_exists);
pub(crate) const LAST_CREDENTIAL: Problem = Problem::new(
    StatusCode::CONFLICT,
    "last-credential",
    "This is the only way you can still sign in. Set up another one first.",
)
.detail(|m| m.last_credential_error);

type Shared<B> = std::sync::Arc<SignIn<B>>;

/// `/.well-known/passkey-endpoints`, which caches may keep.
pub(crate) fn passkey_endpoints<B: Backend>() -> Router<Shared<B>> {
    Router::new().route(
        "/.well-known/passkey-endpoints",
        get(serve_passkey_endpoints::<B>),
    )
}

/// The account routes. `/` leads to the account page, which offers sign-in without a session.
/// A credential or session is a resource: `PATCH` changes it and `DELETE` removes it. The
/// `…/options` routes and `/account/reauth` stay `POST`, as they start or finish a ceremony.
pub(crate) fn routes<B: Backend>() -> Router<Shared<B>> {
    Router::new()
        .route("/", get(|| async { Redirect::to(ACCOUNT_PATH) }))
        .route(ACCOUNT_PATH, get(page::<B>))
        .route("/account/session/options", post(session_options::<B>))
        .route(
            "/account/session",
            post(session_create::<B>).delete(sign_out::<B>),
        )
        .route(
            "/account/session/password",
            post(crate::password::account_session::<B>),
        )
        .route("/account/reauth/options", post(reauth_options::<B>))
        .route("/account/reauth", post(reauth::<B>))
        .route("/account/passkeys/options", post(add_options::<B>))
        .route("/account/passkeys", post(add::<B>))
        .route(
            "/account/passkeys/{name}",
            patch(rename::<B>).delete(remove::<B>),
        )
        .route("/account/sessions", delete(revoke_others::<B>))
        .route("/account/sessions/{name}", delete(revoke::<B>))
        .route("/account/links/{name}", delete(unlink::<B>))
        .route(
            "/account/password",
            post(crate::password::add::<B>)
                .put(crate::password::change::<B>)
                .delete(crate::password::remove::<B>),
        )
        .route(
            "/account/password/options",
            post(crate::password::add_options::<B>),
        )
        .route(
            "/account/authenticator/options",
            post(crate::password::authenticator_options::<B>),
        )
        .route(
            "/account/authenticator",
            put(crate::password::replace_authenticator::<B>),
        )
        .route(
            "/account/recovery-codes",
            post(crate::password::regenerate::<B>),
        )
}

/// The account session cookie: `s-<64 hex>.<256-bit secret, base64url>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionToken {
    name: String,
    secret: String,
}

impl SessionToken {
    /// A new session.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError`] if randomness fails.
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self {
            name: format!("s-{}", hex(&random::<32>()?)),
            secret: URL_SAFE_NO_PAD.encode(random::<32>()?),
        })
    }

    /// Parses a cookie value. Anything malformed is `None`.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        let (name, secret) = value.split_once('.')?;
        let valid_name = name.len() == 66
            && name.starts_with("s-")
            && name
                .bytes()
                .skip(2)
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        let valid_secret =
            secret.len() == 43 && URL_SAFE_NO_PAD.decode(secret).is_ok_and(|s| s.len() == 32);
        (valid_name && valid_secret).then(|| Self {
            name: name.to_owned(),
            secret: secret.to_owned(),
        })
    }

    /// The `Grant` object name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The cookie value.
    #[must_use]
    pub fn encode(&self) -> String {
        format!("{}.{}", self.name, self.secret)
    }

    /// The stored form of the secret.
    #[must_use]
    pub fn hash(&self) -> String {
        token_hash(self.secret.as_bytes())
    }
}

/// A signed-in request.
pub(crate) struct Account {
    settings: Settings,
    pub(crate) user: User,
    pub(crate) session: Grant,
    pub(crate) token: SessionToken,
}

impl Account {
    /// Whether the session's last proof is `credential`, so it ends when that is removed.
    pub(crate) fn proved_with(&self, credential: &str) -> bool {
        self.session.verification().credential.as_deref() == Some(credential)
    }
}

/// The account session the request carries, if it is valid: current secret, not expired, an
/// account session, and its sign-in still holds. One that no longer holds ends here.
pub(crate) async fn current<B: Backend>(
    service: &SignIn<B>,
    headers: &HeaderMap,
    now: UnixTime,
) -> Result<Option<Account>, Problem> {
    let Some(token) = cookie(headers, SESSION_COOKIE).and_then(SessionToken::parse) else {
        return Ok(None);
    };
    let Some(session) = service
        .oauth
        .grants
        .get(&token.name)
        .await
        .map_err(Problem::internal)?
    else {
        return Ok(None);
    };
    let hash = token.hash();
    if session.spec.client != ACCOUNT_CLIENT
        || classify(&session, &hash, &hash, now) != Classification::Current
    {
        return Ok(None);
    }
    let (user, settings) = match standing::check(
        &service.oauth.directory,
        Recorded::Session(&session.spec),
        None,
    )
    .await
    {
        Ok(checked) => checked,
        Err(Failure::Storage(error)) => return Err(Problem::internal(error)),
        Err(Failure::Refused(_)) => {
            service
                .oauth
                .grants
                .revoke(&session.spec.name)
                .await
                .map_err(Problem::internal)?;
            return Ok(None);
        }
    };
    Ok(Some(Account {
        settings,
        user,
        session,
        token,
    }))
}

/// Whether the session's latest authentication verified the user within [`REAUTH_WINDOW`].
#[must_use]
pub fn is_fresh(session: &Grant, now: UnixTime) -> bool {
    let verification = session.verification();
    verification.user_verified
        && verification.at <= now
        && now < verification.at.saturating_add(REAUTH_WINDOW)
}

pub(crate) fn require_fresh(account: &Account, now: UnixTime) -> Result<(), Problem> {
    if is_fresh(&account.session, now) {
        Ok(())
    } else {
        Err(REAUTH_REQUIRED)
    }
}

/// What the audit log and the `Event` record about a change.
#[derive(Default)]
pub(crate) struct Audit<'a> {
    pub(crate) credential: Option<String>,
    pub(crate) aaguid: Option<String>,
    pub(crate) session: Option<String>,
    pub(crate) revoked: usize,
    pub(crate) requester: Option<&'a Requester>,
}

/// Records an `Event` on the user. Best effort: the change is done, so a failure is logged.
pub(crate) async fn record<B: Backend>(
    service: &SignIn<B>,
    user: &User,
    reason: &'static str,
    audit: &Audit<'_>,
    now: UnixTime,
) {
    let requester = audit.requester.cloned().unwrap_or_default();
    let mut note = format!("actor={}", user.name);
    let fields = [
        ("credential", audit.credential.clone()),
        ("aaguid", audit.aaguid.clone()),
        ("session", audit.session.clone()),
        (
            "revoked",
            (audit.revoked > 0).then(|| audit.revoked.to_string()),
        ),
        ("client_ip", requester.ip.map(|ip| ip.to_string())),
        (
            "user_agent",
            requester.user_agent.map(|ua| format!("{ua:?}")),
        ),
    ];
    for (key, value) in fields {
        if let Some(value) = value {
            note.extend([" ", key, "=", &value]);
        }
    }
    let event = AccountEvent {
        user: user.name.clone(),
        subject: user.subject.clone(),
        reason,
        at: now,
        note,
    };
    if let Err(error) = service.credentials.record(&event).await {
        tracing::warn!(reason = "event_failed", %error, "recording an account event failed");
    }
}

pub(crate) fn with_cookie(mut response: Response, token: &SessionToken) -> Response {
    set_cookie_with(
        &mut response,
        SESSION_COOKIE,
        &token.encode(),
        SESSION_LIFETIME.as_secs(),
        "Lax",
    );
    response
}

#[derive(Serialize, JsonSchema)]
#[schemars(rename = "AccountChanged")]
pub(crate) struct Done {
    /// The session viewing the page was signed out by this change.
    signed_out: bool,
    /// The change should have ended the user's other sessions, and some could not be ended.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    others_left: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    accepted: Option<Accepted>,
}

pub(crate) fn done(signed_out: bool, accepted: Option<Accepted>) -> Response {
    respond(&Done {
        signed_out,
        others_left: false,
        accepted,
    })
}

/// The reply to a password change or removal.
pub(crate) fn password_done(signed_out: bool, others_left: bool) -> Response {
    respond(&Done {
        signed_out,
        others_left,
        accepted: None,
    })
}

fn respond(done: &Done) -> Response {
    let mut response = json(StatusCode::OK, done);
    if done.signed_out {
        clear_cookie(&mut response, SESSION_COOKIE, "Lax");
    }
    response
}

#[derive(Deserialize, JsonSchema)]
#[schemars(rename = "PasskeyAssertionRequest")]
pub(crate) struct AssertionRequest {
    /// The assertion, in the webauthn-rs `PublicKeyCredential` form.
    #[schemars(with = "crate::WebAuthnJson")]
    credential: PublicKeyCredential,
}

#[derive(Deserialize, JsonSchema)]
#[schemars(rename = "AddPasskeyRequest")]
pub(crate) struct AddRequest {
    /// The new credential, in the webauthn-rs `RegisterPublicKeyCredential` form.
    #[schemars(with = "crate::WebAuthnJson")]
    credential: RegisterPublicKeyCredential,
    #[serde(default)]
    label: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[schemars(rename = "RenamePasskeyRequest")]
pub(crate) struct RenameRequest {
    label: String,
}

/// The body of `/.well-known/passkey-endpoints`.
#[derive(Serialize)]
struct PasskeyEndpoints {
    enroll: String,
    manage: String,
}

/// `GET /.well-known/passkey-endpoints` (W3C, "A Well-Known URL for Relying Party Passkey
/// Endpoints"): where a password manager sends people to add or manage passkeys. Served
/// directly, never redirected.
async fn serve_passkey_endpoints<B: Backend>(State(service): State<Shared<B>>) -> Response {
    let issuer = service.oauth.issuer.as_str().trim_end_matches('/');
    let body = PasskeyEndpoints {
        enroll: format!("{issuer}{ACCOUNT_PATH}#add"),
        manage: format!("{issuer}{ACCOUNT_PATH}"),
    };
    let mut response = (StatusCode::OK, axum::Json(body)).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

/// How a linked account's provider is shown: a provider with the account's issuer, which signs
/// the account in, or else GitHub, Google or the issuer's host. The user can unlink the account
/// either way.
fn shown_provider(account: &LinkedSummary, providers: &[Descriptor]) -> (String, &'static str) {
    match providers.iter().find(|p| p.issuer == account.issuer) {
        Some(descriptor) => (descriptor.label.clone(), descriptor.icon),
        None if account.issuer.as_str() == GITHUB_ISSUER => ("GitHub".to_owned(), "GithubLogo"),
        None if account.issuer.as_str() == GOOGLE_ISSUER => ("Google".to_owned(), "GoogleLogo"),
        None => (issuer_label(account.issuer.as_str()), "SignIn"),
    }
}

fn linked_rows<'a>(
    linked: &'a [LinkedSummary],
    shown: &'a [(String, &'static str)],
) -> Vec<LinkedRow<'a>> {
    linked
        .iter()
        .zip(shown)
        .map(|(account, (label, icon))| LinkedRow {
            name: &account.name,
            provider: ProviderButton {
                id: "",
                label,
                icon,
            },
            linked: account.created_at.map(UnixTime::as_secs),
        })
        .collect()
}

/// The host of an issuer, or the issuer itself if it has none.
fn issuer_label(issuer: &str) -> String {
    url::Url::parse(issuer)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_else(|| issuer.to_owned())
}

/// The user's live sessions, the current one first, then the newest; and the name of each app
/// they signed in to.
async fn live_sessions<B: Backend>(
    service: &SignIn<B>,
    user: &User,
    current: &str,
    now: UnixTime,
) -> Result<(Vec<Grant>, Vec<(String, String)>), Problem> {
    let mut sessions: Vec<Grant> = service
        .oauth
        .grants
        .list(user)
        .await
        .map_err(Problem::internal)?
        .into_iter()
        .filter(|grant| now < grant.spec.expires_at && now < grant.idle_expires_at)
        .collect();
    sessions.sort_by(|a, b| {
        let other = |g: &Grant| g.spec.name != current;
        other(a)
            .cmp(&other(b))
            .then(b.spec.auth_time.cmp(&a.spec.auth_time))
    });
    let mut apps: Vec<(String, String)> = Vec::new();
    for client in sessions.iter().map(|g| g.spec.client.as_str()) {
        if client == ACCOUNT_CLIENT || apps.iter().any(|(id, _)| id == client) {
            continue;
        }
        let name = service
            .oauth
            .directory
            .client_name(client)
            .unwrap_or_else(|| client.to_owned());
        apps.push((client.to_owned(), name));
    }
    Ok((sessions, apps))
}

/// Whether the settings let the signed-in user sign in with a password and a code.
const fn password_allowed(account: &Account, settings: Settings) -> bool {
    let method = Method::Password {
        second_factor: true,
    };
    allows(account.user.account_type, settings, method).is_ok()
}

fn working_methods<'a>(
    account: &Account,
    passkeys: &[(&'a PasskeySummary, Option<BackupFlags>)],
    linked: &'a [LinkedSummary],
    password: Option<&StoredPassword>,
    providers: &[Descriptor],
) -> Vec<WorkingMethod<'a>> {
    let allowed = |method| standing::check_method(&account.user, account.settings, method).is_ok();
    let mut working = Vec::new();
    for (passkey, flags) in passkeys {
        if let Some(flags) = flags
            && allowed(Method::Passkey {
                device_bound: !flags.eligible,
            })
        {
            working.push(WorkingMethod::Passkey(&passkey.name));
        }
    }
    for link in linked {
        if providers
            .iter()
            .any(|p| p.issuer == link.issuer && allowed(p.method))
        {
            working.push(WorkingMethod::Linked(&link.name));
        }
    }
    if let Some(password) = password
        && allowed(Method::Password {
            second_factor: password.totp.is_some(),
        })
    {
        working.push(WorkingMethod::Password);
    }
    working
}

pub(crate) fn working_names<'a>(
    account: &Account,
    passkeys: &'a [PasskeySummary],
    linked: &'a [LinkedSummary],
    password: Option<&'a StoredPassword>,
    providers: &[Descriptor],
) -> Vec<&'a str> {
    let keys: Vec<_> = passkeys.iter().map(|p| (p, passkey_flags(p))).collect();
    working_methods(account, &keys, linked, password, providers)
        .into_iter()
        .filter_map(|method| match method {
            WorkingMethod::Passkey(name) | WorkingMethod::Linked(name) => Some(name),
            WorkingMethod::Password => password.map(|p| p.name.as_str()),
        })
        .collect()
}

async fn page<B: Backend>(
    State(service): State<Shared<B>>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let lang = page_lang(query.as_deref(), &headers);
    let now = service.oauth.now();
    let loaded = async {
        let Some(account) = current(&service, &headers, now).await? else {
            return Ok::<_, Problem>(None);
        };
        let passkeys = service
            .credentials
            .passkeys(&account.user)
            .await
            .map_err(Problem::internal)?;
        let linked = service
            .credentials
            .linked_accounts(&account.user)
            .await
            .map_err(Problem::internal)?;
        let password = service
            .credentials
            .password(&account.user)
            .await
            .map_err(Problem::internal)?;
        let (sessions, apps) =
            live_sessions(&service, &account.user, &account.session.spec.name, now).await?;
        Ok(Some((account, passkeys, linked, password, sessions, apps)))
    }
    .await;
    match loaded {
        Ok(None) => account_page(lang, None),
        Ok(Some((account, passkeys, linked, password, sessions, apps))) => {
            let settings = account.settings;
            let this_device = account.session.verification().credential;
            let label = |name: &str| {
                passkeys
                    .iter()
                    .find(|p| p.name == name)
                    .and_then(|p| p.label.as_deref())
            };
            let keys: Vec<_> = passkeys.iter().map(|p| (p, passkey_flags(p))).collect();
            let rows: Vec<PasskeyRow<'_>> = keys
                .iter()
                .map(|&(p, flags)| passkey_row(p, flags, this_device.as_deref()))
                .collect();
            let session_rows: Vec<SessionRow<'_>> = sessions
                .iter()
                .map(|grant| SessionRow {
                    name: &grant.spec.name,
                    app: apps
                        .iter()
                        .find(|(id, _)| *id == grant.spec.client)
                        .map(|(_, name)| name.as_str()),
                    signed_in: grant.spec.auth_time.as_secs(),
                    credential: grant.spec.credential.as_deref().and_then(label),
                    current: grant.spec.name == account.session.spec.name,
                })
                .collect();
            let descriptors = service.providers.descriptors();
            let password = password.as_ref();
            let working = working_methods(&account, &keys, &linked, password, &descriptors);
            let shown: Vec<_> = linked
                .iter()
                .map(|account| shown_provider(account, &descriptors))
                .collect();
            let linked_rows = linked_rows(&linked, &shown);
            let unlinked: Vec<&Descriptor> = descriptors
                .iter()
                .filter(|d| !linked.iter().any(|account| account.issuer == d.issuer))
                .collect();
            let providers: Vec<ProviderButton<'_>> = unlinked
                .iter()
                .filter(|d| allows(account.user.account_type, settings, d.method).is_ok())
                .map(|d| d.button())
                .collect();
            account_page(
                lang,
                Some(AccountView {
                    username: &account.user.username,
                    working_methods: &working,
                    passkeys: &rows,
                    linked: &linked_rows,
                    providers: &providers,
                    providers_held_back: providers.len() < unlinked.len(),
                    password: password.map(|p| PasswordView {
                        authenticator: p.totp.is_some(),
                        ends_session: account.proved_with(&p.name),
                    }),
                    password_addable: password.is_none() && password_allowed(&account, settings),
                    passkey_confirms: !passkeys.is_empty() || is_fresh(&account.session, now),
                    sessions: &session_rows,
                }),
            )
        }
        Err(_) => error_page(lang, ErrorReason::ServerError, ""),
    }
}

fn passkey_flags(passkey: &PasskeySummary) -> Option<BackupFlags> {
    let key = serde_json::from_str::<Passkey>(&passkey.record).ok()?;
    Some(backup_flags(&key))
}

fn passkey_row<'a>(
    passkey: &'a PasskeySummary,
    flags: Option<BackupFlags>,
    this_device: Option<&str>,
) -> PasskeyRow<'a> {
    let storage = match flags {
        Some(BackupFlags { state: true, .. }) => Storage::Synced,
        Some(BackupFlags {
            eligible: false, ..
        }) => Storage::OneDevice,
        Some(BackupFlags { eligible: true, .. }) | None => Storage::Unknown,
    };
    PasskeyRow {
        name: &passkey.name,
        label: passkey.label.as_deref(),
        added: passkey.created_at.map(UnixTime::as_secs),
        last_used: passkey.last_used_at.map(UnixTime::as_secs),
        storage,
        this_device: this_device == Some(passkey.name.as_str()),
    }
}

/// Starts a discoverable assertion bound to `purpose` and, for re-authentication, the session.
fn assertion_options<B: Backend>(
    service: &SignIn<B>,
    purpose: &str,
    session: Option<String>,
    now: UnixTime,
) -> Result<Response, Problem> {
    let (options, state) = service
        .passkeys
        .begin_sign_in()
        .map_err(Problem::internal)?;
    let sealed =
        seal::<DiscoverableAuthentication, _, _, _>(&service.oauth, purpose, state, session, now)?;
    let mut response = json(StatusCode::OK, &options);
    set_cookie(
        &mut response,
        CEREMONY_COOKIE,
        &sealed,
        CEREMONY_LIFETIME.as_secs(),
    );
    Ok(response)
}

/// Verifies an assertion against a ceremony started for `purpose`, then spends the ceremony.
async fn finish_assertion<B: Backend>(
    service: &SignIn<B>,
    headers: &HeaderMap,
    purpose: &str,
    session: Option<&str>,
    credential: &PublicKeyCredential,
    now: UnixTime,
) -> Result<Verified, Refused> {
    let ceremony: Ceremony<DiscoverableAuthentication> =
        open(&service.oauth, headers, purpose, now)?;
    if ceremony.user.as_deref() != session {
        return Err(CEREMONY_EXPIRED.into());
    }
    let verified = verify_assertion(service, credential, ceremony.state).await?;
    if service
        .used_ceremonies
        .first_use(&ceremony.id, ceremony.expires_at, "", now)
        != Use::First
    {
        return Err(CEREMONY_EXPIRED.into());
    }
    Ok(verified)
}

async fn session_options<B: Backend>(
    State(service): State<Shared<B>>,
    origin: Result<SameOrigin, Problem>,
) -> Response {
    let result = origin.and_then(|SameOrigin| {
        assertion_options(&service, SIGN_IN_PURPOSE, None, service.oauth.now())
    });
    result.unwrap_or_else(IntoResponse::into_response)
}

#[derive(Serialize, JsonSchema)]
#[schemars(rename = "AccountSignedIn")]
pub(crate) struct SignedIn {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) accepted: Option<Accepted>,
}

/// Creates the account session grant for `authentication` and returns its token.
pub(crate) async fn start_session<B: Backend>(
    service: &SignIn<B>,
    authentication: &Authentication,
) -> Result<SessionToken, Problem> {
    let token = SessionToken::generate().map_err(Problem::internal)?;
    let expires_at = authentication.auth_time.saturating_add(SESSION_LIFETIME);
    let hash = token.hash();
    let grant = NewGrant {
        name: token.name.clone(),
        user: authentication.user.clone(),
        client: ACCOUNT_CLIENT.to_owned(),
        client_uid: None,
        grant_type: None,
        session_hash: hash.clone(),
        audience: service.oauth.issuer.as_str().to_owned(),
        scopes: Vec::new(),
        auth_time: authentication.auth_time,
        amr: authentication.amr.clone(),
        expires_at,
        initial_hash: hash,
        subject: Some(authentication.subject.clone()),
        credential: authentication.credential.clone(),
        credential_version: authentication.credential_version.clone(),
        user_verified: authentication.user_verified,
        device_bound: authentication.device_bound,
    };
    match service
        .oauth
        .grants
        .create(&grant, expires_at)
        .await
        .map_err(Problem::internal)?
    {
        CreateGrant::Created => Ok(token),
        CreateGrant::AlreadyExists => Err(Problem::internal("session name collision")),
        // Removed or changed since it was checked: this sign-in is already over.
        CreateGrant::CredentialChanged => Err(SIGNED_OUT),
    }
}

async fn session_create<B: Backend>(
    State(service): State<Shared<B>>,
    requester: Requester,
    headers: HeaderMap,
    request: Result<Body<SameOrigin, AssertionRequest>, Problem>,
) -> Response {
    let now = service.oauth.now();
    let mut user = None;
    let mut audit = Audit {
        requester: Some(&requester),
        ..Audit::default()
    };
    let result: Result<Response, Refused> = async {
        let Body(SameOrigin, request) = request?;
        let verified = finish_assertion(
            &service,
            &headers,
            SIGN_IN_PURPOSE,
            None,
            &request.credential,
            now,
        )
        .await?;
        audit.credential = Some(verified.credential.clone());
        let method = SignInMethod::Passkey {
            device_bound: verified.device_bound,
        };
        let authentication = method.authentication(
            &verified.user,
            verified.credential.clone(),
            verified.version.clone(),
            now,
        );
        let token = start_session(&service, &authentication).await?;
        audit.session = Some(token.name.clone());
        touch(&service, &verified, now).await;
        let signal = accepted(&service, &verified.user).await;
        user = Some(verified.user);
        let mut response = json(StatusCode::OK, &SignedIn { accepted: signal });
        clear_cookie(&mut response, CEREMONY_COOKIE, "Strict");
        Ok(with_cookie(response, &token))
    }
    .await;
    let record = Record::account("account.sign_in", user.as_ref(), &audit);
    record.log(result.as_ref().err().map(|r| r.problem.kind));
    result.unwrap_or_else(|refused| refused.respond(service.passkeys.rp_id()))
}

async fn sign_out<B: Backend>(
    State(service): State<Shared<B>>,
    requester: Requester,
    account: Result<Account, Problem>,
) -> Response {
    let mut user = None;
    let mut audit = Audit {
        requester: Some(&requester),
        ..Audit::default()
    };
    let result: Result<Response, Problem> = async {
        let account = account?;
        audit.session = Some(account.token.name.clone());
        service
            .oauth
            .grants
            .revoke(&account.token.name)
            .await
            .map_err(Problem::internal)?;
        user = Some(account.user);
        Ok(done(true, None))
    }
    .await;
    let record = Record::account("account.sign_out", user.as_ref(), &audit);
    record.log(result.as_ref().err().map(|p| p.kind));
    result.unwrap_or_else(IntoResponse::into_response)
}

async fn reauth_options<B: Backend>(
    State(service): State<Shared<B>>,
    account: Result<Account, Problem>,
) -> Response {
    let now = service.oauth.now();
    let result: Result<Response, Problem> = async {
        let account = account?;
        assertion_options(&service, REAUTH_PURPOSE, Some(account.token.name), now)
    }
    .await;
    result.unwrap_or_else(IntoResponse::into_response)
}

async fn reauth<B: Backend>(
    State(service): State<Shared<B>>,
    requester: Requester,
    headers: HeaderMap,
    request: Result<Body<Account, AssertionRequest>, Problem>,
) -> Response {
    let now = service.oauth.now();
    let mut user = None;
    let mut audit = Audit {
        requester: Some(&requester),
        ..Audit::default()
    };
    let result: Result<Response, Refused> = async {
        let Body(account, request) = request?;
        audit.session = Some(account.token.name.clone());
        let verified = finish_assertion(
            &service,
            &headers,
            REAUTH_PURPOSE,
            Some(&account.token.name),
            &request.credential,
            now,
        )
        .await?;
        audit.credential = Some(verified.credential.clone());
        // The assertion's user handle names the credential's owner; it must be this session's.
        if verified.user.name != account.user.name || verified.user.subject != account.user.subject
        {
            return Err(PASSKEY_FAILED.into());
        }
        let verification = Verification {
            at: now,
            credential: Some(verified.credential.clone()),
            credential_version: Some(verified.version.clone()),
            user_verified: true,
        };
        let recorded = service
            .oauth
            .grants
            .reauthenticate(&account.token.name, &account.token.hash(), &verification)
            .await
            .map_err(Problem::internal)?;
        if !recorded {
            return Err(SIGNED_OUT.into());
        }
        touch(&service, &verified, now).await;
        user = Some(account.user);
        let mut response = done(false, None);
        clear_cookie(&mut response, CEREMONY_COOKIE, "Strict");
        Ok(response)
    }
    .await;
    let record = Record::account("account.reauth", user.as_ref(), &audit);
    record.log(result.as_ref().err().map(|r| r.problem.kind));
    result.unwrap_or_else(|refused| refused.respond(service.passkeys.rp_id()))
}

async fn add_options<B: Backend>(
    State(service): State<Shared<B>>,
    account: Result<Account, Problem>,
) -> Response {
    let now = service.oauth.now();
    let result: Result<Response, Problem> = async {
        let account = account?;
        require_fresh(&account, now)?;
        let exclude = service
            .credentials
            .passkeys(&account.user)
            .await
            .map_err(Problem::internal)?
            .iter()
            .filter_map(|p| URL_SAFE_NO_PAD.decode(&p.credential_id).ok())
            .collect();
        let user = &account.user;
        let handle = Uuid::parse_str(&user.subject).map_err(Problem::internal)?;
        let display = user.display_name.as_deref().unwrap_or(&user.username);
        let (options, state) = service
            .passkeys
            .begin_registration(handle, &user.username, display, exclude)
            .map_err(Problem::internal)?;
        let sealed = seal::<PasskeyRegistration, _, _, _>(
            &service.oauth,
            REGISTRATION_PURPOSE,
            state,
            Some(account.token.name.clone()),
            now,
        )?;
        let mut response = json(StatusCode::OK, &options);
        set_cookie(
            &mut response,
            CEREMONY_COOKIE,
            &sealed,
            CEREMONY_LIFETIME.as_secs(),
        );
        Ok(response)
    }
    .await;
    result.unwrap_or_else(IntoResponse::into_response)
}

async fn add<B: Backend>(
    State(service): State<Shared<B>>,
    requester: Requester,
    headers: HeaderMap,
    request: Result<Body<Account, AddRequest>, Problem>,
) -> Response {
    let now = service.oauth.now();
    let mut user = None;
    let mut audit = Audit {
        requester: Some(&requester),
        ..Audit::default()
    };
    let result: Result<Response, Problem> = async {
        let Body(account, request) = request?;
        audit.session = Some(account.token.name.clone());
        require_fresh(&account, now)?;
        let ceremony: Ceremony<PasskeyRegistration> =
            open(&service.oauth, &headers, REGISTRATION_PURPOSE, now)?;
        if ceremony.user.as_deref() != Some(account.token.name.as_str()) {
            return Err(CEREMONY_EXPIRED);
        }
        let passkey = service
            .passkeys
            .finish_registration(&request.credential, &ceremony.state)
            .map_err(|error| {
                tracing::warn!(reason = PASSKEY_FAILED.kind, %error, "passkey registration verification failed");
                PASSKEY_FAILED
            })?;
        let device_bound = !backup_flags(&passkey).eligible;
        check_account(
            &service.oauth.directory,
            &account.user,
            Method::Passkey { device_bound },
        )
        .await?;
        if service
            .used_ceremonies
            .first_use(&ceremony.id, ceremony.expires_at, "", now)
            != Use::First
        {
            return Err(CEREMONY_EXPIRED);
        }
        let stored = new_passkey(
            &passkey,
            &account.user,
            &request.credential,
            request.label.as_deref(),
            now,
        )?;
        audit.credential = Some(stored.name.clone());
        audit.aaguid.clone_from(&stored.aaguid);
        match service
            .credentials
            .create(&stored, false)
            .await
            .map_err(Problem::internal)?
        {
            CreateCredential::Created => {}
            CreateCredential::AlreadyExists => return Err(PASSKEY_EXISTS),
        }
        record(&service, &account.user, "PasskeyAdded", &audit, now).await;
        let mut response = done(false, accepted(&service, &account.user).await);
        clear_cookie(&mut response, CEREMONY_COOKIE, "Strict");
        user = Some(account.user);
        Ok(response)
    }
    .await;
    let record = Record::account("account.passkey_added", user.as_ref(), &audit);
    record.log(result.as_ref().err().map(|p| p.kind));
    result.unwrap_or_else(IntoResponse::into_response)
}

async fn rename<B: Backend>(
    State(service): State<Shared<B>>,
    requester: Requester,
    Path(name): Path<String>,
    request: Result<Body<Account, RenameRequest>, Problem>,
) -> Response {
    let now = service.oauth.now();
    let mut user = None;
    let mut audit = Audit {
        requester: Some(&requester),
        ..Audit::default()
    };
    let result: Result<Response, Problem> = async {
        let Body(account, request) = request?;
        audit.session = Some(account.token.name.clone());
        let label = clean_label(Some(&request.label)).ok_or(BAD_REQUEST)?;
        let passkeys = service
            .credentials
            .passkeys(&account.user)
            .await
            .map_err(Problem::internal)?;
        let target = passkeys.iter().find(|p| p.name == name).ok_or(NOT_FOUND)?;
        audit.credential = Some(target.name.clone());
        audit.aaguid.clone_from(&target.aaguid);
        match service
            .credentials
            .rename(&account.user, &target.name, &label)
            .await
            .map_err(Problem::internal)?
        {
            Rename::Renamed => {}
            Rename::NotFound => return Err(NOT_FOUND),
        }
        record(&service, &account.user, "PasskeyRenamed", &audit, now).await;
        user = Some(account.user);
        Ok(done(false, None))
    }
    .await;
    let record = Record::account("account.passkey_renamed", user.as_ref(), &audit);
    record.log(result.as_ref().err().map(|p| p.kind));
    result.unwrap_or_else(IntoResponse::into_response)
}

/// The user's sessions and grants that signed in, or last re-authenticated, with `credential`.
/// Read before the credential is removed: after that, the store no longer shows them. They end
/// with the credential, so a failure here only leaves their objects behind, and is logged.
async fn signed_in_with<B: Backend>(
    service: &SignIn<B>,
    user: &User,
    credential: &str,
) -> Vec<Grant> {
    let mut grants = listed(service, user).await.unwrap_or_default();
    grants.retain(|grant| {
        let reauth = grant.reauth.as_ref().and_then(|r| r.credential.as_deref());
        grant.spec.credential.as_deref() == Some(credential) || reauth == Some(credential)
    });
    grants
}

/// The user's sessions and grants, or `None` if they cannot be read; that is logged.
pub(crate) async fn listed<B: Backend>(service: &SignIn<B>, user: &User) -> Option<Vec<Grant>> {
    let grants = service.oauth.grants.list(user).await;
    grants
        .inspect_err(|error| {
            tracing::warn!(reason = "session_list_failed", %error, "listing the sessions failed");
        })
        .ok()
}

/// Deletes `grants` and returns the names of those deleted. A failure is logged and does not stop
/// the others.
pub(crate) async fn end<B: Backend>(service: &SignIn<B>, grants: &[Grant]) -> Vec<String> {
    let mut ended = Vec::new();
    for name in grants.iter().map(|grant| &grant.spec.name) {
        match service.oauth.grants.revoke(name).await {
            Ok(()) => ended.push(name.clone()),
            Err(error) => {
                tracing::warn!(reason = "session_not_ended", %error, session = %name, "ending a session failed");
            }
        }
    }
    ended
}

/// Deletes the sessions `used` of a credential that was removed. Returns whether `account` was
/// signed out.
async fn end_with<B: Backend>(
    service: &SignIn<B>,
    account: &Account,
    credential: &str,
    used: &[Grant],
    audit: &mut Audit<'_>,
) -> bool {
    let ended = end(service, used).await;
    audit.revoked = ended.len();
    account.proved_with(credential) || ended.contains(&account.token.name)
}

async fn remove<B: Backend>(
    State(service): State<Shared<B>>,
    requester: Requester,
    Path(name): Path<String>,
    account: Result<Account, Problem>,
) -> Response {
    let now = service.oauth.now();
    let mut user = None;
    let mut audit = Audit {
        requester: Some(&requester),
        ..Audit::default()
    };
    let result: Result<Response, Problem> = async {
        let account = account?;
        audit.session = Some(account.token.name.clone());
        require_fresh(&account, now)?;
        let passkeys = service
            .credentials
            .passkeys(&account.user)
            .await
            .map_err(Problem::internal)?;
        let target = passkeys.iter().find(|p| p.name == name).ok_or(NOT_FOUND)?;
        audit.credential = Some(target.name.clone());
        audit.aaguid.clone_from(&target.aaguid);
        let sessions = signed_in_with(&service, &account.user, &target.name).await;
        let working = working_names(&account, &passkeys, &[], None, &[]);
        match service
            .credentials
            .remove(&account.user, &target.name, &working)
            .await
            .map_err(Problem::internal)?
        {
            Removal::Removed => {}
            Removal::LastPasskey => return Err(LAST_PASSKEY),
            Removal::NotFound => return Err(NOT_FOUND),
            Removal::Conflict => return Err(CONFLICT),
        }
        let signed_out = end_with(&service, &account, &target.name, &sessions, &mut audit).await;
        record(&service, &account.user, "PasskeyRemoved", &audit, now).await;
        let signal = accepted(&service, &account.user).await;
        user = Some(account.user);
        Ok(done(signed_out, signal))
    }
    .await;
    let record = Record::account("account.passkey_removed", user.as_ref(), &audit);
    record.log(result.as_ref().err().map(|p| p.kind));
    result.unwrap_or_else(IntoResponse::into_response)
}

async fn unlink<B: Backend>(
    State(service): State<Shared<B>>,
    requester: Requester,
    Path(name): Path<String>,
    account: Result<Account, Problem>,
) -> Response {
    let now = service.oauth.now();
    let mut user = None;
    let mut audit = Audit {
        requester: Some(&requester),
        ..Audit::default()
    };
    let result: Result<Response, Problem> = async {
        let account = account?;
        audit.session = Some(account.token.name.clone());
        require_fresh(&account, now)?;
        let linked = service
            .credentials
            .linked_accounts(&account.user)
            .await
            .map_err(Problem::internal)?;
        let target = linked.iter().find(|l| l.name == name).ok_or(NOT_FOUND)?;
        audit.credential = Some(target.name.clone());
        let sessions = signed_in_with(&service, &account.user, &target.name).await;
        let passkeys = service
            .credentials
            .passkeys(&account.user)
            .await
            .map_err(Problem::internal)?;
        let password = service
            .credentials
            .password(&account.user)
            .await
            .map_err(Problem::internal)?;
        let working = working_names(
            &account,
            &passkeys,
            &linked,
            password.as_ref(),
            &service.providers.descriptors(),
        );
        match service
            .credentials
            .unlink(&account.user, &target.name, &working)
            .await
            .map_err(Problem::internal)?
        {
            Unlink::Unlinked => {}
            Unlink::LastCredential => return Err(LAST_CREDENTIAL),
            Unlink::NotFound => return Err(NOT_FOUND),
            Unlink::Conflict => return Err(CONFLICT),
        }
        let signed_out = end_with(&service, &account, &target.name, &sessions, &mut audit).await;
        record(&service, &account.user, "AccountUnlinked", &audit, now).await;
        user = Some(account.user);
        Ok(done(signed_out, None))
    }
    .await;
    let record = Record::account("account.upstream_unlinked", user.as_ref(), &audit);
    record.log(result.as_ref().err().map(|p| p.kind));
    result.unwrap_or_else(IntoResponse::into_response)
}

async fn revoke<B: Backend>(
    State(service): State<Shared<B>>,
    requester: Requester,
    Path(name): Path<String>,
    account: Result<Account, Problem>,
) -> Response {
    let now = service.oauth.now();
    let mut user = None;
    let mut audit = Audit {
        requester: Some(&requester),
        ..Audit::default()
    };
    let result: Result<Response, Problem> = async {
        let account = account?;
        let target = service
            .oauth
            .grants
            .get_for_user(&account.user, &name)
            .await
            .map_err(Problem::internal)?
            .ok_or(NOT_FOUND)?;
        audit.session = Some(target.spec.name.clone());
        audit.credential.clone_from(&target.spec.credential);
        service
            .oauth
            .grants
            .revoke(&target.spec.name)
            .await
            .map_err(Problem::internal)?;
        audit.revoked = 1;
        record(&service, &account.user, "SessionRevoked", &audit, now).await;
        let signed_out = target.spec.name == account.token.name;
        user = Some(account.user);
        Ok(done(signed_out, None))
    }
    .await;
    let record = Record::account("account.session_revoked", user.as_ref(), &audit);
    record.log(result.as_ref().err().map(|p| p.kind));
    result.unwrap_or_else(IntoResponse::into_response)
}

/// Ends every session and grant of `user` but the session `current`, and counts them in `audit`.
/// Returns whether some are left.
pub(crate) async fn end_others<B: Backend>(
    service: &SignIn<B>,
    user: &User,
    current: &str,
    audit: &mut Audit<'_>,
) -> bool {
    let Some(mut others) = listed(service, user).await else {
        return true;
    };
    others.retain(|grant| grant.spec.name != current);
    let ended = end(service, &others).await.len();
    audit.revoked += ended;
    ended < others.len()
}

async fn revoke_others<B: Backend>(
    State(service): State<Shared<B>>,
    requester: Requester,
    account: Result<Account, Problem>,
) -> Response {
    let now = service.oauth.now();
    let mut user = None;
    let mut audit = Audit {
        requester: Some(&requester),
        ..Audit::default()
    };
    let result: Result<Response, Problem> = async {
        let account = account?;
        if end_others(&service, &account.user, &account.token.name, &mut audit).await {
            return Err(Problem::internal("some sessions could not be ended"));
        }
        record(&service, &account.user, "SessionRevoked", &audit, now).await;
        user = Some(account.user);
        Ok(done(false, None))
    }
    .await;
    let record = Record::account("account.sessions_revoked", user.as_ref(), &audit);
    record.log(result.as_ref().err().map(|p| p.kind));
    result.unwrap_or_else(IntoResponse::into_response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_tokens_round_trip_and_reject_refresh_tokens() {
        let token = SessionToken::generate().unwrap();
        assert_eq!(SessionToken::parse(&token.encode()), Some(token.clone()));
        assert!(token.name().starts_with("s-") && token.name().len() == 66);
        let refresh = token.encode().replacen("s-", "g-", 1);
        assert_eq!(SessionToken::parse(&refresh), None);
        assert_eq!(SessionToken::parse(token.name()), None);
    }
}
