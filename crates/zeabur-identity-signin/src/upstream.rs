//! Signing in with an upstream identity provider (GitHub, an OpenID provider such as Google), and
//! linking such an account to a user with an enrolment link or from the account page.
//!
//! | Route | Purpose |
//! |---|---|
//! | `POST /upstream/{provider}/start` | JSON: begin sign-in, or linking with `token` |
//! | `POST /account/links/start` | JSON: begin linking to the signed-in user |
//! | `GET /upstream/{provider}/callback` | the provider's redirect: finish |
//!
//! An account signs in as a user only if it was linked to that user: by redeeming an invitation or
//! setup link with it, by the user on the account page, or by an admin creating the `Credential`.
//! Nothing is created on first sign-in.
//!
//! Linking from the account page gives control of the user to whoever controls the upstream
//! account. It has the same gate as adding a passkey:
//!
//! 1. The start needs the account session, and a user-verified passkey confirmation from the last
//!    [`REAUTH_WINDOW`](crate::account::REAUTH_WINDOW). When `admin-sign-in` is
//!    `device-bound-passkey`, only a device-bound passkey confirms an admin account.
//! 2. The pending request names the session, the user and the user's UID. The callback finishes
//!    only if the browser still sends that session. RFC 6749 §10.12 asks for this binding of
//!    `state` to "the user-agent's authenticated state".
//! 3. An account linked to anyone already, this user included, is refused. An admin account that
//!    the settings keep from upstream sign-in is refused at the start and again at the callback.
//! 4. The link names the user's UID, as an enrolment link does. A link left over from a removed
//!    person does not sign in as a new person with the same username ([Object Names and IDs]). The
//!    change is logged and recorded as an `AccountLinked` event on the user.
//!
//! An upstream sign-in carries no `amr` value: RFC 8176 defines none for federation. The one
//! exception is a provider that the operator marks `mfa: Enforced` (see
//! [`Provider::enforcing_mfa`]). Its sign-ins carry `amr = ["mfa"]` ([RFC 8176] §2). The value
//! rests on the operator's statement alone. The token endpoint reads it back to decide again
//! whether an admin account may use the sign-in (`zeabur_identity_core::account::allows`). Under
//! `admin-sign-in: two-factor`, an admin account signs in and links accounts only through such a
//! provider. Under `passkey` and `device-bound-passkey`, it does neither through any provider.
//!
//! The pending request (`state`, `nonce`, PKCE verifier, the provider's issuer and purpose) is
//! sealed into a `__Host-` cookie with `SameSite=Lax`. `state` is compared in constant time and
//! accepted once (RFC 6749 §10.12, RFC 9700 §2.1). The callback answers with HTML. Errors never
//! echo the provider's text.
//!
//! The callback checks the `iss` parameter of the authorization response ([RFC 9207] §2.4) against
//! the issuer recorded at the start, before it sends the code anywhere. A response without `iss` is
//! accepted, as §2.4 allows. Such a provider gets no protection from this check.
//!
//! [Object Names and IDs]: https://kubernetes.io/docs/concepts/overview/working-with-objects/names/
//! [RFC 8176]: https://www.rfc-editor.org/rfc/rfc8176.html#section-2
//! [RFC 9207]: https://www.rfc-editor.org/rfc/rfc9207.html#section-2.4

pub mod http;
pub mod provider;

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use zeabur_identity_api::upstream::{Issuer, ProviderId};
use zeabur_identity_core::clock::UnixTime;
use zeabur_identity_core::crypto::{ct_eq, hex, random, sha256};
use zeabur_identity_core::protocol::{
    ACCOUNT_PATH, UPSTREAM_CALLBACK_ROUTE, UPSTREAM_START_ROUTE, upstream_callback_path,
};
use zeabur_identity_oauth::endpoints::{flow_id, open_flow};
use zeabur_identity_oauth::{OneTimeIds, Use};
use zeabur_identity_store::{
    Consume, CreateCredential, CredentialStore, Directory, NewExternal, SetupStore, User,
    external_credential_name,
};
use zeabur_identity_ui::i18n::Lang;
use zeabur_identity_ui::pages::{ErrorReason, accept_language, error_page, notice_page};

use self::http::HttpClient;
use self::provider::{Authorization, Exchange, Provider, UpstreamError};
use crate::account::{Account, Audit, current, record, require_fresh};
use crate::audit::Record;
use crate::device::Requester;
use crate::method::finish;
use crate::problem::Problem;
use crate::request::{Body, SameOrigin};
use crate::{
    Backend, NO_REQUEST, SignIn, check_account, clear_cookie, cookie, json, redeemed,
    valid_setup_token,
};

/// Cookie prefix for sealed upstream requests. The suffix is the provider state.
pub const UPSTREAM_COOKIE: &str = "__Host-zeabur-identity-upstream";
const PURPOSE: &str = "zeabur-identity/upstream/v1";
/// How long the user may spend at the provider.
const LIFETIME: Duration = Duration::from_mins(10);

const UNKNOWN_PROVIDER: Problem = Problem::new(
    StatusCode::NOT_FOUND,
    "unknown-provider",
    "This sign-in provider isn't enabled.",
);
const PROVIDER_UNAVAILABLE: Problem = Problem::new(
    StatusCode::BAD_GATEWAY,
    "provider-unavailable",
    "This sign-in provider is unavailable. Try again later.",
);

/// Upstream sign-in state shared by the handlers.
pub struct Upstream<B: Backend, H> {
    /// Passkey sign-in (its authorization server, credentials and enrolment tokens).
    pub sign_in: Arc<SignIn<B>>,
    /// Outgoing HTTPS.
    pub http: H,
    /// `state` values already returned by a provider.
    pub used_states: OneTimeIds,
}

impl<B: Backend, H> std::fmt::Debug for Upstream<B, H> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Upstream")
            .field("providers", &self.sign_in.providers)
            .finish_non_exhaustive()
    }
}

impl<B: Backend, H> Upstream<B, H> {
    /// The provider with this [`Provider::id`] now.
    fn provider(&self, id: &str) -> Option<Arc<Provider>> {
        self.sign_in.providers.get(id)
    }
}

type Shared<B, H> = Arc<Upstream<B, H>>;

impl<B: Backend, H: HttpClient> crate::request::State for Shared<B, H> {
    type Backend = B;

    fn sign_in(&self) -> &SignIn<B> {
        &self.sign_in
    }
}

/// The upstream routes.
pub fn router<B: Backend, H: HttpClient>(service: Shared<B, H>) -> Router {
    Router::new()
        .route(UPSTREAM_START_ROUTE, post(start::<B, H>))
        .route(UPSTREAM_CALLBACK_ROUTE, get(callback::<B, H>))
        .route("/account/links/start", post(account_start::<B, H>))
        .layer(crate::request::no_store())
        .layer(axum::middleware::from_fn(crate::problem::localize))
        .with_state(service)
}

/// Sealed into [`UPSTREAM_COOKIE`]. A cookie without one of the required fields does not
/// open, so the callback refuses it as `invalid_pending`.
#[derive(Debug, Serialize, Deserialize)]
struct Pending {
    id: String,
    provider: ProviderId,
    /// The provider's issuer when the request started.
    issuer: Issuer,
    state: String,
    nonce: String,
    verifier: String,
    target: Target,
    expires_at: UnixTime,
}

#[derive(Debug, Serialize, Deserialize)]
enum Target {
    SignIn(String),
    Link(String),
    Account(Bound),
}

/// The account session and user that a link from the account page is for.
#[derive(Debug, Serialize, Deserialize)]
struct Bound {
    /// The `Grant` name of the session.
    session: String,
    user: String,
    /// The user's UID.
    subject: String,
}

impl Bound {
    fn matches(&self, account: &Account) -> bool {
        account.token.name() == self.session
            && account.user.name == self.user
            && account.user.subject == self.subject
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(rename = "UpstreamStartRequest")]
pub(crate) struct StartRequest {
    #[serde(default)]
    token: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(rename = "UpstreamStarted")]
pub(crate) struct StartResponse {
    redirect_to: String,
}

fn redirect_uri(issuer: &zeabur_identity_core::config::BaseUrl, provider: &ProviderId) -> String {
    issuer.join(&upstream_callback_path(provider.as_str()))
}

fn random_text<const N: usize>() -> Result<String, Problem> {
    Ok(URL_SAFE_NO_PAD.encode(random::<N>().map_err(Problem::internal)?))
}

async fn start<B: Backend, H: HttpClient>(
    State(service): State<Shared<B, H>>,
    Path(provider): Path<String>,
    headers: HeaderMap,
    request: Result<Body<SameOrigin, StartRequest>, Problem>,
) -> Response {
    // Only a configured provider's ID is logged, never another path segment.
    let configured = service.provider(&provider);
    let normalized_provider = configured.as_ref().map(|p| p.id().as_str());
    let result: Result<Response, Problem> = async {
        let sign_in = &service.sign_in;
        let provider = service.provider(&provider).ok_or(UNKNOWN_PROVIDER)?;
        let Body(SameOrigin, request) = request?;
        let now = sign_in.oauth.now();
        let target = if let Some(token) = request.token {
            // Linking: check the link and the account type now, so they fail before the user
            // leaves.
            let (_, user) =
                valid_setup_token(&sign_in.setup, &sign_in.oauth.directory, &token, now).await?;
            let method = provider.sign_in_method().policy();
            check_account(&sign_in.oauth.directory, &user, method).await?;
            Target::Link(token)
        } else {
            let flow = crate::request_flow(&headers)?;
            open_flow(&sign_in.oauth, flow).ok_or(NO_REQUEST)?;
            Target::SignIn(flow_id(flow))
        };
        begin(&service, &provider, &headers, target, now).await
    }
    .await;
    let record = Record {
        event: "auth.upstream_start",
        messages: ["upstream request started", "upstream request failed"],
        method: Some("upstream"),
        provider: normalized_provider,
        ..Record::default()
    };
    record.log(result.as_ref().err().map(|p| p.kind));
    result.unwrap_or_else(IntoResponse::into_response)
}

/// Seals a new pending request into [`UPSTREAM_COOKIE`] and answers with the provider's
/// authorization URL.
async fn begin<B: Backend, H: HttpClient>(
    service: &Upstream<B, H>,
    provider: &Provider,
    headers: &HeaderMap,
    target: Target,
    now: UnixTime,
) -> Result<Response, Problem> {
    let sign_in = &service.sign_in;
    let pending = Pending {
        id: hex(&random::<16>().map_err(Problem::internal)?),
        provider: provider.id().clone(),
        issuer: provider.issuer().clone(),
        state: random_text::<32>()?,
        nonce: random_text::<32>()?,
        verifier: random_text::<32>()?,
        target,
        expires_at: now.saturating_add(LIFETIME),
    };
    let challenge = URL_SAFE_NO_PAD.encode(sha256(pending.verifier.as_bytes()));
    let request = Authorization {
        redirect_uri: &redirect_uri(&sign_in.oauth.issuer, provider.id()),
        state: &pending.state,
        nonce: &pending.nonce,
        challenge: &challenge,
    };
    let url = provider
        .authorize_url(&service.http, now, request)
        .await
        .map_err(|error| {
            tracing::warn!(reason = "provider_unavailable", %error, "upstream provider unavailable");
            PROVIDER_UNAVAILABLE
        })?;
    let sealed = serde_json::to_vec(&pending)
        .map_err(Problem::internal)
        .and_then(|json| {
            sign_in
                .oauth
                .sealer
                .seal(PURPOSE, &json)
                .map_err(Problem::internal)
        })?;
    let mut response = json(StatusCode::OK, &StartResponse { redirect_to: url });
    let binding = match &pending.target {
        Target::SignIn(id) => id,
        Target::Link(token) => token,
        Target::Account(bound) => &bound.session,
    };
    let name = crate::prompt_cookie(UPSTREAM_COOKIE, PURPOSE, Some(binding), &pending.state);
    crate::set_prompt(&mut response, headers, &name, &sealed, LIFETIME, "Lax");
    Ok(response)
}

#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(rename = "LinkStartRequest")]
pub(crate) struct AccountStartRequest {
    provider: String,
}

/// `POST /account/links/start`: begins linking an upstream account to the signed-in user.
async fn account_start<B: Backend, H: HttpClient>(
    State(service): State<Shared<B, H>>,
    headers: HeaderMap,
    requester: Requester,
    request: Result<Body<Account, AccountStartRequest>, Problem>,
) -> Response {
    let sign_in = &service.sign_in;
    let now = sign_in.oauth.now();
    let mut user = None;
    let mut audit = Audit {
        requester: Some(&requester),
        ..Audit::default()
    };
    let result: Result<Response, Problem> = async {
        let Body(account, request) = request?;
        audit.session = Some(account.token.name().to_owned());
        user = Some(account.user.clone());
        let provider = service
            .provider(&request.provider)
            .ok_or(UNKNOWN_PROVIDER)?;
        require_fresh(&account, now)?;
        let method = provider.sign_in_method().policy();
        check_account(&sign_in.oauth.directory, &account.user, method).await?;
        let bound = Bound {
            session: account.token.name().to_owned(),
            user: account.user.name.clone(),
            subject: account.user.subject.clone(),
        };
        begin(&service, &provider, &headers, Target::Account(bound), now).await
    }
    .await;
    let record = Record::account("account.upstream_link_started", user.as_ref(), &audit);
    record.log(result.as_ref().err().map(|p| p.kind));
    result.unwrap_or_else(IntoResponse::into_response)
}

/// Links the verified upstream account to the account session's user, then returns to the
/// account page.
async fn finish_account_link<B: Backend>(
    sign_in: &SignIn<B>,
    account: &Account,
    provider: &Provider,
    external: NewExternal,
    already_linked: bool,
    requester: &Requester,
    now: UnixTime,
) -> Result<Response, Failure> {
    if already_linked {
        return Err((
            "account_already_linked",
            ErrorReason::AccountAlreadyLinked,
            None,
        ));
    }
    refuse_admin(&sign_in.oauth.directory, &account.user, provider).await?;
    match sign_in.credentials.link(&external, false).await {
        Ok(CreateCredential::Created) => {}
        Ok(CreateCredential::AlreadyExists) => {
            return Err((
                "account_already_linked",
                ErrorReason::AccountAlreadyLinked,
                None,
            ));
        }
        Err(error) => {
            tracing::error!(reason = "credential_link_failed", %error, "linking the account failed");
            return Err(("credential_link_failed", ErrorReason::ServerError, None));
        }
    }
    let audit = Audit {
        credential: Some(external.name()),
        session: Some(account.token.name().to_owned()),
        requester: Some(requester),
        ..Audit::default()
    };
    record(sign_in, &account.user, "AccountLinked", &audit, now).await;
    let account_url = sign_in.oauth.issuer.join(ACCOUNT_PATH);
    let mut response = StatusCode::SEE_OTHER.into_response();
    if let Ok(value) = HeaderValue::try_from(format!("{account_url}#notice=linked")) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    Ok(response)
}

/// Why a callback failed: the audit `reason`, what the page says, and a note for the details.
type Failure = (&'static str, ErrorReason, Option<String>);

/// Refuses an admin account when the settings do not let admins sign in through `provider`.
async fn refuse_admin<D: Directory>(
    directory: &D,
    user: &User,
    provider: &Provider,
) -> Result<(), Failure> {
    check_account(directory, user, provider.sign_in_method().policy())
        .await
        .map_err(|problem| match problem.kind {
            "admin-needs-passkey" | "admin-needs-two-factor" | "device-passkey-needed" => {
                ("admin_needs_passkey", ErrorReason::AdminNeedsPasskey, None)
            }
            _ => ("account_check_failed", ErrorReason::ServerError, None),
        })
}

/// Checks the `iss` parameters of the authorization response against `expected`.
///
/// [RFC 9207] §2.4: the client compares `iss` with the issuer the request was sent to by simple
/// string comparison, and if it does not match, "MUST reject the authorization response and MUST
/// NOT proceed with the authorization grant". [RFC 6749] §3.1: a response parameter "MUST NOT be
/// included more than once", so two `iss` values are refused too. No `iss` passes (§2.4 MAY).
///
/// [RFC 9207]: https://www.rfc-editor.org/rfc/rfc9207.html#section-2.4
/// [RFC 6749]: https://www.rfc-editor.org/rfc/rfc6749.html#section-3.1
fn issuer_matches<'a>(mut iss: impl Iterator<Item = &'a str>, expected: &Issuer) -> bool {
    match (iss.next(), iss.next()) {
        (None, _) => true,
        (Some(value), None) => value == expected.as_str(),
        (Some(_), Some(_)) => false,
    }
}

/// A provider answer that did not verify, or a client secret that could not be read. An ID token
/// outside its validity window usually means this server's clock is off. HTTP errors are not shown:
/// they can carry the provider's text.
fn verification_failure(error: &UpstreamError) -> Failure {
    let reason = "provider_verification_failed";
    match error {
        UpstreamError::IdToken("expired" | "issued in the future") => {
            (reason, ErrorReason::ClockSkew, Some(error.to_string()))
        }
        UpstreamError::IdToken(_) | UpstreamError::Protocol(_) | UpstreamError::Discovery(_) => {
            (reason, ErrorReason::ProviderFailed, Some(error.to_string()))
        }
        UpstreamError::Http(_) => (reason, ErrorReason::ProviderFailed, None),
        // The page does not name the Secret or its keys; the server log does.
        UpstreamError::Secret(note) => {
            tracing::error!(reason = "provider_unavailable", %note, "upstream client secret unavailable");
            ("provider_unavailable", ErrorReason::ProviderFailed, None)
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "the callback's checks run in protocol order; splitting them would hide the order"
)]
async fn callback<B: Backend, H: HttpClient>(
    State(service): State<Shared<B, H>>,
    Path(provider): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    requester: Requester,
) -> Response {
    let lang = Lang::negotiate(None, accept_language(&headers));
    let m = lang.messages();
    let sign_in = &service.sign_in;
    let oauth = &sign_in.oauth;
    let now = oauth.now();
    // Only a configured provider's ID is logged, never another path segment.
    let configured = service.provider(&provider);
    let normalized_provider = configured.as_ref().map(|p| p.id().as_str());
    let mut event = "auth.upstream_callback";
    let mut completed = None;
    let mut identity = None;
    let mut link_user = None;
    // Keep the protocol checks in order, but emit only after the complete operation has a result.
    // The error carries a controlled reason and the existing localized browser response.
    let result: Result<Response, Failure> = async {
        let params: Vec<(String, String)> =
            form_urlencoded::parse(query.unwrap_or_default().as_bytes())
                .into_owned()
                .collect();
        let param = |name: &str| {
            let mut values = params.iter().filter(|(k, _)| k == name);
            let (_, value) = values.next()?;
            values.next().is_none().then_some(value.as_str())
        };
        let state = param("state").ok_or(("invalid_pending", ErrorReason::StateMismatch, None))?;
        let name = crate::find_prompt(&headers, UPSTREAM_COOKIE, |id| id == state)
            .ok_or(("invalid_pending", ErrorReason::StateMismatch, None))?
            .to_owned();
        let pending: Option<Pending> = cookie(&headers, &name)
            .and_then(|sealed| oauth.sealer.open(PURPOSE, sealed))
            .and_then(|json| serde_json::from_slice(&json).ok());
        let pending = pending
            .filter(|p| p.expires_at > now && p.provider.as_str() == provider)
            .ok_or(("invalid_pending", ErrorReason::StateMismatch, None))?;
        event = match &pending.target {
            Target::Account(_) => "account.upstream_linked",
            Target::Link(_) => "auth.account_link",
            Target::SignIn(_) => "auth.sign_in",
        };
        let provider = service
            .provider(pending.provider.as_str())
            .ok_or(("provider_unavailable", ErrorReason::ProviderFailed, None))?;
        // The provider now has another issuer: the code is not sent to it.
        if *provider.issuer() != pending.issuer {
            return Err(("provider_changed", ErrorReason::ProviderFailed, None));
        }
        if !ct_eq(state.as_bytes(), pending.state.as_bytes()) {
            return Err(("invalid_state", ErrorReason::StateMismatch, None));
        }
        let code = param("code").filter(|code| !code.is_empty() && !params.iter().any(|(key, _)| key == "error"))
            .ok_or(("provider_denied", ErrorReason::ProviderDenied, None))?;
        let iss = params
            .iter()
            .filter(|(k, _)| k == "iss")
            .map(|(_, v)| v.as_str());
        if !issuer_matches(iss, &pending.issuer) {
            return Err(("issuer_mismatch", ErrorReason::ProviderFailed, None));
        }
        if service.used_states.first_use(&pending.id, pending.expires_at, "", now) != Use::First {
            return Err(("invalid_state", ErrorReason::StateMismatch, None));
        }
        completed = Some(name);
        // Linking from the account page: the session that started must still be signed in.
        let account = match &pending.target {
            Target::Account(bound) => {
                let account = current(sign_in, &headers, now)
                    .await
                    .map_err(|_problem| ("session_lookup_failed", ErrorReason::ServerError, None))?
                    .filter(|account| bound.matches(account))
                    .ok_or(("session_mismatch", ErrorReason::AccountSessionEnded, None))?;
                identity = Some(account.user.clone());
                Some(account)
            }
            Target::Link(_) | Target::SignIn(_) => None,
        };
        let exchange = Exchange {
            code,
            verifier: &pending.verifier,
            redirect_uri: &redirect_uri(&oauth.issuer, provider.id()),
            nonce: &pending.nonce,
        };
        let id = provider
            .identify(&service.http, exchange, now)
            .await
            .map_err(|error| {
                tracing::warn!(reason = "provider_verification_failed", %error, "upstream provider verification failed");
                verification_failure(&error)
            })?;
        let name = external_credential_name(&id);
        let linked = sign_in
            .credentials
            .linked_account(&name)
            .await
            .map_err(|error| {
                tracing::error!(
                    reason = "credential_lookup_failed",
                    %error,
                    "credential lookup failed"
                );
                ("credential_lookup_failed", ErrorReason::ServerError, None)
            })?;
        if let Some(account) = account {
            let external = NewExternal {
                id,
                user: account.user.name.clone(),
                user_subject: account.user.subject.clone(),
            };
            return finish_account_link(sign_in, &account, &provider, external, linked.is_some(), &requester, now)
                .await;
        }
        let Target::Link(token) = pending.target else {
            let Target::SignIn(id) = pending.target else { return Err(("session_mismatch", ErrorReason::AccountSessionEnded, None)); };
            let linked = linked.ok_or(("account_unlinked", ErrorReason::AccountNotLinked, None))?;
            identity = oauth
                .directory
                .user(&linked.user)
                .await
                .map_err(|error| {
                    tracing::warn!(reason = "user_lookup_failed", %error, "upstream user lookup failed");
                    ("user_lookup_failed", ErrorReason::ServerError, None)
                })?;
            let user = identity
                .as_ref()
                .ok_or(("user_unavailable", ErrorReason::UserUnavailable, None))?;
            // A link left over from a deleted User must not sign in as a new User with that name.
            if !linked.signs_in_as(user) {
                return Err(("account_unlinked", ErrorReason::AccountNotLinked, None));
            }
            if user.disabled {
                return Err(("user_unavailable", ErrorReason::UserUnavailable, None));
            }
            refuse_admin(&oauth.directory, user, &provider).await?;
            let flow = crate::selected_flow(&headers, &id).ok_or(("missing_flow", ErrorReason::RequestExpired, None))?;
            let authentication = provider.sign_in_method().authentication(user, name.clone(), linked.version, now);
            let location = finish(oauth, flow, authentication).await
                .ok_or(("authorization_failed", ErrorReason::RequestExpired, None))?;
            let mut response = StatusCode::SEE_OTHER.into_response();
            if let Ok(value) = HeaderValue::try_from(location) {
                response.headers_mut().insert(header::LOCATION, value);
            }
            sign_in
                .passwords
                .remember(&mut response, &headers, &user.subject);
            crate::clear_flow(&mut response, flow);
            return Ok(response);
        };
        // Linking with an enrolment link: same single-use gate as enrolling a passkey.
        if linked.is_some() {
            return Err(("account_already_linked", ErrorReason::AccountAlreadyLinked, None));
        }
        let (stored, user) = valid_setup_token(&sign_in.setup, &oauth.directory, &token, now)
            .await
            .map_err(|_problem| ("invalid_setup", ErrorReason::SetupLinkInvalid, None))?;
        link_user = Some(stored.user.clone());
        refuse_admin(&oauth.directory, &user, &provider).await?;
        let external = NewExternal {
            id,
            user: stored.user.clone(),
            user_subject: user.subject.clone(),
        };
        let link = async |dry_run| {
            match sign_in.credentials.link(&external, dry_run).await {
                Ok(CreateCredential::Created) => Ok::<_, Failure>(()),
                Ok(CreateCredential::AlreadyExists) => Err(("account_already_linked", ErrorReason::AccountAlreadyLinked, None)),
                Err(error) => {
                    tracing::error!(reason = "credential_link_failed", %error, "linking the account failed");
                    Err(("credential_link_failed", ErrorReason::ServerError, None))
                }
            }
        };
        link(true).await?;
        match sign_in.setup.consume(&stored).await {
            Ok(Consume::Consumed) => {}
            Ok(Consume::AlreadyUsed) => {
                return Err(("setup_already_used", ErrorReason::SetupLinkInvalid, None));
            }
            Err(error) => {
                tracing::error!(
                    reason = "setup_consume_failed",
                    %error,
                    "consuming the enrolment token failed"
                );
                return Err(("setup_consume_failed", ErrorReason::ServerError, None));
            }
        }
        link(false).await?;
        let audit = Audit {
            credential: Some(name),
            requester: Some(&requester),
            ..Audit::default()
        };
        record(sign_in, &user, redeemed(&token), &audit, now).await;
        let apps = oauth.directory.apps();
        let response = notice_page(
            lang,
            m.upstream_linked_title,
            m.upstream_linked_body,
            &crate::pages::links(&apps),
        );
            Ok(response)
    }
    .await;
    let user = identity
        .as_ref()
        .map(|u| u.name.as_str())
        .or(link_user.as_deref());
    let subject = identity.as_ref().map(|u| u.subject.as_str());
    let record = Record {
        event,
        messages: ["upstream operation completed", "upstream operation failed"],
        method: Some("upstream"),
        provider: normalized_provider,
        user,
        subject,
        ..Record::default()
    };
    record.log(result.as_ref().err().map(|(reason, ..)| *reason));
    let mut response = match result {
        Ok(response) => response,
        Err((reason, kind, note)) => {
            let provider = normalized_provider.unwrap_or("unknown");
            let mut detail = format!("{reason} ({provider})");
            if let Some(note) = note {
                detail = format!("{detail}: {note}");
            }
            error_page(lang, kind, &detail)
        }
    };
    if let Some(name) = completed {
        clear_cookie(&mut response, &name, "Lax");
    }
    response
}
