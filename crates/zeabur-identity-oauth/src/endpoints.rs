//! HTTP handlers: `/authorize`, `/token`, `/par`, `/revoke` (and `/userinfo`, see
//! [`crate::userinfo`]).
//!
//! Storage writes per event: none for `/authorize`, `/par` and failed token requests; one
//! `Grant` create per code redemption; one compare-and-swap per refresh; one delete per
//! revocation or detected reuse. Storage errors become `server_error`, never a token. Every
//! token, PAR, revocation and error response carries `Cache-Control: no-store`
//! (RFC 6749 §5.1), and error descriptions are fixed strings that never echo input.
//!
//! # Account types
//!
//! Only admin accounts carry [`ADMIN_GROUP`](zeabur_identity_api::ADMIN_GROUP).
//! [`standing::check`] checks the sign-in method against the current account rule
//! when a sign-in completes and whenever the client requests tokens.
//!
//! Token and refresh lifetimes come from [`Lifetimes::for_account`](crate::Lifetimes::for_account)
//! with the user's current type and the current settings. A family always ends
//! [`Lifetimes::refresh_absolute`](crate::Lifetimes::refresh_absolute) after `auth_time`.
//!
//! The token response adds `refresh_expires_in`: the seconds until the refresh token dies if it is
//! not used. Keycloak returns the same field. Zeabur OSS uses it to end an idle browser session at
//! the same limit.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::{Deserialize, Serialize};
use zeabur_identity_api::client::{Algorithm, GrantType as ClientGrant};
use zeabur_identity_core::account::Settings;
use zeabur_identity_core::clock::{Clock, UnixTime};
use zeabur_identity_store::{
    Classification, Client, CreateGrant, Directory, GrantStore, NewGrant, Rotation, User, classify,
};
use zeabur_identity_ui::i18n::Lang;
use zeabur_identity_ui::pages::{ErrorReason, accept_language, error_page};

use super::authorize::{self, Authentication, Flow, Pending, Rejection, response_location};
use super::client_auth::{AuthFailure, authenticate};
use super::code::{self, CodeClaims};
use super::device::Poll;
use super::error::{ErrorCode, OAuthError, no_store};
use super::params::Params;
use super::refresh::RefreshToken;
use super::standing::{self, Failure, SignIn};
use super::tokens::{self, Subject};
use super::{AuthorizationServer, Use};
use crate::discovery::{
    AUTHORIZATION_PATH, DEVICE_AUTHORIZATION_PATH, PAR_PATH, REVOCATION_PATH, TOKEN_PATH,
    USERINFO_PATH,
};

/// Cookie prefix for sealed requests. The suffix is the request’s [`flow_id`].
/// It is `SameSite=Lax` because the client sends the browser here with a cross-site top-level
/// navigation.
pub const FLOW_COOKIE: &str = "__Host-zeabur-identity-flow";
/// Pending sign-ins that a browser keeps at once. Each request carries all of their cookies.
const MAX_FLOWS: usize = 8;
/// Associated data for sealed flows.
pub const FLOW_PURPOSE: &str = "zeabur-identity/flow/v1";
/// Associated data for sealed PAR requests.
pub const PAR_PURPOSE: &str = "zeabur-identity/par/v1";
/// RFC 9126 §2.2 request URI prefix.
pub const REQUEST_URI_PREFIX: &str = "urn:ietf:params:oauth:request_uri:";
/// Where the user signs in.
pub const LOGIN_PATH: &str = "/login";

type Shared<D, G, C> = Arc<AuthorizationServer<D, G, C>>;

/// The authorization server's routes.
pub fn router<D: Directory, G: GrantStore, C: Clock>(server: Shared<D, G, C>) -> Router {
    Router::new()
        .route(
            AUTHORIZATION_PATH,
            get(authorize_get::<D, G, C>).post(authorize_post::<D, G, C>),
        )
        .route(TOKEN_PATH, post(token::<D, G, C>))
        .route(
            DEVICE_AUTHORIZATION_PATH,
            post(super::device_flow::device_authorization::<D, G, C>),
        )
        .route(PAR_PATH, post(par::<D, G, C>))
        .route(REVOCATION_PATH, post(revoke::<D, G, C>))
        .route(
            USERINFO_PATH,
            get(super::userinfo::userinfo::<D, G, C>).post(super::userinfo::userinfo::<D, G, C>),
        )
        .with_state(server)
}

fn redirect(location: &str) -> Response {
    let mut response = StatusCode::SEE_OTHER.into_response();
    if let Ok(value) = HeaderValue::try_from(location) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    no_store(&mut response);
    response
}

/// The error page for requests whose client or redirect URI cannot be trusted
/// (RFC 6749 §4.1.2.1): shown to the user, never redirected.
fn local_error(lang: Lang, reason: ErrorReason, error: &OAuthError) -> Response {
    let detail = format!("{}: {}", error.error.as_str(), error.error_description);
    error_page(lang, reason, &detail)
}

pub(crate) fn is_form(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| {
            v.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
}

pub(crate) const NOT_FORM: OAuthError = OAuthError::new(
    ErrorCode::InvalidRequest,
    "Send the request body as application/x-www-form-urlencoded.",
);

async fn authorize_get<D: Directory, G: GrantStore, C: Clock>(
    State(server): State<Shared<D, G, C>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let lang = Lang::negotiate(None, accept_language(&headers));
    authorize(
        &server,
        &headers,
        lang,
        query.unwrap_or_default().as_bytes(),
    )
    .await
}

async fn authorize_post<D: Directory, G: GrantStore, C: Clock>(
    State(server): State<Shared<D, G, C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let lang = Lang::negotiate(None, accept_language(&headers));
    if !is_form(&headers) {
        return local_error(lang, ErrorReason::MalformedRequest, &NOT_FORM);
    }
    authorize(&server, &headers, lang, &body).await
}

/// A pushed authorization request, sealed into its request URI.
#[derive(Debug, Serialize, Deserialize)]
struct Pushed {
    id: String,
    client_id: String,
    query: String,
    expires_at: UnixTime,
}

async fn authorize<D: Directory, G: GrantStore, C: Clock>(
    server: &AuthorizationServer<D, G, C>,
    headers: &HeaderMap,
    lang: Lang,
    input: &[u8],
) -> Response {
    let params = match Params::parse(input) {
        Ok(params) => params,
        Err(error) => return local_error(lang, ErrorReason::MalformedRequest, &error),
    };
    // OIDC Core §3.1.2.1 `ui_locales`: the client's preference wins over the browser's.
    let lang = params
        .get("ui_locales")
        .and_then(|locales| locales.split(' ').find_map(Lang::from_range))
        .unwrap_or(lang);
    let params = match params.get("request_uri") {
        None => params,
        Some(uri) => match resolve_pushed(server, &params, uri) {
            Ok(params) => params,
            Err(error) => return local_error(lang, ErrorReason::RequestExpired, &error),
        },
    };
    let client = match params.get("client_id") {
        None => None,
        Some(id) => match server.directory.client(id).await {
            Ok(client) => client,
            Err(error) => {
                tracing::error!(%error, reason = "storage_failed", "client lookup failed");
                return local_error(lang, ErrorReason::ServerError, &OAuthError::server());
            }
        },
    };
    let request = match authorize::validate(&params, client.as_ref()) {
        Ok(request) => request,
        Err(Rejection::Local(error)) => {
            let reason = if client.is_some() {
                ErrorReason::RedirectUri
            } else {
                ErrorReason::UnknownClient
            };
            return local_error(lang, reason, &error);
        }
        Err(Rejection::Redirect {
            redirect_uri,
            state,
            error,
        }) => {
            let location = response_location(
                &redirect_uri,
                &[
                    ("error", error.error.as_str()),
                    ("error_description", error.error_description),
                ],
                state.as_deref(),
                server.issuer.as_str(),
            );
            return redirect(&location);
        }
    };

    match start_flow(server, headers, request) {
        Ok((location, cookies)) => {
            let mut response = redirect(&location);
            for cookie in cookies {
                response.headers_mut().append(header::SET_COOKIE, cookie);
            }
            response
        }
        Err(error) => local_error(lang, ErrorReason::MalformedRequest, &error),
    }
}

/// Clears the oldest pending sign-ins, so that at most [`MAX_FLOWS`] stay with a new one. A browser
/// sends the cookies of one path from the oldest ([RFC 6265] §5.4).
///
/// [RFC 6265]: https://www.rfc-editor.org/rfc/rfc6265#section-5.4
fn surplus_flows(headers: &HeaderMap) -> Vec<HeaderValue> {
    let mut names: Vec<&str> = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .map(|(name, _)| name)
        .filter(|name| {
            name.strip_prefix(FLOW_COOKIE)
                .is_some_and(|id| id.starts_with('-'))
        })
        .collect();
    names.truncate((names.len() + 1).saturating_sub(MAX_FLOWS));
    names
        .iter()
        .filter_map(|name| {
            HeaderValue::try_from(format!(
                "{name}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0"
            ))
            .ok()
        })
        .collect()
}

/// The public selector for a sealed request. Only the `HttpOnly` cookie holds the request.
#[must_use]
pub fn flow_id(sealed: &str) -> String {
    use zeabur_identity_core::crypto::{hex, sha256};
    hex(&sha256(sealed.as_bytes()))
}

/// The login URL for a code or device request, and the cookies to set: that of the request, and
/// those that clear the browser's oldest requests.
///
/// # Errors
///
/// Refuses a cookie the browser cannot store.
pub fn login(
    headers: &HeaderMap,
    sealed: &str,
    max_age: u64,
) -> Result<(String, Vec<HeaderValue>), OAuthError> {
    let id = flow_id(sealed);
    let cookie = format!(
        "{FLOW_COOKIE}-{id}={sealed}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={max_age}"
    );
    if cookie.len() > 4096 {
        return Err(OAuthError::new(
            ErrorCode::InvalidRequest,
            "The sign-in request is too large.",
        ));
    }
    let mut cookies = surplus_flows(headers);
    cookies.push(HeaderValue::try_from(cookie).map_err(|_invalid| OAuthError::server())?);
    Ok((format!("{LOGIN_PATH}?flow={id}"), cookies))
}

fn start_flow<D: Directory, G: GrantStore, C: Clock>(
    server: &AuthorizationServer<D, G, C>,
    headers: &HeaderMap,
    request: authorize::AuthorizationRequest,
) -> Result<(String, Vec<HeaderValue>), OAuthError> {
    let flow = Flow {
        pending: Pending::Code(request),
        expires_at: server.now().saturating_add(server.lifetimes.flow),
    };
    let sealed = serde_json::to_vec(&flow)
        .ok()
        .and_then(|json| server.sealer.seal(FLOW_PURPOSE, &json).ok())
        .ok_or_else(OAuthError::server)?;
    login(headers, &sealed, server.lifetimes.flow.as_secs())
}

fn resolve_pushed<D: Directory, G: GrantStore, C: Clock>(
    server: &AuthorizationServer<D, G, C>,
    outer: &Params,
    uri: &str,
) -> Result<Params, OAuthError> {
    let invalid = OAuthError::new(
        ErrorCode::InvalidRequestUri,
        "The request_uri is invalid, expired, or already used. Start the sign-in again.",
    );
    let pushed: Pushed = uri
        .strip_prefix(REQUEST_URI_PREFIX)
        .and_then(|sealed| server.sealer.open(PAR_PURPOSE, sealed))
        .and_then(|json| serde_json::from_slice(&json).ok())
        .ok_or(invalid)?;
    let now = server.now();
    // RFC 9126 §4: client_id must be sent and match; expired URIs are invalid; one-time use.
    if outer.get("client_id") != Some(pushed.client_id.as_str()) || pushed.expires_at <= now {
        return Err(invalid);
    }
    if server
        .used_request_uris
        .first_use(&pushed.id, pushed.expires_at, "", now)
        != Use::First
    {
        return Err(invalid);
    }
    Params::parse(pushed.query.as_bytes())
}

/// Opens a pending sign-in from its cookie value, if it is genuine and not expired. Used by the
/// sign-in page to show which application the user is signing in to.
#[must_use]
pub fn open_flow<D: Directory, G: GrantStore, C: Clock>(
    server: &AuthorizationServer<D, G, C>,
    sealed_flow: &str,
) -> Option<Flow> {
    let flow: Flow = server
        .sealer
        .open(FLOW_PURPOSE, sealed_flow)
        .and_then(|json| serde_json::from_slice(&json).ok())?;
    (flow.expires_at > server.now()).then_some(flow)
}

/// Finishes a sign-in: called by a sign-in method once the user has authenticated.
///
/// Returns where to send the browser: for an authorization request, the client's redirect URI with
/// `code`, `state` and `iss`; for a device grant, the verification page, where the user approves or
/// denies (see [`crate::device_flow`]).
///
/// # Errors
///
/// `invalid_request` if the sign-in is no longer valid, or `server_error` on storage failure.
pub async fn complete_authorization<D: Directory, G: GrantStore, C: Clock>(
    server: &AuthorizationServer<D, G, C>,
    sealed_flow: &str,
    authentication: Authentication,
) -> Result<String, OAuthError> {
    let expired = OAuthError::new(
        ErrorCode::InvalidRequest,
        "The sign-in request expired. Start again from the app.",
    );
    let flow = open_flow(server, sealed_flow).ok_or(expired)?;
    let sign_in = match &flow.pending {
        Pending::Code(request) => SignIn::Code(&authentication, request),
        Pending::Device(grant) => SignIn::Device(&authentication, &grant.request),
    };
    standing::check(&server.directory, sign_in, None)
        .await
        .map_err(|failure| match failure {
            Failure::Storage(error) => store_error(error),
            Failure::Refused(reason) => OAuthError {
                reason: Some(reason),
                ..expired
            },
        })?;
    let now = server.now();
    if flow.expires_at <= now {
        return Err(expired);
    }
    let request = match flow.pending {
        Pending::Code(request) => request,
        Pending::Device(grant) => {
            return super::device_flow::approval_location(
                server,
                &grant,
                authentication,
                flow.expires_at,
            );
        }
    };
    let (redirect_uri, state) = (request.redirect_uri.clone(), request.state.clone());
    let code = code::issue(
        &server.sealer,
        request,
        authentication,
        now.saturating_add(server.lifetimes.code),
    )
    .map_err(|_crypto| OAuthError::server())?;
    Ok(response_location(
        &redirect_uri,
        &[("code", &code)],
        state.as_deref(),
        server.issuer.as_str(),
    ))
}

/// RFC 6749 §5.1 token response.
#[derive(Debug, Serialize)]
struct TokenResponse {
    access_token: String,
    token_type: &'static str,
    expires_in: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_expires_in: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    id_token: Option<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    scope: String,
}

pub(crate) fn auth_failure(failure: AuthFailure) -> Response {
    let mut response = failure.error.into_response();
    if failure.basic && failure.error.error == ErrorCode::InvalidClient {
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static(r#"Basic realm="zeabur-identity""#),
        );
    }
    response
}

/// A `grant_type` the token endpoint accepts ([RFC 6749] §4.1.3, §6).
///
/// [RFC 6749]: https://www.rfc-editor.org/rfc/rfc6749.html
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantType {
    /// `authorization_code`.
    AuthorizationCode,
    /// `refresh_token`.
    RefreshToken,
    /// `urn:ietf:params:oauth:grant-type:device_code` (RFC 8628 §3.4).
    DeviceCode,
}

impl GrantType {
    /// Every grant type the token endpoint accepts, in the order discovery lists them.
    pub const SUPPORTED: [Self; 3] = [
        Self::AuthorizationCode,
        Self::RefreshToken,
        Self::DeviceCode,
    ];

    /// Its `grant_type` value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AuthorizationCode => "authorization_code",
            Self::RefreshToken => "refresh_token",
            Self::DeviceCode => super::device::GRANT_TYPE,
        }
    }

    /// The grant type whose value is exactly `value`.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Self::SUPPORTED
            .into_iter()
            .find(|grant| grant.as_str() == value)
    }

    /// The audit event of a token request for it.
    const fn event(self) -> &'static str {
        match self {
            Self::AuthorizationCode => "oauth.code_exchange",
            Self::RefreshToken => "oauth.refresh",
            Self::DeviceCode => "oauth.device_code",
        }
    }
}

async fn token<D: Directory, G: GrantStore, C: Clock>(
    State(server): State<Shared<D, G, C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut event = "oauth.token_request";
    let mut client = None;
    let not_form = !is_form(&headers);
    let result = async {
        if not_form {
            return Err(AuthFailure {
                error: NOT_FORM,
                basic: false,
            });
        }
        let params = Params::parse(&body).map_err(|error| AuthFailure {
            error,
            basic: false,
        })?;
        let grant = params.get("grant_type").map(GrantType::parse);
        event = grant
            .flatten()
            .map_or("oauth.token_request", GrantType::event);
        let authenticated = authenticate(&server.directory, &headers, &params).await?;
        let client = client.insert(authenticated);
        if client.id_token_alg == Algorithm::Es256 {
            return Err(AuthFailure {
                error: OAuthError::new(ErrorCode::UnauthorizedClient,
                    "ES256 is no longer offered. Allow ES384 and remove idTokenSigningAlg, or select RS256."),
                basic: false,
            });
        }
        match grant {
            Some(Some(GrantType::AuthorizationCode)) => {
                exchange_code(&server, client, &params).await
            }
            Some(Some(GrantType::RefreshToken)) => refresh(&server, client, &params).await,
            Some(Some(GrantType::DeviceCode)) => {
                exchange_device_code(&server, client, &params).await
            }
            // RFC 6749 §5.2.
            Some(None) => Err(OAuthError::new(
                ErrorCode::UnsupportedGrantType,
                "This grant_type is not supported. Use authorization_code, refresh_token or urn:ietf:params:oauth:grant-type:device_code.",
            )),
            None => Err(OAuthError::new(
                ErrorCode::InvalidRequest,
                "The grant_type parameter is missing.",
            )),
        }
        .map_err(|error| AuthFailure {
            error,
            basic: false,
        })
    }
    .await;
    match result {
        Ok(tokens) => {
            let mut response = axum::Json(tokens).into_response();
            no_store(&mut response);
            response
        }
        // RFC 8628 §3.5: a client polls until the user decides, so waiting is not a failure.
        Err(failure)
            if matches!(
                failure.error.error,
                ErrorCode::AuthorizationPending | ErrorCode::SlowDown
            ) =>
        {
            auth_failure(failure)
        }
        Err(failure) => {
            tracing::warn!(
                target: "zeabur_identity::audit",
                event,
                outcome = "failure",
                reason = if not_form { "not_form" } else { failure.error.reason.unwrap_or(failure.error.error.as_str()) },
                client = client.as_ref().map(|client| client.id.as_str()),
                "token request failed"
            );
            auth_failure(failure)
        }
    }
}

const INVALID_GRANT: OAuthError = OAuthError::new(
    ErrorCode::InvalidGrant,
    "The grant is invalid, expired, revoked, or was issued to another client.",
);

fn store_error(error: impl std::fmt::Display) -> OAuthError {
    tracing::error!(%error, reason = "storage_failed", "storage failed");
    OAuthError::server()
}

async fn exchange_code<D: Directory, G: GrantStore, C: Clock>(
    server: &AuthorizationServer<D, G, C>,
    client: &Client,
    params: &Params,
) -> Result<TokenResponse, OAuthError> {
    let now = server.now();
    let code = params.get("code").ok_or(OAuthError::new(
        ErrorCode::InvalidRequest,
        "The code parameter is missing.",
    ))?;
    let claims: CodeClaims = code::open(&server.sealer, code).ok_or(INVALID_GRANT)?;
    // RFC 6749 §4.1.3: the code was issued to this client; redirect_uri, if sent, is identical.
    if claims.expires_at <= now {
        return Err(INVALID_GRANT);
    }
    if params
        .get("redirect_uri")
        .is_some_and(|uri| uri != claims.request.redirect_uri)
    {
        return Err(INVALID_GRANT);
    }
    // RFC 7636 §4.6. Checked before the single-use gate, so someone holding a stolen code without
    // the verifier cannot burn it for the legitimate client. A missing verifier is refused, so a
    // request cannot downgrade out of PKCE (RFC 9700 §2.1.1).
    let verifier = params.get("code_verifier").ok_or(INVALID_GRANT)?;
    if !super::pkce::verify(verifier, &claims.request.code_challenge) {
        return Err(INVALID_GRANT);
    }

    let checked = standing::check(
        &server.directory,
        SignIn::Code(&claims.authentication, &claims.request),
        Some(client),
    )
    .await
    .map_err(grant_error)?;
    let grant_name = code::grant_name(&claims.id);
    if let Use::Again(issued) =
        server
            .used_codes
            .first_use(&claims.id, claims.expires_at, &grant_name, now)
    {
        // RFC 6749 §4.1.2.
        return end_session(&server.grants, &issued, "code_reused").await;
    }

    let approved = Approved {
        code_id: Some(claims.id),
        grant_name,
        authentication: claims.authentication,
        grant_type: ClientGrant::AuthorizationCode,
        audience: claims.request.audience,
        scopes: claims.request.scopes,
        nonce: claims.request.nonce,
    };
    redeem(server, client, approved, checked).await
}

/// What the user approved, ready to become a `Grant` and tokens.
struct Approved {
    code_id: Option<String>,
    grant_name: String,
    authentication: Authentication,
    grant_type: ClientGrant,
    audience: String,
    scopes: Vec<String>,
    nonce: Option<String>,
}

fn grant_error(failure: Failure) -> OAuthError {
    match failure {
        Failure::Refused(reason) => OAuthError {
            reason: Some(reason),
            ..INVALID_GRANT
        },
        Failure::Storage(error) => store_error(error),
    }
}

/// Creates the grant and issues tokens for the checked sign-in.
async fn redeem<D: Directory, G: GrantStore, C: Clock>(
    server: &AuthorizationServer<D, G, C>,
    client: &Client,
    approved: Approved,
    (user, settings): (User, Settings),
) -> Result<TokenResponse, OAuthError> {
    let now = server.now();
    let Approved {
        code_id,
        grant_name,
        authentication: auth,
        grant_type,
        audience,
        scopes,
        nonce,
    } = approved;
    let event = match grant_type {
        ClientGrant::AuthorizationCode => "oauth.code_exchange",
        ClientGrant::DeviceCode => "oauth.device_code",
    };
    let lifetimes = server.lifetimes.for_account(user.account_type, settings);
    let absolute = auth.auth_time.saturating_add(lifetimes.refresh_absolute);
    let idle = auth
        .auth_time
        .saturating_add(lifetimes.refresh_idle)
        .min(absolute);
    if now >= idle {
        return Err(INVALID_GRANT);
    }
    let refresh_token =
        RefreshToken::generate(&grant_name).map_err(|_crypto| OAuthError::server())?;
    let grant = NewGrant {
        name: grant_name,
        user: user.name.clone(),
        client: client.id.clone(),
        client_uid: Some(client.uid.clone()),
        grant_type: Some(grant_type),
        session_hash: refresh_token.session_hash(),
        audience,
        scopes,
        auth_time: auth.auth_time,
        amr: auth.amr,
        expires_at: absolute,
        initial_hash: refresh_token.hash(),
        subject: Some(user.subject.clone()),
        credential: auth.credential,
        credential_version: auth.credential_version,
        user_verified: auth.user_verified,
        device_bound: auth.device_bound,
    };
    let tokens = issue_tokens(
        server,
        client,
        &user,
        &grant,
        nonce.as_deref(),
        Some((&refresh_token, idle)),
        lifetimes.access_token,
        now,
    )?;
    match server
        .grants
        .create(&grant, idle)
        .await
        .map_err(store_error)?
    {
        CreateGrant::Created => {}
        CreateGrant::CredentialChanged => {
            return Err(OAuthError {
                reason: Some("credential_changed"),
                ..INVALID_GRANT
            });
        }
        CreateGrant::AlreadyExists => {
            return end_session(&server.grants, &grant.name, "code_reused").await;
        }
    }
    // If a second exchange marked the code before this check, we revoke the grant here.
    // If it marks the code later, the grant already exists for it to revoke.
    if code_id.is_some_and(|id| server.used_codes.was_reused(&id)) {
        return end_session(&server.grants, &grant.name, "code_reused").await;
    }
    tracing::info!(
        target: "zeabur_identity::audit",
        event,
        outcome = "success",
        user = %user.name,
        subject = %user.subject,
        client = %client.id,
        "tokens issued"
    );
    Ok(tokens)
}

/// The device access token request ([RFC 8628] §3.4, §3.5). The grant is removed from the table
/// when an approval is redeemed, before anything is written, so a `device_code` gives tokens
/// once. Its `Grant` and tokens are those of an authorization code: the same account checks,
/// lifetimes and refresh limits.
///
/// [RFC 8628]: https://www.rfc-editor.org/rfc/rfc8628
async fn exchange_device_code<D: Directory, G: GrantStore, C: Clock>(
    server: &AuthorizationServer<D, G, C>,
    client: &Client,
    params: &Params,
) -> Result<TokenResponse, OAuthError> {
    let device_code = params.get("device_code").ok_or(OAuthError::new(
        ErrorCode::InvalidRequest,
        "The device_code parameter is missing.",
    ))?;
    match server.devices.poll(device_code, &client.id, server.now()) {
        Poll::Pending => Err(OAuthError::new(
            ErrorCode::AuthorizationPending,
            "The user has not decided yet. Poll again after the interval.",
        )),
        Poll::SlowDown => Err(OAuthError::new(
            ErrorCode::SlowDown,
            "Polling too fast. Add 5 seconds to the interval.",
        )),
        Poll::Denied => Err(OAuthError::new(
            ErrorCode::AccessDenied,
            "The user denied the request.",
        )),
        Poll::Expired => Err(OAuthError::new(
            ErrorCode::ExpiredToken,
            "The device code expired. Start again.",
        )),
        Poll::Unknown => Err(INVALID_GRANT),
        Poll::Approved {
            id,
            request,
            authentication,
        } => {
            let checked = standing::check(
                &server.directory,
                SignIn::Device(&authentication, &request),
                Some(client),
            )
            .await
            .map_err(grant_error)?;
            let approved = Approved {
                code_id: None,
                grant_type: ClientGrant::DeviceCode,
                grant_name: code::grant_name(&format!("device/{id}")),
                authentication,
                audience: request.audience,
                scopes: request.scopes,
                nonce: None,
            };
            redeem(server, client, approved, checked).await
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "every argument is a distinct input of the token response"
)]
fn issue_tokens<D: Directory, G: GrantStore, C: Clock>(
    server: &AuthorizationServer<D, G, C>,
    client: &Client,
    user: &User,
    grant: &NewGrant,
    nonce: Option<&str>,
    refresh_token: Option<(&RefreshToken, UnixTime)>,
    lifetime: Duration,
    now: UnixTime,
) -> Result<TokenResponse, OAuthError> {
    let keys = server.keys.borrow().clone().ok_or_else(|| {
        tracing::error!(
            reason = "keys_unavailable",
            "token requested before signing keys were published"
        );
        OAuthError::new(
            ErrorCode::TemporarilyUnavailable,
            "Signing keys are not ready yet. Try again in a few seconds.",
        )
    })?;
    let subject = Subject {
        issuer: server.issuer.as_str(),
        user,
        client,
        audience: &grant.audience,
        scopes: &grant.scopes,
        auth_time: grant.auth_time,
        amr: &grant.amr,
    };
    let access_token = tokens::access_token(&keys, &subject, now, now.saturating_add(lifetime))?;
    let id_token = if grant.scopes.iter().any(|s| s == "openid") {
        let expires = now.saturating_add(lifetime);
        Some(tokens::id_token(&keys, &subject, nonce, now, expires)?)
    } else {
        None
    };
    Ok(TokenResponse {
        access_token,
        token_type: "Bearer",
        expires_in: lifetime.as_secs(),
        refresh_token: refresh_token.map(|(token, _)| token.encode()),
        refresh_expires_in: refresh_token
            .map(|(_, idle)| idle.as_secs().saturating_sub(now.as_secs())),
        id_token,
        scope: grant.scopes.join(" "),
    })
}

async fn end_session(
    grants: &impl GrantStore,
    name: &str,
    reason: &'static str,
) -> Result<TokenResponse, OAuthError> {
    let error = match grants.revoke(name).await {
        Ok(()) => INVALID_GRANT,
        Err(error) => store_error(error),
    };
    Err(OAuthError {
        reason: Some(reason),
        ..error
    })
}

fn refresh_scopes(params: &Params, granted: &[String]) -> Result<Vec<String>, OAuthError> {
    let Some(scope) = params.get("scope") else {
        return Ok(granted.to_vec());
    };
    let requested: Vec<_> = scope
        .split(' ')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    if !requested.iter().all(|s| granted.contains(s)) {
        return Err(OAuthError::new(
            ErrorCode::InvalidScope,
            "A refresh can only narrow the granted scope, not add to it.",
        ));
    }
    Ok(requested)
}

async fn refresh<D: Directory, G: GrantStore, C: Clock>(
    server: &AuthorizationServer<D, G, C>,
    client: &Client,
    params: &Params,
) -> Result<TokenResponse, OAuthError> {
    let now = server.now();
    let presented = params.get("refresh_token").ok_or(OAuthError::new(
        ErrorCode::InvalidRequest,
        "The refresh_token parameter is missing.",
    ))?;
    let presented = RefreshToken::parse(presented).ok_or(INVALID_GRANT)?;
    let stored = server
        .grants
        .get(presented.grant())
        .await
        .map_err(store_error)?
        .ok_or(INVALID_GRANT)?;
    // Detect reuse before checking scope. The store checks again at the atomic rotation.
    let hash = presented.hash();
    let session_hash = presented.session_hash();
    let end = |reason| end_session(&server.grants, presented.grant(), reason);
    match classify(&stored, &hash, &session_hash, now) {
        Classification::Current => {}
        Classification::Used => return end("refresh_reused").await,
        Classification::Expired => return end("expired").await,
        Classification::Unknown => return Err(INVALID_GRANT),
    }
    let (user, settings) = match standing::check(
        &server.directory,
        SignIn::Session(&stored.spec),
        Some(client),
    )
    .await
    {
        Ok(checked) => checked,
        Err(Failure::Storage(error)) => return Err(store_error(error)),
        Err(Failure::Refused(reason)) => return end(reason).await,
    };
    let lifetimes = server.lifetimes.for_account(user.account_type, settings);
    let absolute = stored.spec.expires_at.min(
        stored
            .spec
            .auth_time
            .saturating_add(lifetimes.refresh_absolute),
    );
    let last_activity = stored.last_refreshed_at.unwrap_or(stored.spec.auth_time);
    if now >= absolute || now >= last_activity.saturating_add(lifetimes.refresh_idle) {
        return end("expired").await;
    }
    let narrowed = NewGrant {
        scopes: refresh_scopes(params, &stored.spec.scopes)?,
        ..stored.spec
    };
    let next = presented.rotate().map_err(|_crypto| OAuthError::server())?;
    let idle = now.saturating_add(lifetimes.refresh_idle).min(absolute);
    let tokens = issue_tokens(
        server,
        client,
        &user,
        &narrowed,
        None,
        Some((&next, idle)),
        lifetimes.access_token,
        now,
    )?;
    match server
        .grants
        .rotate(
            presented.grant(),
            &hash,
            &session_hash,
            &next.hash(),
            now,
            idle,
        )
        .await
        .map_err(store_error)?
    {
        Rotation::Rotated(_) => {}
        Rotation::Replay => return end("refresh_reused").await,
        Rotation::Expired => return end("expired").await,
        Rotation::Invalid | Rotation::NotFound => return Err(INVALID_GRANT),
    }
    tracing::info!(
        target: "zeabur_identity::audit",
        event = "oauth.refresh",
        outcome = "success",
        user = %user.name,
        subject = %user.subject,
        client = %client.id,
        "refresh token exchanged"
    );
    Ok(tokens)
}

/// RFC 9126 §2.2 response. The `request_uri` is the sealed request itself, so pushing writes
/// nothing; it is bound to the client, expires after [`crate::Lifetimes::par`] and is single-use
/// (RFC 9126 §4).
#[derive(Debug, Serialize)]
struct PushedResponse {
    request_uri: String,
    expires_in: u64,
}

async fn par<D: Directory, G: GrantStore, C: Clock>(
    State(server): State<Shared<D, G, C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !is_form(&headers) {
        return NOT_FORM.into_response();
    }
    let params = match Params::parse(&body) {
        Ok(params) => params,
        Err(error) => return error.into_response(),
    };
    // RFC 9126 §2.1: authenticate the client as at the token endpoint, then validate exactly as
    // `/authorize` would.
    let client = match authenticate(&server.directory, &headers, &params).await {
        Ok(client) => client,
        Err(failure) => return auth_failure(failure),
    };
    if params.get("request_uri").is_some() {
        return OAuthError::new(
            ErrorCode::InvalidRequest,
            "A pushed authorization request cannot contain request_uri.",
        )
        .into_response();
    }
    match authorize::validate(&params, Some(&client)) {
        Ok(request) => {
            if let Err(error) = start_flow(&server, &HeaderMap::new(), request) {
                return error.into_response();
            }
        }
        Err(rejection) => {
            let error = match rejection {
                Rejection::Local(error) | Rejection::Redirect { error, .. } => error,
            };
            return error.into_response();
        }
    }
    // Keep the authorization parameters, never the client's credentials.
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form_urlencoded::parse(&body).filter(|(k, _)| k != "client_secret"))
        .finish();
    let now = server.now();
    let lifetime = server.lifetimes.par;
    let sealed = zeabur_identity_core::crypto::random::<16>()
        .ok()
        .and_then(|id| {
            let pushed = Pushed {
                id: zeabur_identity_core::crypto::hex(&id),
                client_id: client.id.clone(),
                query,
                expires_at: now.saturating_add(lifetime),
            };
            serde_json::to_vec(&pushed)
                .ok()
                .and_then(|json| server.sealer.seal(PAR_PURPOSE, &json).ok())
        });
    let Some(sealed) = sealed else {
        return OAuthError::server().into_response();
    };
    let mut response = (
        StatusCode::CREATED,
        axum::Json(PushedResponse {
            request_uri: format!("{REQUEST_URI_PREFIX}{sealed}"),
            expires_in: lifetime.as_secs(),
        }),
    )
        .into_response();
    no_store(&mut response);
    response
}

async fn revoke<D: Directory, G: GrantStore, C: Clock>(
    State(server): State<Shared<D, G, C>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut client = None;
    let not_form = !is_form(&headers);
    let result = async {
        if not_form {
            return Err(AuthFailure {
                error: NOT_FORM,
                basic: false,
            });
        }
        let params = Params::parse(&body).map_err(|error| AuthFailure {
            error,
            basic: false,
        })?;
        let authenticated = authenticate(&server.directory, &headers, &params).await?;
        let client = client.insert(authenticated);
        let token = params.get("token").ok_or(AuthFailure {
            error: OAuthError::new(ErrorCode::InvalidRequest, "The token parameter is missing."),
            basic: false,
        })?;
        if let Some(refresh) = RefreshToken::parse(token) {
            let grant = server
                .grants
                .get(refresh.grant())
                .await
                .map_err(|error| AuthFailure {
                    error: store_error(error),
                    basic: false,
                })?;
            // RFC 7009 §2.1: verify both the owning client and possession of its token.
            if grant.is_some_and(|grant| {
                client.matches(&grant.spec.client, grant.spec.client_uid.as_deref())
                    && refresh.proves_possession(&grant)
            }) {
                server
                    .grants
                    .revoke(refresh.grant())
                    .await
                    .map_err(|error| AuthFailure {
                        error: store_error(error),
                        basic: false,
                    })?;
            }
        } else if !token.starts_with("g-") && token.split('.').count() == 3 {
            // Access and ID tokens are verified offline (kube-apiserver among others) and cannot
            // be revoked; say so instead of pretending (RFC 7009 §2.2.1).
            return Err(AuthFailure {
                error: OAuthError::new(
                    ErrorCode::UnsupportedTokenType,
                    "Access tokens cannot be revoked; they expire within minutes. Revoke the refresh token instead.",
                ),
                basic: false,
            });
        }
        Ok(())
    }
    .await;
    match result {
        Ok(()) => {
            tracing::info!(
                target: "zeabur_identity::audit",
                event = "oauth.revocation_request",
                outcome = "success",
                reason = "accepted",
                client = client.as_ref().map(|client| client.id.as_str()),
                "revocation request accepted"
            );
            // RFC 7009 §2.2: 200 for revoked and for invalid tokens alike.
            let mut response = StatusCode::OK.into_response();
            no_store(&mut response);
            response
        }
        Err(failure) => {
            tracing::warn!(
                target: "zeabur_identity::audit",
                event = "oauth.revocation_request",
                outcome = "failure",
                reason = if not_form { "not_form" } else { failure.error.error.as_str() },
                client = client.as_ref().map(|client| client.id.as_str()),
                "revocation request failed"
            );
            auth_failure(failure)
        }
    }
}
