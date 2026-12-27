//! The authorization endpoint (RFC 6749 §4.1.1, OIDC Core §3.1.2): validating the request, keeping
//! it while the user signs in, and answering with a code.
//!
//! Nothing here writes to storage. A validated request is sealed (AEAD under the process key) into
//! the `__Host-zeabur-identity-flow` cookie (`Secure; HttpOnly; SameSite=Lax`) until the user has
//! authenticated. The resulting code is sealed too. A stored record per unauthenticated request
//! would let anyone fill the store.
//!
//! [`validate`] checks in the order RFC 6749 §4.1.2.1 implies. It checks the client and redirect
//! URI first. Their failures are shown locally and never redirected. All other failures go back to
//! the client:
//!
//! - redirect URIs match exactly, except the port of loopback URIs (RFC 9700 §2.1);
//! - request objects and `registration` are refused (OIDC Core §3.1.2.6);
//! - only `response_type=code` with `response_mode=query`;
//! - PKCE S256 is required for every client, confidential ones included (RFC 9700 §2.1.1), and
//!   `plain` is refused;
//! - unknown scopes are ignored;
//! - the access-token audience is one value from the client's allowlist: the RFC 8707 `resource` if
//!   sent, otherwise the client's only audience, otherwise the client ID. An ambiguous or
//!   disallowed resource is `invalid_target` (RFC 9068 §3);
//! - `prompt=none` is always `login_required`, because no single sign-on session can satisfy it
//!   silently (OIDC Core §3.1.2.1).
//!
//! Responses are `303 See Other` redirects and carry `iss` (RFC 9207). These answer the 307
//! redirect credential leak and the mix-up attack in the formal analysis of OAuth 2.0 by Fett,
//! Küsters and Schmitz [\[FKS16\]][FKS16]. RFC 9700 §4.11.2 now forbids 307.
//!
//! # References
//!
//! - [FKS16] D. Fett, R. Küsters, and G. Schmitz, "A Comprehensive Formal Security Analysis of
//!   OAuth 2.0," in *Proc. 2016 ACM SIGSAC Conf. Computer and Communications Security (CCS '16)*,
//!   Vienna, Austria, 2016, pp. 1204–1215, doi: 10.1145/2976749.2978385.
//!
//! [FKS16]: https://doi.org/10.1145/2976749.2978385

use axum::http::Uri;
use serde::{Deserialize, Serialize};
use zeabur_identity_api::client::GrantType;
use zeabur_identity_core::clock::UnixTime;
use zeabur_identity_store::Client;

use super::device::PendingGrant;
use super::error::{ErrorCode, OAuthError};
use super::params::Params;
use super::pkce;

/// Scopes this server understands. Others are ignored (OIDC Core §3.1.2.1: "Scope values used
/// that are not understood by an implementation SHOULD be ignored").
pub const SUPPORTED_SCOPES: [&str; 4] = ["openid", "profile", "groups", "offline_access"];

/// A validated authorization request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationRequest {
    /// `client_id`.
    pub client_id: String,
    /// UID of the client at the start of the request.
    pub client_uid: String,
    /// The redirect URI, exactly as sent (it must be used verbatim for the response).
    pub redirect_uri: String,
    /// Recognised scopes, in request order, without duplicates.
    pub scopes: Vec<String>,
    /// Opaque client state, echoed back.
    pub state: Option<String>,
    /// OIDC nonce, copied into the ID token.
    pub nonce: Option<String>,
    /// PKCE S256 challenge.
    pub code_challenge: String,
    /// Access-token audience (RFC 8707 resource).
    pub audience: String,
    /// `prompt=login`: the user must authenticate again even with a session.
    pub force_login: bool,
    /// OIDC `max_age`, in seconds.
    pub max_age: Option<u64>,
    /// OIDC `login_hint`.
    pub login_hint: Option<String>,
}

impl AuthorizationRequest {
    /// Whether an ID token is requested.
    #[must_use]
    pub fn is_openid(&self) -> bool {
        self.scopes.iter().any(|s| s == "openid")
    }
}

/// Why a request was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejection {
    /// The client or redirect URI cannot be trusted; show an error page and never redirect
    /// (RFC 6749 §4.1.2.1).
    Local(OAuthError),
    /// Redirect the error to the client.
    Redirect {
        /// Where to send it.
        redirect_uri: String,
        /// The client's state.
        state: Option<String>,
        /// The error.
        error: OAuthError,
    },
}

/// Whether `requested` matches a registered redirect URI: exact string comparison, except that
/// the port of a loopback `http` URI may differ (RFC 9700 §2.1, RFC 8252 §7.3).
#[must_use]
pub fn redirect_uri_allowed(client: &Client, requested: &str) -> bool {
    client
        .redirect_uris
        .iter()
        .any(|registered| registered == requested || loopback_match(registered, requested))
}

fn loopback_match(registered: &str, requested: &str) -> bool {
    let (Ok(a), Ok(b)) = (registered.parse::<Uri>(), requested.parse::<Uri>()) else {
        return false;
    };
    let loopback = |uri: &Uri| {
        uri.scheme_str() == Some("http") && matches!(uri.host(), Some("127.0.0.1" | "[::1]"))
    };
    let no_credentials = |uri: &Uri| uri.authority().is_some_and(|a| !a.as_str().contains('@'));
    loopback(&a)
        && loopback(&b)
        && no_credentials(&b)
        && a.host() == b.host()
        && a.path_and_query() == b.path_and_query()
        && !requested.contains('#')
}

/// The scopes of the `scope` parameter that this server understands, in request order, without
/// duplicates. The others are ignored.
#[must_use]
pub fn scopes(params: &Params) -> Vec<String> {
    let mut scopes: Vec<String> = Vec::new();
    for scope in params.get("scope").unwrap_or_default().split(' ') {
        if SUPPORTED_SCOPES.contains(&scope) && !scopes.iter().any(|s| s == scope) {
            scopes.push(scope.to_owned());
        }
    }
    scopes
}

/// The access-token audience: the RFC 8707 `resource` if sent, otherwise the client's only
/// audience, otherwise the client ID.
///
/// # Errors
///
/// `invalid_target` when the resource is not one of the client's audiences, when several are
/// sent, or when none is sent and the client has several (RFC 9068 §3).
pub fn audience(params: &Params, client: &Client) -> Result<String, OAuthError> {
    let target = |description| OAuthError::new(ErrorCode::InvalidTarget, description);
    match (params.resources(), client.audiences.as_slice()) {
        ([], []) => Ok(client.id.clone()),
        ([], [only]) => Ok(only.clone()),
        ([], _) => Err(target(
            "This client has several audiences. Choose one with the resource parameter.",
        )),
        ([resource], allowed) if allowed.contains(resource) => Ok(resource.clone()),
        ([_], _) => Err(target(
            "This resource is not one of the client's audiences.",
        )),
        (..) => Err(target("Send one resource parameter, not several.")),
    }
}

/// Whether a sign-in to `client` can have `audience`: one of its audiences, or the client ID when
/// it has none. The same rule as [`audience`], for a request that was accepted earlier.
#[must_use]
pub fn has_audience(client: &Client, audience: &str) -> bool {
    if client.audiences.is_empty() {
        audience == client.id
    } else {
        client.audiences.iter().any(|allowed| allowed == audience)
    }
}

/// Validates an authorization request against its client.
///
/// `client` is `None` when the `client_id` is unknown.
///
/// # Errors
///
/// [`Rejection::Local`] when the client or redirect URI is missing, unknown or unregistered;
/// [`Rejection::Redirect`] for everything else.
#[expect(
    clippy::too_many_lines,
    reason = "the checks follow RFC 6749 §4.1.2.1 in order; splitting them would hide that order"
)]
pub fn validate(
    params: &Params,
    client: Option<&Client>,
) -> Result<AuthorizationRequest, Rejection> {
    let local = |d| Rejection::Local(OAuthError::new(ErrorCode::InvalidRequest, d));
    let client = client.ok_or_else(|| local("The client_id is missing or not registered."))?;
    if !client.allows(GrantType::AuthorizationCode) {
        return Err(Rejection::Local(OAuthError::new(
            ErrorCode::UnauthorizedClient,
            "This client does not use the authorization code grant.",
        )));
    }
    let redirect_uri = params
        .get("redirect_uri")
        .ok_or_else(|| local("The redirect_uri parameter is missing."))?;
    if !redirect_uri_allowed(client, redirect_uri) {
        return Err(local("This redirect_uri is not registered for the client."));
    }

    let state = params.get("state").map(str::to_owned);
    let reject = |error, description| Rejection::Redirect {
        redirect_uri: redirect_uri.to_owned(),
        state: state.clone(),
        error: OAuthError::new(error, description),
    };

    if params.get("request").is_some() {
        return Err(reject(
            ErrorCode::RequestNotSupported,
            "Request objects (the request parameter) are not supported.",
        ));
    }
    if params.get("registration").is_some() {
        return Err(reject(
            ErrorCode::RegistrationNotSupported,
            "The registration parameter is not supported.",
        ));
    }
    match params.get("response_type") {
        Some("code") => {}
        Some(_) => {
            return Err(reject(
                ErrorCode::UnsupportedResponseType,
                "Only response_type=code is supported.",
            ));
        }
        None => {
            return Err(reject(
                ErrorCode::InvalidRequest,
                "The response_type parameter is missing.",
            ));
        }
    }
    if params.get("response_mode").is_some_and(|m| m != "query") {
        return Err(reject(
            ErrorCode::InvalidRequest,
            "Only response_mode=query is supported.",
        ));
    }

    // PKCE is required for every client (RFC 9700 §2.1.1), S256 only (OAuth 2.1).
    let Some(code_challenge) = params.get("code_challenge") else {
        return Err(reject(
            ErrorCode::InvalidRequest,
            "The code_challenge parameter is missing. PKCE with S256 is required.",
        ));
    };
    if params.get("code_challenge_method") != Some("S256") {
        return Err(reject(
            ErrorCode::InvalidRequest,
            "Set code_challenge_method to S256.",
        ));
    }
    if !pkce::valid_s256_challenge(code_challenge) {
        return Err(reject(
            ErrorCode::InvalidRequest,
            "The code_challenge is not an S256 challenge (43 base64url characters).",
        ));
    }

    let scopes = scopes(params);
    let audience =
        audience(params, client).map_err(|error| reject(error.error, error.error_description))?;

    let prompts: Vec<&str> = params
        .get("prompt")
        .map_or_else(Vec::new, |p| p.split(' ').collect());
    if prompts.contains(&"none") {
        if prompts.len() > 1 {
            return Err(reject(
                ErrorCode::InvalidRequest,
                "prompt=none cannot be combined with other prompt values.",
            ));
        }
        // There is no single sign-on session that could satisfy a silent sign-in, so it always
        // needs interaction (OIDC Core §3.1.2.1).
        return Err(reject(
            ErrorCode::LoginRequired,
            "The user must sign in interactively; prompt=none is not supported.",
        ));
    }

    let max_age = match params.get("max_age") {
        None => None,
        Some(value) => match value.parse::<u64>() {
            Ok(age) => Some(age),
            Err(_) => {
                return Err(reject(
                    ErrorCode::InvalidRequest,
                    "Set max_age to a whole number of seconds, 0 or more.",
                ));
            }
        },
    };

    Ok(AuthorizationRequest {
        client_id: client.id.clone(),
        client_uid: client.uid.clone(),
        redirect_uri: redirect_uri.to_owned(),
        scopes,
        state,
        nonce: params.get("nonce").map(str::to_owned),
        code_challenge: code_challenge.to_owned(),
        audience,
        force_login: prompts.contains(&"login") || max_age == Some(0),
        max_age,
        login_hint: params.get("login_hint").map(str::to_owned),
    })
}

/// A pending sign-in, sealed into the flow cookie.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Flow {
    /// What the sign-in is for.
    pub pending: Pending,
    /// When the flow expires.
    pub expires_at: UnixTime,
}

/// What a sign-in is for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Pending {
    /// An authorization request: the sign-in ends with a code for the client.
    Code(AuthorizationRequest),
    /// A device grant whose `user_code` the user entered: the sign-in ends with the user's
    /// approval or denial (RFC 8628 §3.3).
    Device(PendingGrant),
}

impl Flow {
    /// The client the user signs in to.
    #[must_use]
    pub fn client_id(&self) -> &str {
        match &self.pending {
            Pending::Code(request) => &request.client_id,
            Pending::Device(grant) => &grant.request.client_id,
        }
    }

    /// OIDC `login_hint`. A device authorization request has none.
    #[must_use]
    pub fn login_hint(&self) -> Option<&str> {
        match &self.pending {
            Pending::Code(request) => request.login_hint.as_deref(),
            Pending::Device(_) => None,
        }
    }
}

/// The authenticated user, as established by a sign-in method (a passkey or an upstream
/// account).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Authentication {
    /// `User` object name.
    pub user: String,
    /// UID of that `User`. The token endpoint issues tokens only to a `User` with this UID.
    pub subject: String,
    /// When the user authenticated.
    pub auth_time: UnixTime,
    /// Authentication methods (RFC 8176).
    pub amr: Vec<String>,
    /// `Credential` object name used, so removing it revokes what this sign-in issued.
    pub credential: Option<String>,
    /// That credential's `<uid>/<generation>` as it was checked. The grant is valid only while
    /// the credential is still that one.
    pub credential_version: Option<String>,
    /// Whether the authenticator verified the user (WebAuthn UV).
    pub user_verified: bool,
    /// Whether the user signed in with a passkey whose authenticator reported BE unset.
    pub device_bound: bool,
}

/// Builds the redirect for a successful or failed response, with `iss` (RFC 9207).
#[must_use]
pub fn response_location(
    redirect_uri: &str,
    pairs: &[(&str, &str)],
    state: Option<&str>,
    issuer: &str,
) -> String {
    let mut query = form_urlencoded::Serializer::new(String::new());
    query.extend_pairs(pairs);
    if let Some(state) = state {
        query.append_pair("state", state);
    }
    query.append_pair("iss", issuer);
    let separator = if redirect_uri.contains('?') { '&' } else { '?' };
    format!("{redirect_uri}{separator}{}", query.finish())
}

#[cfg(test)]
mod tests {
    use zeabur_identity_api::client::ClientType;

    use super::*;

    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    fn client(audiences: &[&str]) -> Client {
        Client {
            uid: "uid-client".into(),
            grant_types: vec![GrantType::AuthorizationCode, GrantType::DeviceCode],
            id: "kubectl".into(),
            display_name: None,
            kind: ClientType::Public,
            redirect_uris: vec![
                "http://127.0.0.1:8000/".into(),
                "https://app.example.com/cb?x=1".into(),
            ],
            audiences: audiences.iter().map(|a| (*a).into()).collect(),
            secret_hash: None,
            id_token_alg: zeabur_identity_keys::Algorithm::Es384,
            home_url: None,
        }
    }

    fn params(extra: &str) -> Params {
        let base = format!(
            "client_id=kubectl&redirect_uri=http%3A%2F%2F127.0.0.1%3A8000%2F&response_type=code&scope=openid%20groups%20unknown%20openid&state=s1&code_challenge={CHALLENGE}&code_challenge_method=S256"
        );
        Params::parse(format!("{base}{extra}").as_bytes()).unwrap()
    }

    fn redirected(result: Result<AuthorizationRequest, Rejection>) -> ErrorCode {
        match result {
            Err(Rejection::Redirect { error, state, .. }) => {
                assert_eq!(state.as_deref(), Some("s1"));
                error.error
            }
            other => panic!("expected a redirected error, got {other:?}"),
        }
    }

    #[test]
    fn accepts_a_valid_request() {
        let request = validate(&params(""), Some(&client(&["kubernetes"]))).unwrap();
        assert_eq!(request.scopes, ["openid", "groups"]);
        assert_eq!(request.audience, "kubernetes");
        assert!(request.is_openid());
        assert!(!request.force_login);
    }

    #[test]
    fn redirect_uri_rules() {
        let c = client(&[]);
        assert!(redirect_uri_allowed(&c, "http://127.0.0.1:8000/"));
        assert!(
            redirect_uri_allowed(&c, "http://127.0.0.1:53211/"),
            "any loopback port"
        );
        assert!(!redirect_uri_allowed(&c, "http://127.0.0.1:53211/other"));
        assert!(!redirect_uri_allowed(&c, "http://localhost:8000/"));
        assert!(!redirect_uri_allowed(&c, "http://u@127.0.0.1:1/"));
        assert!(redirect_uri_allowed(&c, "https://app.example.com/cb?x=1"));
        assert!(!redirect_uri_allowed(&c, "https://app.example.com/cb?x=2"));
        assert!(!redirect_uri_allowed(
            &c,
            "https://app.example.com/cb?x=1#f"
        ));
        assert!(!redirect_uri_allowed(
            &c,
            "https://app.example.com:443/cb?x=1"
        ));
    }

    #[test]
    fn untrusted_client_or_redirect_is_never_redirected() {
        assert!(matches!(
            validate(&params(""), None),
            Err(Rejection::Local(_))
        ));
        let p =
            Params::parse(b"client_id=kubectl&redirect_uri=https%3A%2F%2Fevil.example%2F").unwrap();
        assert!(matches!(
            validate(&p, Some(&client(&[]))),
            Err(Rejection::Local(_))
        ));
    }

    #[test]
    fn errors_are_redirected_with_state() {
        let c = client(&["kubernetes", "other"]);
        assert_eq!(
            redirected(validate(&params("&resource=nope"), Some(&c))),
            ErrorCode::InvalidTarget
        );
        assert_eq!(
            redirected(validate(&params(""), Some(&c))),
            ErrorCode::InvalidTarget,
            "ambiguous"
        );
        assert_eq!(
            redirected(validate(
                &params("&resource=kubernetes&resource=other"),
                Some(&c),
            )),
            ErrorCode::InvalidTarget
        );
        let c = client(&[]);
        assert_eq!(
            redirected(validate(&params("&prompt=none"), Some(&c))),
            ErrorCode::LoginRequired
        );
        assert_eq!(
            redirected(validate(&params("&prompt=none%20login"), Some(&c))),
            ErrorCode::InvalidRequest
        );
        assert_eq!(
            redirected(validate(&params("&request=eyJ"), Some(&c))),
            ErrorCode::RequestNotSupported
        );
        assert_eq!(
            redirected(validate(&params("&max_age=-1"), Some(&c))),
            ErrorCode::InvalidRequest
        );
        assert_eq!(
            redirected(validate(&params("&response_mode=fragment"), Some(&c),)),
            ErrorCode::InvalidRequest
        );
        let no_pkce = Params::parse(
            b"client_id=kubectl&redirect_uri=http%3A%2F%2F127.0.0.1%3A8000%2F&response_type=code&state=s1",
        )
        .unwrap();
        assert_eq!(
            redirected(validate(&no_pkce, Some(&c))),
            ErrorCode::InvalidRequest
        );
        let plain = Params::parse(
            format!("client_id=kubectl&redirect_uri=http%3A%2F%2F127.0.0.1%3A8000%2F&response_type=code&state=s1&code_challenge={CHALLENGE}&code_challenge_method=plain").as_bytes(),
        )
        .unwrap();
        assert_eq!(
            redirected(validate(&plain, Some(&c))),
            ErrorCode::InvalidRequest
        );
        let token = Params::parse(
            format!("client_id=kubectl&redirect_uri=http%3A%2F%2F127.0.0.1%3A8000%2F&response_type=token&state=s1&code_challenge={CHALLENGE}&code_challenge_method=S256").as_bytes(),
        )
        .unwrap();
        assert_eq!(
            redirected(validate(&token, Some(&c))),
            ErrorCode::UnsupportedResponseType
        );
    }

    #[test]
    fn a_device_only_client_cannot_use_the_authorization_endpoint() {
        let mut device = client(&[]);
        device.grant_types = vec![GrantType::DeviceCode];
        match validate(&params(""), Some(&device)) {
            Err(Rejection::Local(error)) => assert_eq!(error.error, ErrorCode::UnauthorizedClient),
            other => panic!("expected a local error, got {other:?}"),
        }
    }

    #[test]
    fn audience_defaults() {
        assert_eq!(
            validate(&params(""), Some(&client(&[]))).unwrap().audience,
            "kubectl"
        );
        assert!(
            validate(&params("&max_age=0"), Some(&client(&[])))
                .unwrap()
                .force_login
        );
        assert!(
            validate(&params("&prompt=login"), Some(&client(&[])))
                .unwrap()
                .force_login
        );
    }

    #[test]
    fn an_audience_holds_as_long_as_the_client_has_it() {
        let several = client(&["kubernetes", "https://api.example.com"]);
        assert!(has_audience(&several, "kubernetes"));
        assert!(has_audience(&several, "https://api.example.com"));
        assert!(!has_audience(&several, "kubectl"));
        assert!(has_audience(&client(&[]), "kubectl"));
        assert!(!has_audience(&client(&[]), "kubernetes"));
    }

    #[test]
    fn response_location_appends_iss_and_state() {
        let location = response_location(
            "https://app.example.com/cb?x=1",
            &[("code", "a b")],
            Some("s"),
            "https://idp",
        );
        assert_eq!(
            location,
            "https://app.example.com/cb?x=1&code=a+b&state=s&iss=https%3A%2F%2Fidp"
        );
    }
}
