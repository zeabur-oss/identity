//! Whether a sign-in still holds.
//!
//! What was true when the person signed in can change later: the user, the rule for their account
//! type, the client and its registration. Everything that continues a sign-in asks [`check`]: its
//! completion, a device approval, the exchange of a code or an approval, a refresh and the account
//! page.

use zeabur_identity_api::client::GrantType;
use zeabur_identity_core::account::{self, Method, Settings};
use zeabur_identity_store::{ACCOUNT_CLIENT, Client, Directory, NewGrant, StoreError, User};

use crate::authorize::{self, Authentication, AuthorizationRequest};
use crate::device::DeviceRequest;

/// The facts recorded at sign-in.
#[derive(Clone, Copy, Debug)]
pub enum SignIn<'a> {
    /// An authorization request.
    Code(&'a Authentication, &'a AuthorizationRequest),
    /// A device request.
    Device(&'a Authentication, &'a DeviceRequest),
    /// A refresh or account session.
    Session(&'a NewGrant),
}

/// Why a sign-in could not be confirmed.
#[derive(Debug)]
pub enum Failure {
    /// The sign-in no longer holds.
    Refused(&'static str),
    /// The directory could not be read.
    Storage(StoreError),
}

struct App<'a> {
    id: &'a str,
    uid: Option<&'a str>,
    audience: &'a str,
    grant_type: Option<GrantType>,
    redirect_uri: Option<&'a str>,
}

impl<'a> SignIn<'a> {
    fn app(self) -> Option<App<'a>> {
        Some(match self {
            Self::Code(_, request) => App {
                id: &request.client_id,
                uid: Some(&request.client_uid),
                audience: &request.audience,
                grant_type: Some(GrantType::AuthorizationCode),
                redirect_uri: Some(&request.redirect_uri),
            },
            Self::Device(_, request) => App {
                id: &request.client_id,
                uid: Some(&request.client_uid),
                audience: &request.audience,
                grant_type: Some(GrantType::DeviceCode),
                redirect_uri: None,
            },
            Self::Session(spec) if spec.client == ACCOUNT_CLIENT => return None,
            Self::Session(spec) => App {
                id: &spec.client,
                uid: spec.client_uid.as_deref(),
                audience: &spec.audience,
                grant_type: spec.grant_type,
                redirect_uri: None,
            },
        })
    }
}

/// Compares `sign_in` with the user, the settings and the client as they are now, and returns that
/// user and those settings. A refusal is logged with its reason.
///
/// The token endpoint passes the client it authenticated. Other callers pass `None`: then the
/// client is read, and its redirect URI is checked too, because the browser is sent there next.
///
/// # Errors
///
/// [`Failure::Refused`] if the sign-in no longer holds, [`Failure::Storage`] if that is unknown.
pub async fn check(
    directory: &impl Directory,
    sign_in: SignIn<'_>,
    authenticated: Option<&Client>,
) -> Result<(User, Settings), Failure> {
    let checked = compare(directory, sign_in, authenticated).await;
    if let Err(Failure::Refused(reason)) = &checked {
        let (user, client) = match sign_in {
            SignIn::Code(auth, request) => (&auth.user, &request.client_id),
            SignIn::Device(auth, request) => (&auth.user, &request.client_id),
            SignIn::Session(spec) => (&spec.user, &spec.client),
        };
        tracing::warn!(reason, %user, %client, "the sign-in no longer holds");
    }
    checked
}

async fn compare(
    directory: &impl Directory,
    sign_in: SignIn<'_>,
    authenticated: Option<&Client>,
) -> Result<(User, Settings), Failure> {
    use Failure::{Refused, Storage};

    let (name, subject, amr, device_bound) = match sign_in {
        SignIn::Code(auth, _) | SignIn::Device(auth, _) => (
            &auth.user,
            Some(auth.subject.as_str()),
            &auth.amr,
            auth.device_bound,
        ),
        SignIn::Session(spec) => (
            &spec.user,
            spec.subject.as_deref(),
            &spec.amr,
            spec.device_bound,
        ),
    };
    if let Some(app) = sign_in.app() {
        let loaded;
        let client = if let Some(client) = authenticated {
            client
        } else {
            loaded = directory
                .client(app.id)
                .await
                .map_err(Storage)?
                .ok_or(Refused("client_missing"))?;
            &loaded
        };
        if !client.matches(app.id, app.uid) {
            return Err(Refused("client_mismatch"));
        }
        if !app.grant_type.is_some_and(|grant| client.allows(grant)) {
            return Err(Refused("grant_type_removed"));
        }
        if !authorize::has_audience(client, app.audience) {
            return Err(Refused("audience_removed"));
        }
        if authenticated.is_none()
            && app
                .redirect_uri
                .is_some_and(|uri| !authorize::redirect_uri_allowed(client, uri))
        {
            return Err(Refused("redirect_uri_removed"));
        }
    }
    let user = directory
        .user(name)
        .await
        .map_err(Storage)?
        .ok_or(Refused("user_missing"))?;
    if user.name != *name || Some(user.subject.as_str()) != subject {
        return Err(Refused("user_mismatch"));
    }
    if user.disabled {
        return Err(Refused("user_disabled"));
    }
    let settings = directory.settings().await.map_err(Storage)?;
    // `swk` is only in the `amr` of a passkey sign-in, `pwd` only in that of a password. `mfa` is
    // there with a second factor, or from a provider marked as enforcing one.
    let has = |method: &str| amr.iter().any(|m| m == method);
    let method = if has("swk") {
        Method::Passkey { device_bound }
    } else if has("pwd") {
        Method::Password {
            second_factor: has("mfa"),
        }
    } else {
        Method::Upstream {
            mfa_enforced: has("mfa"),
        }
    };
    check_method(&user, settings, method)?;
    Ok((user, settings))
}

/// Checks a method against the user and settings returned by [`check`].
///
/// # Errors
///
/// [`Failure::Refused`] if the account rule excludes this method.
pub fn check_method(user: &User, settings: Settings, method: Method) -> Result<(), Failure> {
    account::allows(user.account_type, settings, method).map_err(|reason| {
        Failure::Refused(match reason {
            account::Refusal::TwoFactor => "TwoFactor",
            account::Refusal::Passkey => "Passkey",
            account::Refusal::DeviceBoundPasskey => "DeviceBoundPasskey",
        })
    })
}
