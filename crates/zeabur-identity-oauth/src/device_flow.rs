//! The HTTP side of the device authorization grant ([RFC 8628]): the device authorization endpoint
//! and the steps the verification page takes. The pending grants themselves are in
//! [`crate::device`].
//!
//! The verification page goes through three steps:
//!
//! 1. The user enters or confirms the `user_code` ([`begin`]). A pending grant with that code is
//!    sealed into the flow cookie, as `/authorize` seals a request, and the user signs in.
//! 2. When the sign-in completes,
//!    [`complete_authorization`](crate::endpoints::complete_authorization) seals an [`Approval`]
//!    ticket: who signed in, for which grant. The ticket goes in the URL fragment of the
//!    verification page, so it reaches neither the server's logs nor a `Referer`. The page shows
//!    the client, the audience and the `user_code` with it ([`open`], RFC 8628 §5.4).
//! 3. The user approves or denies ([`decide`]). Only the first decision on a grant counts.
//!
//! [RFC 8628]: https://www.rfc-editor.org/rfc/rfc8628

use std::net::IpAddr;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use zeabur_identity_api::client::GrantType;
use zeabur_identity_core::clock::{Clock, UnixTime};
use zeabur_identity_core::protocol::DEVICE_PATH;
use zeabur_identity_store::{Directory, GrantStore};

use super::AuthorizationServer;
use super::authorize::{self, Authentication, Flow, Pending};
use super::client_auth::authenticate;
use super::device::{Decision, DeviceRequest, Lookup, NotPending, PendingGrant, StartError};
use super::endpoints::{FLOW_PURPOSE, NOT_FORM, auth_failure, is_form};
use super::error::{ErrorCode, OAuthError, no_store};
use super::params::Params;
use super::standing::{self, Failure, SignIn};

/// Associated data for sealed approval tickets.
pub const APPROVAL_PURPOSE: &str = "zeabur-identity/device-approval/v1";
/// The fragment parameter of the verification page that carries the approval ticket.
pub const APPROVAL_FRAGMENT: &str = "approval";

/// RFC 8628 §3.2 device authorization response.
#[derive(Debug, Serialize)]
struct DeviceAuthorizationResponse {
    device_code: String,
    user_code: String,
    verification_uri: String,
    verification_uri_complete: String,
    expires_in: u64,
    interval: u64,
}

/// `POST /device_authorization` (RFC 8628 §3.1).
///
/// The client authenticates as at the token endpoint, and must be registered for the device grant.
/// The request takes `scope` and RFC 8707 `resource` as `/authorize` does; unknown scopes are
/// ignored. Every response carries `Cache-Control: no-store`.
pub async fn device_authorization<D: Directory, G: GrantStore, C: Clock>(
    State(server): State<Arc<AuthorizationServer<D, G, C>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !is_form(&headers) {
        return NOT_FORM.into_response();
    }
    // Repeated parameters are refused (RFC 8628 §3.1, RFC 6749 §3.2).
    let params = match Params::parse(&body) {
        Ok(params) => params,
        Err(error) => return error.into_response(),
    };
    let client = match authenticate(&server.directory, &headers, &params).await {
        Ok(client) => client,
        Err(failure) => return auth_failure(failure),
    };
    if !client.allows(GrantType::DeviceCode) {
        return OAuthError::new(
            ErrorCode::UnauthorizedClient,
            "This client does not use the device authorization grant.",
        )
        .into_response();
    }
    let audience = match authorize::audience(&params, &client) {
        Ok(audience) => audience,
        Err(error) => return error.into_response(),
    };
    let request = DeviceRequest {
        client_id: client.id.clone(),
        client_uid: client.uid.clone(),
        scopes: authorize::scopes(&params),
        audience,
    };
    let now = server.now();
    let started = match server.devices.start(request, server.lifetimes.device, now) {
        Ok(started) => started,
        Err(StartError::Full) => {
            tracing::warn!(
                target: "zeabur_identity::audit",
                event = "oauth.device_authorization",
                outcome = "failure",
                reason = "too_many_pending",
                client = %client.id,
                "too many device grants are pending"
            );
            return OAuthError::new(
                ErrorCode::TemporarilyUnavailable,
                "Too many device sign-ins are pending. Try again in a few minutes.",
            )
            .into_response();
        }
        Err(StartError::Crypto) => return OAuthError::server().into_response(),
    };
    tracing::info!(
        target: "zeabur_identity::audit",
        event = "oauth.device_authorization",
        outcome = "success",
        client = %client.id,
        "device authorization started"
    );
    let verification_uri = server.issuer.join(DEVICE_PATH);
    let mut response = axum::Json(DeviceAuthorizationResponse {
        verification_uri_complete: format!("{verification_uri}?user_code={}", started.user_code),
        verification_uri,
        device_code: started.device_code,
        user_code: started.user_code,
        expires_in: started.expires_at.as_secs().saturating_sub(now.as_secs()),
        interval: started.interval.as_secs(),
    })
    .into_response();
    no_store(&mut response);
    response
}

/// The outcome of [`begin`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Begin {
    /// A pending grant has the code: the sealed flow for the flow cookie, and its lifetime.
    SignIn {
        /// The sealed [`Flow`].
        sealed_flow: String,
        /// Seconds until it expires.
        max_age: u64,
    },
    /// No pending grant has the code.
    NotFound,
    /// Too many wrong codes; try later.
    Held,
}

/// Starts the sign-in for the `user_code` the user entered, from the client address `ip`.
///
/// # Errors
///
/// `server_error` if sealing fails.
pub fn begin<D: Directory, G: GrantStore, C: Clock>(
    server: &AuthorizationServer<D, G, C>,
    user_code: &str,
    ip: Option<IpAddr>,
) -> Result<Begin, OAuthError> {
    let now = server.now();
    let grant = match server.devices.lookup(user_code, ip, now) {
        Lookup::Found(grant) => grant,
        Lookup::NotFound => return Ok(Begin::NotFound),
        Lookup::Held => return Ok(Begin::Held),
    };
    let expires_at = now
        .saturating_add(server.lifetimes.flow)
        .min(grant.expires_at);
    let flow = Flow {
        pending: Pending::Device(grant),
        expires_at,
    };
    let sealed_flow = serde_json::to_vec(&flow)
        .ok()
        .and_then(|json| server.sealer.seal(FLOW_PURPOSE, &json).ok())
        .ok_or_else(OAuthError::server)?;
    Ok(Begin::SignIn {
        sealed_flow,
        max_age: expires_at.as_secs().saturating_sub(now.as_secs()),
    })
}

/// Who signed in to decide on which device grant, sealed into the verification page's fragment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    /// The grant's key.
    pub grant: String,
    /// Who signed in.
    pub authentication: Authentication,
    /// When the ticket expires: when the flow it ends would have, at the latest when the grant
    /// does.
    pub expires_at: UnixTime,
}

/// Seals the ticket for `authentication` deciding on `grant`, and returns the verification page's
/// location with it.
pub(crate) fn approval_location<D: Directory, G: GrantStore, C: Clock>(
    server: &AuthorizationServer<D, G, C>,
    grant: &PendingGrant,
    authentication: Authentication,
    flow_expires_at: UnixTime,
) -> Result<String, OAuthError> {
    let now = server.now();
    if server.devices.pending(&grant.id, now).is_none() {
        return Err(OAuthError::new(
            ErrorCode::InvalidRequest,
            "This code expired or was used. Start again on your device.",
        ));
    }
    let approval = Approval {
        grant: grant.id.clone(),
        authentication,
        expires_at: flow_expires_at.min(grant.expires_at),
    };
    let sealed = serde_json::to_vec(&approval)
        .ok()
        .and_then(|json| server.sealer.seal(APPROVAL_PURPOSE, &json).ok())
        .ok_or_else(OAuthError::server)?;
    Ok(format!("{DEVICE_PATH}#{APPROVAL_FRAGMENT}={sealed}"))
}

/// Opens an approval ticket and the grant it is for, if both are still valid.
#[must_use]
pub fn open<D: Directory, G: GrantStore, C: Clock>(
    server: &AuthorizationServer<D, G, C>,
    sealed: &str,
) -> Option<(Approval, PendingGrant)> {
    let approval: Approval = server
        .sealer
        .open(APPROVAL_PURPOSE, sealed)
        .and_then(|json| serde_json::from_slice(&json).ok())?;
    let now = server.now();
    if approval.expires_at <= now {
        return None;
    }
    let grant = server.devices.pending(&approval.grant, now)?;
    Some((approval, grant))
}

/// Records the decision of the user who holds the approval ticket `sealed`.
///
/// # Errors
///
/// [`NotPending`] when the ticket is forged or expired, or the grant is no longer pending.
pub async fn decide<D: Directory, G: GrantStore, C: Clock>(
    server: &AuthorizationServer<D, G, C>,
    sealed: &str,
    approve: bool,
) -> Result<Approval, NotPending> {
    let (approval, grant) = open(server, sealed).ok_or(NotPending)?;
    let decision = if approve {
        standing::check(
            &server.directory,
            SignIn::Device(&approval.authentication, &grant.request),
            None,
        )
        .await
        .map_err(|failure| {
            let reason = match failure {
                Failure::Refused(reason) => reason,
                Failure::Storage(error) => {
                    tracing::error!(%error, reason = "storage_failed", "device approval failed");
                    "storage_failed"
                }
            };
            tracing::warn!(
                target: "zeabur_identity::audit",
                event = "oauth.device_decision",
                outcome = "failure",
                reason,
                "device approval failed"
            );
            NotPending
        })?;
        Decision::Approve(approval.authentication.clone())
    } else {
        Decision::Deny
    };
    server
        .devices
        .decide(&approval.grant, decision, server.now())?;
    Ok(approval)
}
