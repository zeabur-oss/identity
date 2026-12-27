//! The JSON steps of the device verification page (`GET /device`, RFC 8628 §3.3): enter the
//! `user_code`, see what the device asks for, and approve or deny. The protocol side is in
//! [`zeabur_identity_oauth::device_flow`].
//!
//! - `POST /device/code` looks the code up, at most [`SOURCE_FAILURES`] misses per address and
//!   [`GLOBAL_FAILURES`] in all per [`FAILURE_WINDOW`] (§5.1), and starts the sign-in.
//! - `POST /device/approval` takes the approval ticket from the page's fragment and returns what
//!   the page shows: the client, the audience, the `user_code` and who signed in (§5.4).
//! - `POST /device/decision` records the decision. Only the first one counts.
//!
//! [`SOURCE_FAILURES`]: zeabur_identity_oauth::device::SOURCE_FAILURES
//! [`GLOBAL_FAILURES`]: zeabur_identity_oauth::device::GLOBAL_FAILURES
//! [`FAILURE_WINDOW`]: zeabur_identity_oauth::device::FAILURE_WINDOW

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Response;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use zeabur_identity_oauth::device_flow::{self, Begin};
use zeabur_identity_oauth::endpoints::login;
use zeabur_identity_store::Directory as _;

use crate::device::Requester;
use crate::problem::Problem;
use crate::request::{Body, SameOrigin};
use crate::{Backend, Shared, json};

const CODE_NOT_FOUND: Problem = Problem::new(
    StatusCode::BAD_REQUEST,
    "device-code-not-found",
    "No pending device sign-in has this code.",
)
.detail(|m| m.device_code_not_found);
const CODE_HELD: Problem = Problem::new(
    StatusCode::TOO_MANY_REQUESTS,
    "device-code-held",
    "Too many wrong codes. Try again later.",
)
.detail(|m| m.device_code_held);
const REQUEST_ENDED: Problem = Problem::new(
    StatusCode::BAD_REQUEST,
    "device-request-ended",
    "The device sign-in expired or was already decided.",
)
.detail(|m| m.device_request_ended);

/// The code the user typed.
#[derive(Deserialize, JsonSchema)]
pub(crate) struct CodeRequest {
    /// As typed: case, spaces and dashes do not matter.
    user_code: String,
}

/// Where the sign-in continues.
#[derive(Serialize, JsonSchema)]
pub(crate) struct CodeAccepted {
    redirect_to: String,
}

/// The approval ticket from the page's fragment.
#[derive(Deserialize, JsonSchema)]
pub(crate) struct ApprovalRequest {
    approval: String,
}

/// What the device asks for, as the page shows it before the user decides.
#[derive(Serialize, JsonSchema)]
pub(crate) struct DeviceRequest {
    /// The client's display name.
    client: String,
    /// The access-token audience.
    audience: String,
    /// The `user_code`, for the user to compare with the device.
    user_code: String,
    /// The username of who signed in.
    username: String,
}

/// The user's decision.
#[derive(Deserialize, JsonSchema)]
pub(crate) struct DecisionRequest {
    approval: String,
    approve: bool,
}

/// The decision was recorded.
#[derive(Serialize, JsonSchema)]
pub(crate) struct Decided {
    approved: bool,
}

/// `POST /device/code`: starts the sign-in for the device whose `user_code` was entered.
pub(crate) async fn enter<B: Backend>(
    State(service): State<Shared<B>>,
    headers: HeaderMap,
    requester: Requester,
    request: Result<Body<SameOrigin, CodeRequest>, Problem>,
) -> Result<Response, Problem> {
    let Body(SameOrigin, request) = request?;
    let begin = device_flow::begin(&service.oauth, &request.user_code, requester.ip)
        .map_err(|_server| Problem::internal("sealing the device flow failed"))?;
    let reason = match begin {
        Begin::SignIn {
            sealed_flow,
            max_age,
        } => {
            let (redirect_to, cookies) = login(&headers, &sealed_flow, max_age)
                .map_err(|_error| Problem::internal("invalid device flow"))?;
            let mut response = json(StatusCode::OK, &CodeAccepted { redirect_to });
            for cookie in cookies {
                response.headers_mut().append(header::SET_COOKIE, cookie);
            }
            return Ok(response);
        }
        Begin::NotFound => "not_found",
        Begin::Held => "held",
    };
    tracing::warn!(
        target: "zeabur_identity::audit",
        event = "oauth.device_user_code",
        outcome = "failure",
        reason,
        client_ip = requester.ip.map(|ip| ip.to_string()),
        "device user code not accepted"
    );
    Err(if matches!(begin, Begin::Held) {
        CODE_HELD
    } else {
        CODE_NOT_FOUND
    })
}

/// `POST /device/approval`: what the device the user signed in for asks for.
pub(crate) async fn show<B: Backend>(
    State(service): State<Shared<B>>,
    request: Result<Body<SameOrigin, ApprovalRequest>, Problem>,
) -> Result<Response, Problem> {
    let Body(SameOrigin, request) = request?;
    let (approval, grant) =
        device_flow::open(&service.oauth, &request.approval).ok_or(REQUEST_ENDED)?;
    let client = service
        .oauth
        .directory
        .client(&grant.request.client_id)
        .await
        .map_err(Problem::internal)?
        .ok_or(REQUEST_ENDED)?;
    Ok(json(
        StatusCode::OK,
        &DeviceRequest {
            client: client.name().to_owned(),
            audience: grant.request.audience,
            user_code: grant.user_code,
            username: approval.authentication.user,
        },
    ))
}

/// `POST /device/decision`: approves or denies the device.
pub(crate) async fn decide<B: Backend>(
    State(service): State<Shared<B>>,
    request: Result<Body<SameOrigin, DecisionRequest>, Problem>,
) -> Result<Response, Problem> {
    let Body(SameOrigin, request) = request?;
    let approval = device_flow::decide(&service.oauth, &request.approval, request.approve)
        .await
        .map_err(|_ended| REQUEST_ENDED)?;
    tracing::info!(
        target: "zeabur_identity::audit",
        event = "oauth.device_decision",
        outcome = "success",
        decision = if request.approve { "approve" } else { "deny" },
        user = %approval.authentication.user,
        subject = %approval.authentication.subject,
        "device sign-in decided"
    );
    Ok(json(
        StatusCode::OK,
        &Decided {
            approved: request.approve,
        },
    ))
}
