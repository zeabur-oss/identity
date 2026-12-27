//! `GET /login`, `GET /setup` and the embedded assets: the routes in front of the page rendering
//! in [`zeabur_identity_ui`].

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::routing::get;
use zeabur_identity_core::clock::Clock;
use zeabur_identity_core::protocol::{DEVICE_PATH, SETUP_PATH};
use zeabur_identity_oauth::AuthorizationServer;
use zeabur_identity_oauth::authorize::Flow;
use zeabur_identity_oauth::endpoints::{FLOW_COOKIE, open_flow};
use zeabur_identity_store::{App, Directory, GrantStore};
use zeabur_identity_ui::pages::{
    AppLink, ErrorReason, ProviderButton, device_page, error_page, login_page, page_lang,
    setup_page,
};

use crate::upstream::provider::{Descriptor, Providers};
use crate::{cookies, selected_flow};

type Shared<D, G, C> = (Arc<AuthorizationServer<D, G, C>>, Arc<Providers>);

/// The page routes and `/assets/{name}`. The pages offer the upstream providers in `providers` at
/// the time of each request.
pub fn router<D: Directory, G: GrantStore, C: Clock>(
    server: Arc<AuthorizationServer<D, G, C>>,
    providers: Arc<Providers>,
) -> Router {
    Router::new()
        .route("/login", get(login::<D, G, C>))
        .route(SETUP_PATH, get(setup::<D, G, C>))
        .route(DEVICE_PATH, get(device))
        .with_state((server, providers))
        .merge(zeabur_identity_ui::assets::router())
}

async fn login<D: Directory, G: GrantStore, C: Clock>(
    State((server, providers)): State<Shared<D, G, C>>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let lang = page_lang(query.as_deref(), &headers);
    let params = zeabur_identity_oauth::params::Params::parse(
        query.as_deref().unwrap_or_default().as_bytes(),
    )
    .ok();
    let sealed = params
        .as_ref()
        .and_then(|p| p.get("flow"))
        .and_then(|id| selected_flow(&headers, id));
    let pending = match pending(&server, sealed).await {
        Ok(value) => value,
        Err(error) => return lookup_error(lang, &error),
    };
    // The page swaps the form for the app links once the request expires.
    let expires_in = pending.as_ref().map(|(flow, _)| {
        Duration::from_secs(
            flow.expires_at
                .as_secs()
                .saturating_sub(server.now().as_secs()),
        )
    });
    let client = pending.as_ref().map(|(_, client)| client.as_str());
    let login_hint = pending.as_ref().and_then(|(flow, _)| flow.login_hint());
    let apps = server.directory.apps();
    let descriptors = providers.descriptors();
    let buttons: Vec<ProviderButton<'_>> = descriptors.iter().map(Descriptor::button).collect();
    login_page(
        lang,
        client.zip(expires_in),
        login_hint,
        &buttons,
        &links(&apps),
    )
}

async fn setup<D: Directory, G: GrantStore, C: Clock>(
    State((server, providers)): State<Shared<D, G, C>>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let lang = page_lang(query.as_deref(), &headers);
    // A setup link has no application of its own. Offer a return only when it is unambiguous.
    let mut requests = cookies(&headers).filter_map(|(name, sealed)| {
        let id = name.strip_prefix(FLOW_COOKIE)?.strip_prefix('-')?;
        (zeabur_identity_oauth::endpoints::flow_id(sealed) == id).then_some((id, sealed))
    });
    let request = requests.next().filter(|_| requests.next().is_none());
    let pending = match pending(&server, request.map(|(_, sealed)| sealed)).await {
        Ok(value) => value,
        Err(error) => return lookup_error(lang, &error),
    };
    let apps = server.directory.apps();
    let descriptors = providers.descriptors();
    let buttons: Vec<ProviderButton<'_>> = descriptors.iter().map(Descriptor::button).collect();
    setup_page(
        lang,
        pending
            .as_ref()
            .zip(request)
            .map(|((_, client), (id, _))| (client.as_str(), id)),
        &buttons,
        &links(&apps),
    )
}

/// The longest `user_code` the page prefills; a real one has 9 characters.
const MAX_USER_CODE: usize = 32;

/// `GET /device`: the verification page (RFC 8628 §3.3), with the code from `?user_code=` in its
/// field for the user to confirm (§3.3.1).
async fn device(RawQuery(query): RawQuery, headers: HeaderMap) -> Response {
    let user_code = form_urlencoded::parse(query.as_deref().unwrap_or_default().as_bytes())
        .find(|(key, _)| key == "user_code")
        .map_or_else(String::new, |(_, value)| {
            value.chars().take(MAX_USER_CODE).collect()
        });
    device_page(page_lang(query.as_deref(), &headers), &user_code)
}

/// The sign-in request in progress in this browser and its client's name, if any.
async fn pending<D: Directory, G: GrantStore, C: Clock>(
    server: &AuthorizationServer<D, G, C>,
    sealed: Option<&str>,
) -> Result<Option<(Flow, String)>, zeabur_identity_store::StoreError> {
    let Some(flow) = sealed.and_then(|value| open_flow(server, value)) else {
        return Ok(None);
    };
    let client = server.directory.client(flow.client_id()).await?;
    Ok(client.map(|client| (flow, client.name().to_owned())))
}

fn lookup_error(
    lang: zeabur_identity_ui::i18n::Lang,
    error: &zeabur_identity_store::StoreError,
) -> Response {
    tracing::error!(reason = "client_lookup_failed", %error, "client lookup failed");
    let mut response = error_page(lang, ErrorReason::ServerError, "client_lookup_failed");
    *response.status_mut() = axum::http::StatusCode::SERVICE_UNAVAILABLE;
    response
}

/// Links for `apps`; only `https` addresses, whatever the storage holds.
pub(crate) fn links(apps: &[App]) -> Vec<AppLink<'_>> {
    apps.iter()
        .filter(|app| app.url.starts_with("https://"))
        .map(|app| AppLink {
            name: &app.name,
            url: &app.url,
        })
        .collect()
}
