//! Serves every page state with made-up data, for looking at the pages in a browser:
//! `cargo run -p zeabur-identity-ui --example preview`, then open <http://localhost:8090/>.
//! Add `?lang=zh-TW` or `?lang=zh-CN` to any page.

use std::time::Duration;

use axum::Router;
use axum::extract::{Path, RawQuery};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post, put};
use serde::Deserialize;
use serde_json::json;
use zeabur_identity_ui::pages::{
    AccountView, AppLink, ErrorReason, LinkedRow, PasskeyRow, PasswordView, ProviderButton,
    SessionRow, Storage, account_page, device_page, error_page, login_page, notice_page, page_lang,
    setup_page,
};

const GITHUB: ProviderButton<'static> = ProviderButton {
    id: "github",
    label: "GitHub",
    icon: "GithubLogo",
};
const PROVIDERS: [ProviderButton<'static>; 1] = [GITHUB];
/// Several providers of any kind, one with a display name at the 64-character limit.
const MANY: [ProviderButton<'static>; 4] = [
    ProviderButton {
        id: "keycloak",
        label: "Company SSO",
        icon: "SignIn",
    },
    GITHUB,
    ProviderButton {
        id: "google",
        label: "Google",
        icon: "GoogleLogo",
    },
    ProviderButton {
        id: "partners",
        label: "Partner Directory for Contractors and External Collaborators, EU",
        icon: "SignIn",
    },
];
/// `MANY` without GitHub, which `LINKED` links already.
const MANY_UNLINKED: [ProviderButton<'static>; 3] = [MANY[0], MANY[2], MANY[3]];
const LINKED: [LinkedRow<'static>; 1] = [LinkedRow {
    name: "cred-github",
    provider: GITHUB,
    linked: Some(1_791_500_000),
}];
const APPS: [AppLink<'static>; 2] = [
    AppLink {
        name: "Zeabur",
        url: "https://zeabur.example.com/",
    },
    AppLink {
        name: "Grafana",
        url: "https://grafana.example.com/",
    },
];
const REASONS: [(&str, ErrorReason, &str); 16] = [
    (
        "admin-needs-passkey",
        ErrorReason::AdminNeedsPasskey,
        "admin_needs_passkey (github)",
    ),
    (
        "request-expired",
        ErrorReason::RequestExpired,
        "invalid_request_uri: The request_uri is invalid, expired, or already used. Start the sign-in again.",
    ),
    (
        "state-mismatch",
        ErrorReason::StateMismatch,
        "invalid_state (github)",
    ),
    (
        "malformed",
        ErrorReason::MalformedRequest,
        "invalid_request: A parameter appears more than once. Send each parameter once.",
    ),
    (
        "unknown-client",
        ErrorReason::UnknownClient,
        "invalid_request: The client_id is missing or not registered.",
    ),
    (
        "redirect-uri",
        ErrorReason::RedirectUri,
        "invalid_request: This redirect_uri is not registered for the client.",
    ),
    (
        "provider-denied",
        ErrorReason::ProviderDenied,
        "provider_denied (github)",
    ),
    (
        "provider-failed",
        ErrorReason::ProviderFailed,
        "provider_verification_failed (google)",
    ),
    (
        "clock-skew",
        ErrorReason::ClockSkew,
        "provider_verification_failed (google): the provider's ID token is not valid: expired",
    ),
    (
        "not-linked",
        ErrorReason::AccountNotLinked,
        "account_unlinked (github)",
    ),
    (
        "already-linked",
        ErrorReason::AccountAlreadyLinked,
        "account_already_linked (github)",
    ),
    (
        "account-session",
        ErrorReason::AccountSessionEnded,
        "session_mismatch (github)",
    ),
    (
        "user-unavailable",
        ErrorReason::UserUnavailable,
        "user_unavailable (google)",
    ),
    (
        "setup-link",
        ErrorReason::SetupLinkInvalid,
        "setup_already_used (github)",
    ),
    (
        "server",
        ErrorReason::ServerError,
        "server_error: Internal error. Try again.",
    ),
    (
        "other",
        ErrorReason::Other,
        "unsupported_response_type: Only response_type=code is supported.",
    ),
];

fn lang(query: Option<&str>, headers: &HeaderMap) -> zeabur_identity_ui::i18n::Lang {
    page_lang(query, headers)
}

async fn index() -> Html<String> {
    let pages = [
        "/login",
        "/login/apps",
        "/login/request",
        "/login/ending",
        "/login/hint",
        "/login/no-providers",
        "/login/many",
        "/setup",
        "/setup/many",
        "/setup#token=preview",
        "/device",
        "/device?user_code=WDJB-MJHT",
        "/device#approval=preview",
        "/linked",
        "/account",
        "/account/one",
        "/account/linked",
        "/account/admin",
        "/account/password",
        "/account/password-only",
        "/account/signed-out",
    ]
    .map(String::from);
    let errors = REASONS.iter().map(|(name, ..)| format!("/error/{name}"));
    let mut links = String::new();
    for path in pages.into_iter().chain(errors) {
        for part in ["<li><a href=\"", &path, "\">", &path, "</a></li>"] {
            links.push_str(part);
        }
    }
    Html(format!(
        "<!doctype html><title>Pages</title><ul>{links}</ul>"
    ))
}

const PENDING: Duration = Duration::from_mins(10);

async fn login(Path(state): Path<String>, RawQuery(q): RawQuery, h: HeaderMap) -> Response {
    let lang = lang(q.as_deref(), &h);
    match state.as_str() {
        "apps" => login_page(lang, None, None, &PROVIDERS, &APPS),
        "request" => login_page(lang, Some(("Zeabur", PENDING)), None, &PROVIDERS, &APPS),
        // The request ends a few seconds after the page loads.
        "ending" => login_page(
            lang,
            Some(("Zeabur", Duration::from_secs(5))),
            None,
            &PROVIDERS,
            &APPS,
        ),
        "hint" => login_page(
            lang,
            Some(("Zeabur", PENDING)),
            Some("admin"),
            &PROVIDERS,
            &[],
        ),
        "no-providers" => login_page(lang, Some(("Zeabur", PENDING)), None, &[], &[]),
        "many" => login_page(lang, Some(("Zeabur", PENDING)), None, &MANY, &[]),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

const PASSKEYS: [PasskeyRow<'static>; 3] = [
    PasskeyRow {
        name: "cred-1",
        label: Some("Work laptop"),
        added: Some(1_790_000_000),
        last_used: Some(1_792_000_000),
        storage: Storage::Synced,
        this_device: true,
    },
    PasskeyRow {
        name: "cred-2",
        label: Some("YubiKey 5 on the office keyring, the blue one"),
        added: Some(1_780_000_000),
        last_used: None,
        storage: Storage::OneDevice,
        this_device: false,
    },
    PasskeyRow {
        name: "cred-3",
        label: None,
        added: None,
        last_used: None,
        storage: Storage::Unknown,
        this_device: false,
    },
];
const SESSIONS: [SessionRow<'static>; 3] = [
    SessionRow {
        name: "s-1",
        app: None,
        signed_in: 1_792_000_000,
        credential: Some("Apple Passwords"),
        current: true,
    },
    SessionRow {
        name: "g-1",
        app: Some("Grafana"),
        signed_in: 1_791_000_000,
        credential: Some("YubiKey 5 on the office keyring, the blue one"),
        current: false,
    },
    SessionRow {
        name: "g-2",
        app: Some("kubectl"),
        signed_in: 1_790_500_000,
        credential: None,
        current: false,
    },
];
/// The sessions of a user who signed in with a password: the current one names no passkey.
const PASSWORD_SESSIONS: [SessionRow<'static>; 2] = [
    SessionRow {
        name: "s-1",
        app: None,
        signed_in: 1_792_000_000,
        credential: None,
        current: true,
    },
    SessionRow {
        name: "g-2",
        app: Some("kubectl"),
        signed_in: 1_790_500_000,
        credential: None,
        current: false,
    },
];

async fn account(Path(state): Path<String>, RawQuery(q): RawQuery, h: HeaderMap) -> Response {
    let lang = lang(q.as_deref(), &h);
    let view = |passkeys, linked: &'static [LinkedRow<'static>], admin| AccountView {
        username: "admin",
        passkeys,
        linked,
        providers: if linked.is_empty() {
            &MANY
        } else {
            &MANY_UNLINKED
        },
        providers_held_back: admin,
        password: admin.then_some(PasswordView {
            authenticator: true,
        }),
        password_addable: !admin,
        passkey_confirms: true,
        sessions: &SESSIONS,
    };
    match state.as_str() {
        "all" => account_page(lang, Some(view(&PASSKEYS, &[], false))),
        "one" => account_page(lang, Some(view(&PASSKEYS[..1], &[], false))),
        "linked" => account_page(lang, Some(view(&PASSKEYS[..1], &LINKED, false))),
        "admin" => account_page(lang, Some(view(&PASSKEYS[..1], &LINKED, true))),
        "password" => {
            let mut view = view(&PASSKEYS[..1], &[], false);
            view.password = Some(PasswordView {
                authenticator: false,
            });
            view.password_addable = false;
            account_page(lang, Some(view))
        }
        "password-only" => {
            let mut view = view(&[], &LINKED, false);
            view.password = Some(PasswordView {
                authenticator: false,
            });
            view.password_addable = false;
            view.passkey_confirms = false;
            view.sessions = &PASSWORD_SESSIONS;
            account_page(lang, Some(view))
        }
        "only-password" => {
            let mut view = view(&[], &[], false);
            view.password = Some(PasswordView {
                authenticator: false,
            });
            view.password_addable = false;
            view.passkey_confirms = false;
            view.sessions = &PASSWORD_SESSIONS;
            account_page(lang, Some(view))
        }
        "signed-out" => account_page(lang, None),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

/// A challenge the browser can wait on for passkey autofill; nothing ever completes it.
async fn login_options() -> Response {
    (
        [(header::CONTENT_TYPE, "application/json")],
        json!({
            "publicKey": {
                "challenge": "AAAAAAAAAAAAAAAAAAAAAA",
                "timeout": 600_000,
                "rpId": "localhost",
                "userVerification": "required",
            }
        })
        .to_string(),
    )
        .into_response()
}

async fn setup_options() -> Response {
    problem(StatusCode::BAD_REQUEST, "setup-invalid", None)
}

/// The code `WDJB-MJHT` belongs to a waiting device; any other is unknown. The preview has no
/// sign-in, so it goes straight to the confirmation.
async fn device_code(body: String) -> Response {
    if body.to_ascii_uppercase().contains("\"WDJB-MJHT\"") {
        ok(&json!({ "redirect_to": "/device#approval=preview" }))
    } else {
        problem(StatusCode::BAD_REQUEST, "device-code-not-found", None)
    }
}

async fn device_decision(body: String) -> Response {
    ok(&json!({ "approved": body.contains("\"approve\":true") }))
}

fn problem(status: StatusCode, kind: &str, weakness: Option<&str>) -> Response {
    let kind = format!("urn:zeabur-identity:problem:{kind}");
    let status_code = status.as_u16();
    let body = weakness.map_or_else(
        || json!({ "type": kind, "title": "", "status": status_code }),
        |weakness| json!({ "type": kind, "title": "", "status": status_code, "weakness": weakness }),
    );
    (
        status,
        [(header::CONTENT_TYPE, "application/problem+json")],
        body.to_string(),
    )
        .into_response()
}

#[derive(Deserialize)]
struct SignIn {
    username: String,
    #[serde(default)]
    code: Option<String>,
}

#[derive(Deserialize)]
struct SetupOptions {
    token: String,
}

#[derive(Deserialize)]
struct Setup {
    password: String,
    #[serde(default)]
    totp: Option<Totp>,
}

#[derive(Deserialize)]
struct Totp {
    sealed: String,
    code: String,
}

/// The username `held` shows the held-back answer, `admin` asks for a code (`000000` is wrong);
/// any other, a wrong password.
async fn login_password(body: String) -> Response {
    let Ok(sign_in) = serde_json::from_str::<SignIn>(&body) else {
        return problem(StatusCode::UNAUTHORIZED, "password-failed", None);
    };
    match (sign_in.username.as_str(), sign_in.code) {
        ("held", _) => problem(StatusCode::TOO_MANY_REQUESTS, "password-held", None),
        ("admin", None) => problem(StatusCode::UNAUTHORIZED, "code-needed", None),
        ("admin", Some(_)) => problem(StatusCode::UNAUTHORIZED, "code-failed", None),
        _ => problem(StatusCode::UNAUTHORIZED, "password-failed", None),
    }
}

/// The setup token `admin` asks for an authenticator; any other, nothing more.
async fn setup_password_options(body: String) -> Response {
    let admin = serde_json::from_str::<SetupOptions>(&body).is_ok_and(|o| o.token == "admin");
    let body = if admin {
        json!({ "totp": enrolment() })
    } else {
        json!({ "totp": null })
    };
    ok(&body)
}

/// A new authenticator for the admin.
fn enrolment() -> impl serde::Serialize {
    let uri = "otpauth://totp/identity.example.com:admin?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=identity.example.com&algorithm=SHA1&digits=6&period=30";
    let (size, path) = qr(uri);
    json!({
        "secret": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
        "secret_display": "JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP",
        "uri": uri,
        "qr": { "size": size, "path": path },
        "sealed": "preview",
    })
}

fn ok(body: &impl serde::Serialize) -> Response {
    let Ok(body) = serde_json::to_string(body) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        body,
    )
        .into_response()
}

const RECOVERY_CODES: [&str; 10] = [
    "k7qd-m2xa-p4tn",
    "v3hc-q9ze-w6rb",
    "f2ny-t8ks-c5mj",
    "x4pw-d7gh-n2qe",
    "b6rt-z3vf-j8kc",
    "m5ea-h2wq-y7tp",
    "s9jc-k4nd-r3xb",
    "g8tz-p6ma-e2hw",
    "q3wv-c7yj-t5fn",
    "d2kb-x8re-h6sq",
];

/// The account page's changes that show recovery codes; a code of `000000` is wrong.
async fn account_codes(body: String) -> Response {
    if body.contains("\"000000\"") {
        return problem(StatusCode::UNPROCESSABLE_ENTITY, "code-failed", None);
    }
    ok(&json!({ "recovery_codes": RECOVERY_CODES }))
}

/// A QR code as one SVG path, as the server draws it.
fn qr(text: &str) -> (usize, String) {
    use std::fmt::Write as _;
    let Ok(code) = qrcode::QrCode::new(text.as_bytes()) else {
        return (0, String::new());
    };
    let width = code.width();
    let mut path = String::new();
    for (y, row) in code.to_colors().chunks(width).enumerate() {
        for (x, color) in row.iter().enumerate() {
            if *color == qrcode::Color::Dark
                && write!(path, "M{} {}h1v1h-1z", x + 4, y + 4).is_err()
            {
                path.clear();
            }
        }
    }
    (width + 8, path)
}

/// A password with the word `common` in it is refused as common, the code `000000` is wrong; any
/// other is set, with recovery codes when a code came with it.
async fn setup_password(body: String) -> Response {
    let Ok(setup) = serde_json::from_str::<Setup>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if setup.password.contains("common") {
        return problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            "password-weak",
            Some("common"),
        );
    }
    let body = match setup.totp {
        Some(totp) if totp.code == "000000" => {
            return problem(StatusCode::UNPROCESSABLE_ENTITY, "code-failed", None);
        }
        Some(totp) if totp.sealed == "preview" => json!({
            "username": "admin",
            "recovery_codes": RECOVERY_CODES,
        }),
        _ => json!({ "username": "alice" }),
    };
    (
        StatusCode::CREATED,
        [(header::CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
        .into_response()
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new()
        .route("/", get(index))
        .route(
            "/login",
            get(|RawQuery(q): RawQuery, h: HeaderMap| async move {
                login_page(lang(q.as_deref(), &h), None, None, &PROVIDERS, &[])
            }),
        )
        .route("/login/{state}", get(login))
        .route("/login/options", post(login_options))
        .route("/login/password", post(login_password))
        .route(
            "/setup",
            get(|RawQuery(q): RawQuery, h: HeaderMap| async move {
                setup_page(lang(q.as_deref(), &h), None, &PROVIDERS, &APPS)
            }),
        )
        .route(
            "/setup/many",
            get(|RawQuery(q): RawQuery, h: HeaderMap| async move {
                setup_page(lang(q.as_deref(), &h), None, &MANY, &APPS)
            }),
        )
        .route("/setup/options", post(setup_options))
        .route("/setup/password", post(setup_password))
        .route("/setup/password/options", post(setup_password_options))
        .route(
            "/account",
            get(|q: RawQuery, h: HeaderMap| account(Path("all".to_owned()), q, h)),
        )
        .route("/account/{state}", get(account))
        .route(
            "/account/password/options",
            post(|| async { ok(&json!({ "totp": enrolment() })) }),
        )
        .route(
            "/account/authenticator/options",
            post(|| async { ok(&enrolment()) }),
        )
        // `POST /account/password` adds a password; `GET` is the page state that has one.
        .route(
            "/account/password",
            get(|q: RawQuery, h: HeaderMap| account(Path("password".to_owned()), q, h))
                .post(account_codes),
        )
        .route("/account/authenticator", put(account_codes))
        .route("/account/recovery-codes", post(account_codes))
        .route(
            "/device",
            get(|RawQuery(q): RawQuery, h: HeaderMap| async move {
                let code = form_urlencoded::parse(q.as_deref().unwrap_or_default().as_bytes())
                    .find(|(key, _)| key == "user_code")
                    .map_or_default(|(_, value)| value.into_owned());
                device_page(lang(q.as_deref(), &h), &code)
            }),
        )
        .route("/device/code", post(device_code))
        .route(
            "/device/approval",
            post(|| async {
                ok(&json!({
                    "client": "kubectl",
                    "audience": "kubernetes",
                    "user_code": "WDJB-MJHT",
                    "username": "alice",
                }))
            }),
        )
        .route("/device/decision", post(device_decision))
        .route(
            "/linked",
            get(|RawQuery(q): RawQuery, h: HeaderMap| async move {
                let lang = lang(q.as_deref(), &h);
                let m = lang.messages();
                notice_page(lang, m.upstream_linked_title, m.upstream_linked_body, &APPS)
            }),
        )
        .route(
            "/error/{reason}",
            get(
                |Path(name): Path<String>, RawQuery(q): RawQuery, h: HeaderMap| async move {
                    REASONS.iter().find(|(n, ..)| *n == name).map_or_else(
                        || StatusCode::NOT_FOUND.into_response(),
                        |(_, reason, detail)| error_page(lang(q.as_deref(), &h), *reason, detail),
                    )
                },
            ),
        )
        .merge(zeabur_identity_ui::assets::router());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:8090").await?;
    axum::serve(listener, app).await
}
