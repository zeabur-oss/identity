//! Serves every page state with made-up data, for looking at the pages in a browser:
//! `cargo run -p zeabur-identity-ui --example preview`, then open <http://localhost:8090/>.
//! Add `?lang=zh-TW` or `?lang=zh-CN` to any page. A page offers a password and a passkey only, as
//! most installations do; its `many` state adds the sign-in providers.

use std::time::Duration;

use axum::Router;
use axum::extract::{Path, RawQuery};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post, put};
use serde::Deserialize;
use serde_json::json;
use zeabur_identity_ui::pages::{
    AccountView, AppLink, ErrorReason, LinkedRow, PasskeyRow, PasswordView, ProviderButton,
    SessionRow, Storage, WorkingMethod, account_page, device_page, error_page, login_page,
    notice_page, page_lang, setup_page,
};

const GITHUB: ProviderButton<'static> = ProviderButton {
    id: "github",
    label: "GitHub",
    icon: "GithubLogo",
};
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
        "/login/no-passkeys",
        "/login/ending",
        "/login/hint",
        "/login/ending-no-apps",
        "/login/github",
        "/login/many",
        "/setup",
        "/setup/github",
        "/setup/many",
        "/setup#token=preview",
        "/setup#token=admin",
        "/setup#token=used",
        "/device",
        "/device?user_code=WDJB-MJHT",
        "/device#approval=preview",
        "/linked",
        "/linked/no-apps",
        "/account",
        "/account/one",
        "/account/many",
        "/account/one-many",
        "/account/admin",
        "/account/password",
        "/account/password-session",
        "/account/password-linked",
        "/account/disabled-provider",
        "/account/no-passkeys",
        "/account/signed-out-no-passkeys",
        "/account/signed-out#notice=password-removed",
        "/account/one#notice=password-removed",
        "/account/password-only",
        "/account/no-password",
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
        "<!doctype html><title>Pages</title>
        <p>Sign in as admin with any password to try a code. Use held to see a hold.</p>
        <p>On the account page, try wrong or held for the current password, common anywhere in a new password, or 000000 in either code field. Use confirm as the current password to try a passkey prompt.</p>
        <p>On setup, choose a password with the admin token to try a code. With used, any choice asks for a new link.</p>
        <ul>{links}</ul>"
    ))
}

async fn without_passkeys(page: Response) -> Response {
    let (parts, body) = page.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, usize::MAX).await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let html = String::from_utf8_lossy(&bytes).replace(
        "</head>",
        r#"<script src="/no-passkeys.js"></script></head>"#,
    );
    Response::from_parts(parts, html.into())
}

const PENDING: Duration = Duration::from_mins(10);

async fn login(Path(state): Path<String>, RawQuery(q): RawQuery, h: HeaderMap) -> Response {
    let lang = lang(q.as_deref(), &h);
    match state.as_str() {
        "apps" => login_page(lang, None, None, &[], &APPS),
        "no-passkeys" => {
            without_passkeys(login_page(
                lang,
                Some(("Zeabur", PENDING)),
                None,
                &[],
                &APPS,
            ))
            .await
        }
        "request" => login_page(lang, Some(("Zeabur", PENDING)), None, &[], &APPS),
        // The request ends a few seconds after the page loads.
        "ending" => login_page(
            lang,
            Some(("Zeabur", Duration::from_secs(5))),
            None,
            &[],
            &APPS,
        ),
        "hint" => login_page(lang, Some(("Zeabur", PENDING)), Some("admin"), &[], &[]),
        "ending-no-apps" => login_page(
            lang,
            Some(("Zeabur", Duration::from_secs(5))),
            None,
            &[],
            &[],
        ),
        "github" => login_page(lang, Some(("Zeabur", PENDING)), None, &[GITHUB], &[]),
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

fn working_methods<'a>(view: &AccountView<'a>, linked: bool) -> Vec<WorkingMethod<'a>> {
    let passkeys = view.passkeys.iter().map(|p| WorkingMethod::Passkey(p.name));
    let accounts = view.linked.iter().map(|l| WorkingMethod::Linked(l.name));
    passkeys
        .chain(accounts.filter(|_| linked))
        .chain(view.password.map(|_| WorkingMethod::Password))
        .collect()
}

async fn account(Path(state): Path<String>, RawQuery(q): RawQuery, h: HeaderMap) -> Response {
    const PLAIN: PasswordView = PasswordView {
        authenticator: false,
        ends_session: false,
    };
    // Three passkeys, a password with an authenticator, and no provider.
    let all = AccountView {
        username: "alice",
        working_methods: &[],
        passkeys: &PASSKEYS,
        linked: &[],
        providers: &[],
        providers_held_back: false,
        password: Some(PasswordView {
            authenticator: true,
            ..PLAIN
        }),
        password_addable: false,
        passkey_confirms: true,
        sessions: &SESSIONS,
    };
    let one = AccountView {
        passkeys: &PASSKEYS[..1],
        password: None,
        password_addable: true,
        sessions: &SESSIONS[..1],
        ..all
    };
    let password_only = AccountView {
        passkeys: &[],
        password: Some(PasswordView {
            ends_session: true,
            ..PLAIN
        }),
        passkey_confirms: false,
        sessions: &PASSWORD_SESSIONS,
        ..all
    };
    let many = AccountView {
        linked: &LINKED,
        providers: &MANY_UNLINKED,
        ..all
    };
    let mut view = match state.as_str() {
        "all" => all,
        "one" => one,
        "many" => many,
        "one-many" => AccountView {
            providers: &MANY,
            ..one
        },
        "admin" => AccountView {
            providers: &MANY_UNLINKED[..1],
            providers_held_back: true,
            ..many
        },
        "password" => AccountView {
            password: Some(PLAIN),
            ..all
        },
        "password-session" => AccountView {
            password: Some(PasswordView {
                ends_session: true,
                ..PLAIN
            }),
            sessions: &PASSWORD_SESSIONS,
            ..all
        },
        "disabled-provider" => AccountView {
            linked: &LINKED,
            ..password_only
        },
        "password-linked" => AccountView {
            password: Some(PasswordView {
                ends_session: true,
                ..PLAIN
            }),
            linked: &LINKED,
            providers: &MANY_UNLINKED,
            ..password_only
        },
        "password-only" => password_only,
        // The settings allow no password.
        "no-password" => AccountView {
            password: None,
            ..all
        },
        "no-passkeys" => {
            return without_passkeys(account_page(lang(q.as_deref(), &h), Some(many))).await;
        }
        "signed-out-no-passkeys" => {
            return without_passkeys(account_page(lang(q.as_deref(), &h), None)).await;
        }
        "signed-out" => return account_page(lang(q.as_deref(), &h), None),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    let working = working_methods(&view, state != "disabled-provider");
    view.working_methods = &working;
    account_page(lang(q.as_deref(), &h), Some(view))
}

fn linked(RawQuery(q): RawQuery, h: &HeaderMap, apps: &[AppLink<'_>]) -> Response {
    let lang = lang(q.as_deref(), h);
    let m = lang.messages();
    notice_page(lang, m.upstream_linked_title, m.upstream_linked_body, apps)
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

async fn setup_options(h: HeaderMap) -> Response {
    problem(&h, "setup-invalid")
}

/// The code `WDJB-MJHT` belongs to a waiting device; any other is unknown. The preview has no
/// sign-in, so it goes straight to the confirmation.
async fn device_code(h: HeaderMap, body: String) -> Response {
    if body.to_ascii_uppercase().contains("\"WDJB-MJHT\"") {
        ok(&json!({ "redirect_to": "/device#approval=preview" }))
    } else {
        problem(&h, "device-code-not-found")
    }
}

async fn device_decision(body: String) -> Response {
    ok(&json!({ "approved": body.contains("\"approve\":true") }))
}

fn problem(h: &HeaderMap, refusal: &str) -> Response {
    let m = lang(None, h).messages();
    let (status, detail, field) = match refusal {
        "setup-invalid" => (StatusCode::UNAUTHORIZED, m.err_setup_link.cause, None),
        "device-code-not-found" => (StatusCode::BAD_REQUEST, m.device_code_not_found, None),
        "password-held" => (StatusCode::TOO_MANY_REQUESTS, m.password_held, None),
        "held-here" => (
            StatusCode::TOO_MANY_REQUESTS,
            m.password_held_here,
            Some("current-password"),
        ),
        "current-password-wrong" => (
            StatusCode::FORBIDDEN,
            m.password_wrong,
            Some("current-password"),
        ),
        "password-weak" => (
            StatusCode::UNPROCESSABLE_ENTITY,
            m.weak_common,
            Some("new-password"),
        ),
        "code-failed" => (StatusCode::UNAUTHORIZED, m.code_failed, Some("code")),
        "new-code" => (
            StatusCode::UNPROCESSABLE_ENTITY,
            m.setup_code_failed,
            Some("new-code"),
        ),
        "reauth-required" => (StatusCode::FORBIDDEN, m.confirm_working, None),
        "code-needed" => (StatusCode::UNAUTHORIZED, m.login_code, None),
        _ => (StatusCode::UNAUTHORIZED, m.password_failed, None),
    };
    let kind = match refusal {
        "new-code" => "code-failed",
        "held-here" => "password-held",
        _ => refusal,
    };
    let next = match kind {
        "setup-invalid" => Some("new-link"),
        "code-needed" => Some("code"),
        "reauth-required" => Some("reauth"),
        _ => None,
    };
    let body = json!({
        "type": format!("urn:zeabur-identity:problem:{kind}"),
        "title": "",
        "status": status.as_u16(),
        "detail": detail,
        "field": field,
        "next": next,
        "weakness": (kind == "password-weak").then_some("common"),
    });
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

/// A change on the account page.
#[derive(Deserialize)]
struct Change {
    current: Option<String>,
    code: Option<String>,
    new: Option<String>,
    password: Option<String>,
    totp: Option<Totp>,
}

#[derive(Deserialize)]
struct Totp {
    sealed: String,
    code: String,
}

/// The username `held` shows the held-back answer, `admin` asks for a code (`000000` is wrong);
/// any other, a wrong password.
async fn login_password(h: HeaderMap, body: String) -> Response {
    let Ok(sign_in) = serde_json::from_str::<SignIn>(&body) else {
        return problem(&h, "password-failed");
    };
    match (sign_in.username.as_str(), sign_in.code) {
        ("held", _) => problem(&h, "password-held"),
        ("admin", None) => problem(&h, "code-needed"),
        ("admin", Some(_)) => problem(&h, "code-failed"),
        _ => problem(&h, "password-failed"),
    }
}

/// The setup token `admin` asks for an authenticator; any other, nothing more.
async fn setup_password_options(h: HeaderMap, body: String) -> Response {
    let Ok(options) = serde_json::from_str::<SetupOptions>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if options.token == "used" {
        return problem(&h, "setup-invalid");
    }
    let body = if options.token == "admin" {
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

async fn account_change(method: Method, h: HeaderMap, body: String) -> Response {
    let Ok(change) = serde_json::from_str::<Change>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match change.current.as_deref() {
        Some("wrong") => return problem(&h, "current-password-wrong"),
        Some("held") => return problem(&h, "held-here"),
        Some("confirm") => return problem(&h, "reauth-required"),
        _ => {}
    }
    if change.code.as_deref() == Some("000000") {
        return problem(&h, "code-failed");
    }
    if change.totp.is_some_and(|totp| totp.code == "000000") {
        return problem(&h, "new-code");
    }
    if [&change.new, &change.password]
        .into_iter()
        .flatten()
        .any(|password| password.contains("common"))
    {
        return problem(&h, "password-weak");
    }
    if method == Method::DELETE || change.new.is_some() {
        return ok(&json!({ "signed_out": false }));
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
async fn setup_password(h: HeaderMap, body: String) -> Response {
    let Ok(setup) = serde_json::from_str::<Setup>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if setup.password.contains("common") {
        return problem(&h, "password-weak");
    }
    let body = match setup.totp {
        Some(totp) if totp.code == "000000" => {
            return problem(&h, "new-code");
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

fn account_routes() -> Router {
    Router::new()
        .route(
            "/account",
            get(|q: RawQuery, h: HeaderMap| account(Path("all".to_owned()), q, h)),
        )
        .route("/account/{state}", get(account))
        .route("/account/session/password", post(login_password))
        .route("/account/reauth/options", post(login_options))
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
                .post(account_change)
                .put(account_change)
                .delete(account_change),
        )
        .route("/account/authenticator", put(account_change))
        .route("/account/recovery-codes", post(account_change))
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new()
        .route("/", get(index))
        .route(
            "/no-passkeys.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript")],
                    "delete window.PublicKeyCredential",
                )
            }),
        )
        .route(
            "/login",
            get(|RawQuery(q): RawQuery, h: HeaderMap| async move {
                login_page(lang(q.as_deref(), &h), None, None, &[], &[])
            }),
        )
        .route("/login/{state}", get(login))
        .route("/login/options", post(login_options))
        .route("/login/password", post(login_password))
        .route(
            "/setup",
            get(|RawQuery(q): RawQuery, h: HeaderMap| async move {
                setup_page(lang(q.as_deref(), &h), None, &[], &APPS)
            }),
        )
        .route(
            "/setup/github",
            get(|RawQuery(q): RawQuery, h: HeaderMap| async move {
                setup_page(lang(q.as_deref(), &h), None, &[GITHUB], &APPS)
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
        .route("/upstream/{provider}/start", post(setup_options))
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
            get(|q: RawQuery, h: HeaderMap| async move { linked(q, &h, &APPS) }),
        )
        .route(
            "/linked/no-apps",
            get(|q: RawQuery, h: HeaderMap| async move { linked(q, &h, &[]) }),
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
        .merge(account_routes())
        .merge(zeabur_identity_ui::assets::router());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:8090").await?;
    axum::serve(listener, app).await
}
