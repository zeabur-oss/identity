//! Rendering the pages: sign-in, enrolment, errors and notices. Routing and the data behind each
//! page belong to the caller.

use std::time::Duration;

use askama::Template;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use time::OffsetDateTime;

use super::harden;
use super::i18n::{ErrorText, Lang, Messages};

/// An upstream identity provider as a page shows it: a "Continue with …" button, a "Link …"
/// button on the account page, or the provider of a linked account.
///
/// The account page's link button sends `id` to `POST /account/links/start`, which selects the
/// provider with that ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderButton<'a> {
    /// The provider's ID, the path segment of its routes, for example `github`.
    pub id: &'a str,
    /// Name shown on the button.
    pub label: &'a str,
    /// Icon name (see `templates/icons.html`).
    pub icon: &'static str,
}

/// An application the page offers to open, from its client's home URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppLink<'a> {
    /// The client's display name.
    pub name: &'a str,
    /// Where it opens.
    pub url: &'a str,
}

/// Commands the pages show. They run with the cluster admin's kubeconfig, on the server for a
/// single-server install, with `ZEABUR_IDENTITY_ISSUER` set as in the getting-started guide.
const SETUP_LINK_COMMAND: &str = "zeabur-identityctl setup-link --username <name>";
const RESET_COMMAND: &str = "zeabur-identityctl setup-link --username <name> --reset";
const LOGS_COMMAND: &str = "kubectl -n zeabur-identity logs deploy/zeabur-identity --tail=100";
const CLOCK_COMMAND: &str = "timedatectl status";

/// Why a sign-in stopped, as the error page explains it: a title, the cause and the next step,
/// with the raw detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorReason {
    /// The pending sign-in or pushed request expired, was used, or belongs to another browser.
    RequestExpired,
    /// An upstream provider's answer does not match this browser's pending request (`state`
    /// or the sealed cookie).
    StateMismatch,
    /// The authorization request cannot be parsed.
    MalformedRequest,
    /// The `client_id` is missing or not registered.
    UnknownClient,
    /// The `redirect_uri` is missing or not registered for the client.
    RedirectUri,
    /// The upstream provider came back without a code (cancelled or denied).
    ProviderDenied,
    /// The upstream provider could not be reached or its answer did not verify.
    ProviderFailed,
    /// The upstream ID token is expired or issued in the future: usually this server's clock.
    ClockSkew,
    /// No user is linked to the upstream account.
    AccountNotLinked,
    /// The upstream account is linked already.
    AccountAlreadyLinked,
    /// The account session that started linking ended, or the browser sent another one.
    AccountSessionEnded,
    /// The linked user is disabled or gone.
    UserUnavailable,
    /// An admin account tried to sign in with, or link, a GitHub or Google account.
    AdminNeedsPasskey,
    /// The enrolment link is invalid, used or expired.
    SetupLinkInvalid,
    /// Storage or another server-side step failed.
    ServerError,
    /// Anything else.
    Other,
}

impl ErrorReason {
    const fn text(self, m: &Messages) -> ErrorText {
        match self {
            Self::RequestExpired => m.err_request_expired,
            Self::StateMismatch => m.err_state_mismatch,
            Self::MalformedRequest => m.err_malformed,
            Self::UnknownClient => m.err_unknown_client,
            Self::RedirectUri => m.err_redirect_uri,
            Self::ProviderDenied => m.err_provider_denied,
            Self::ProviderFailed => m.err_provider_failed,
            Self::ClockSkew => m.err_clock_skew,
            Self::AccountNotLinked => m.err_account_not_linked,
            Self::AccountAlreadyLinked => m.err_account_already_linked,
            Self::AccountSessionEnded => m.err_account_session,
            Self::UserUnavailable => m.err_user_unavailable,
            Self::AdminNeedsPasskey => m.err_admin_passkey,
            Self::SetupLinkInvalid => m.err_setup_link,
            Self::ServerError => m.err_server,
            Self::Other => ErrorText {
                title: m.error_title,
                cause: "",
                next: m.error_body,
            },
        }
    }

    const fn command(self) -> Option<&'static str> {
        match self {
            Self::ProviderFailed | Self::ServerError => Some(LOGS_COMMAND),
            Self::ClockSkew => Some(CLOCK_COMMAND),
            Self::RequestExpired
            | Self::StateMismatch
            | Self::MalformedRequest
            | Self::UnknownClient
            | Self::RedirectUri
            | Self::ProviderDenied
            | Self::AccountNotLinked
            | Self::AccountAlreadyLinked
            | Self::AccountSessionEnded
            | Self::UserUnavailable
            | Self::AdminNeedsPasskey
            | Self::SetupLinkInvalid
            | Self::Other => None,
        }
    }
}

#[derive(Template)]
#[template(path = "login.html")]
struct LoginPage<'a> {
    lang: Lang,
    langs: &'static [Lang],
    m: &'static Messages,
    client: Option<&'a str>,
    /// Seconds left on the pending request.
    expires_in: Option<u64>,
    /// The text under the title.
    body: String,
    /// The same once the request has ended.
    ended: String,
    login_hint: Option<&'a str>,
    providers: &'a [ProviderButton<'a>],
    apps: &'a [AppLink<'a>],
    reset_command: &'static str,
}

#[derive(Template)]
#[template(path = "setup.html")]
struct SetupPage<'a> {
    lang: Lang,
    langs: &'static [Lang],
    m: &'static Messages,
    client: Option<(&'a str, &'a str)>,
    providers: &'a [ProviderButton<'a>],
    apps: &'a [AppLink<'a>],
    setup_link_command: &'static str,
}

#[derive(Template)]
#[template(path = "notice.html")]
struct NoticePage<'a> {
    lang: Lang,
    langs: &'static [Lang],
    m: &'static Messages,
    title: &'a str,
    body: &'a str,
    apps: &'a [AppLink<'a>],
}

/// Renders a page that only informs (for example, "account linked"), with a way into `apps`.
#[must_use]
pub fn notice_page(lang: Lang, title: &str, body: &str, apps: &[AppLink<'_>]) -> Response {
    let page = NoticePage {
        lang,
        langs: &Lang::ALL,
        m: lang.messages(),
        title,
        body,
        apps,
    };
    render(StatusCode::OK, &page)
}

#[derive(Template)]
#[template(path = "error.html")]
struct ErrorPage<'a> {
    lang: Lang,
    langs: &'static [Lang],
    m: &'static Messages,
    text: ErrorText,
    command: Option<&'static str>,
    new_link: bool,
    setup_link_command: &'static str,
    detail: &'a str,
}

/// The page language: `?lang=` (the language switcher), then `Accept-Language`.
#[must_use]
pub fn page_lang(query: Option<&str>, headers: &HeaderMap) -> Lang {
    let explicit = form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .find(|(key, _)| key == "lang")
        .map(|(_, value)| value.into_owned());
    Lang::negotiate(explicit.as_deref(), accept_language(headers))
}

/// The `Accept-Language` header, if it is text.
#[must_use]
pub fn accept_language(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
}

fn render(status: StatusCode, page: &impl Template) -> Response {
    let mut response = match page.render() {
        Ok(html) => (status, Html(html)).into_response(),
        Err(error) => {
            tracing::error!(%error, reason = "page_render_failed", "rendering a page failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    };
    harden(&mut response);
    response
}

/// Renders the error page for an authorization request that cannot be trusted enough to redirect
/// (RFC 6749 §4.1.2.1) or an upstream sign-in that failed.
///
/// It says what happened and what to do for `reason`, then `detail` (for the administrator).
#[must_use]
pub fn error_page(lang: Lang, reason: ErrorReason, detail: &str) -> Response {
    let m = lang.messages();
    let page = ErrorPage {
        lang,
        langs: &Lang::ALL,
        m,
        text: reason.text(m),
        command: reason.command(),
        new_link: reason == ErrorReason::SetupLinkInvalid,
        setup_link_command: SETUP_LINK_COMMAND,
        detail,
    };
    render(StatusCode::BAD_REQUEST, &page)
}

/// Renders the sign-in page.
///
/// `request` is the pending request's client name and the time left on it. Without one the page
/// explains that there is nothing to sign in to and offers `apps`; with one, it offers them only
/// once the request has ended. `providers` adds "Continue with …" buttons.
#[must_use]
pub fn login_page(
    lang: Lang,
    request: Option<(&str, Duration)>,
    login_hint: Option<&str>,
    providers: &[ProviderButton<'_>],
    apps: &[AppLink<'_>],
) -> Response {
    let m = lang.messages();
    let client = request.map(|(client, _)| client);
    let expired = &m.err_request_expired;
    let (idle, next) = if apps.is_empty() {
        (m.no_request_body, expired.next)
    } else {
        (m.no_request_apps_body, m.no_request_apps_body)
    };
    let page = LoginPage {
        lang,
        langs: &Lang::ALL,
        m,
        client,
        expires_in: request.map(|(_, left)| left.as_secs()),
        body: client.map_or_else(
            || idle.to_owned(),
            |client| format!("{} {client}", m.login_continue_to),
        ),
        ended: format!("{}{}{next}", expired.cause, m.sentence_gap),
        login_hint,
        providers,
        apps,
        reset_command: RESET_COMMAND,
    };
    render(StatusCode::OK, &page)
}

/// Renders the enrolment page, where a setup link or invitation becomes a passkey (or, with
/// `providers`, a linked upstream account).
///
/// Once done, it leads back to the sign-in for `client` when one is pending, otherwise to `apps`,
/// and suggests a backup passkey.
#[must_use]
pub fn setup_page(
    lang: Lang,
    client: Option<(&str, &str)>,
    providers: &[ProviderButton<'_>],
    apps: &[AppLink<'_>],
) -> Response {
    let page = SetupPage {
        lang,
        langs: &Lang::ALL,
        m: lang.messages(),
        client,
        providers,
        apps,
        setup_link_command: SETUP_LINK_COMMAND,
    };
    render(StatusCode::OK, &page)
}

#[derive(Template)]
#[template(path = "device.html")]
struct DevicePage<'a> {
    lang: Lang,
    langs: &'static [Lang],
    m: &'static Messages,
    user_code: &'a str,
}

/// Renders the verification page of the device authorization grant (RFC 8628 §3.3), with
/// `user_code` in the code field (§3.3.1: the user confirms it before going on).
#[must_use]
pub fn device_page(lang: Lang, user_code: &str) -> Response {
    let page = DevicePage {
        lang,
        langs: &Lang::ALL,
        m: lang.messages(),
        user_code,
    };
    render(StatusCode::OK, &page)
}

/// How a passkey is kept, from its backup flags (WebAuthn BE and BS).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Storage {
    /// Backed up (BS): synced by a passkey provider.
    Synced,
    /// Not backup eligible (BE unset): it lives on one authenticator.
    OneDevice,
    /// Eligible but not backed up yet, or unknown.
    Unknown,
}

/// A passkey on the account page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasskeyRow<'a> {
    /// `Credential` object name.
    pub name: &'a str,
    /// The label the user gave, or `None` to show a name with the creation date.
    pub label: Option<&'a str>,
    /// When it was added, in Unix seconds.
    pub added: Option<u64>,
    /// When it last signed in, in Unix seconds.
    pub last_used: Option<u64>,
    /// How it is kept.
    pub storage: Storage,
    /// Whether this session signed in, or last confirmed, with it.
    pub this_device: bool,
}

/// A linked upstream account on the account page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkedRow<'a> {
    /// `Credential` object name.
    pub name: &'a str,
    /// The provider's name and icon.
    pub provider: ProviderButton<'a>,
    /// When it was linked, in Unix seconds.
    pub linked: Option<u64>,
}

/// The user's password on the account page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordView {
    /// Whether an authenticator app is asked for after the password.
    pub authenticator: bool,
    /// Removing the password signs this session out too.
    pub ends_session: bool,
}

impl PasswordView {
    fn removal(self, m: &Messages, methods: &[WorkingMethod<'_>]) -> &'static str {
        if !self.ends_session || methods.is_empty() {
            m.password_remove_body
        } else if methods
            .iter()
            .any(|method| matches!(method, WorkingMethod::Passkey(_)))
        {
            m.password_remove_passkey
        } else {
            m.password_remove_reset
        }
    }
}

/// A session or app grant on the account page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionRow<'a> {
    /// `Grant` object name.
    pub name: &'a str,
    /// The app's name, or `None` for the account page itself.
    pub app: Option<&'a str>,
    /// When the user signed in, in Unix seconds.
    pub signed_in: u64,
    /// The label of the credential used, if known.
    pub credential: Option<&'a str>,
    /// Whether it is the session viewing the page.
    pub current: bool,
}

/// A way the user can still sign in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkingMethod<'a> {
    /// A passkey, by credential name.
    Passkey(&'a str),
    /// A linked account, by credential name.
    Linked(&'a str),
    /// The password, with its authenticator if enrolled.
    Password,
}

/// The signed-in user's account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountView<'a> {
    /// The username.
    pub username: &'a str,
    /// The methods that work under the current settings.
    pub working_methods: &'a [WorkingMethod<'a>],
    /// The user's passkeys.
    pub passkeys: &'a [PasskeyRow<'a>],
    /// The user's linked upstream accounts.
    pub linked: &'a [LinkedRow<'a>],
    /// The upstream providers the user may link: those with no account of the user linked yet.
    pub providers: &'a [ProviderButton<'a>],
    /// Some providers are left out of `providers` because the account is an admin account.
    pub providers_held_back: bool,
    /// The user's password, if they have one.
    pub password: Option<PasswordView>,
    /// The user has no password, and the settings allow one for them.
    pub password_addable: bool,
    /// The user can confirm with a passkey, which adding a passkey and linking or unlinking an
    /// account need. False for a password sign-in by a user with no passkey.
    pub passkey_confirms: bool,
    /// The user's sessions and app grants.
    pub sessions: &'a [SessionRow<'a>],
}

/// A UTC date for a `<time>` element; the script shows it in the reader's locale.
#[derive(Debug, Clone)]
struct Date {
    iso: String,
    text: String,
}

impl Date {
    fn new(secs: u64) -> Self {
        let at = i64::try_from(secs)
            .ok()
            .and_then(|secs| OffsetDateTime::from_unix_timestamp(secs).ok())
            .unwrap_or(OffsetDateTime::UNIX_EPOCH);
        let text = format!(
            "{:04}-{:02}-{:02}",
            at.year(),
            u8::from(at.month()),
            at.day()
        );
        Self {
            iso: format!(
                "{text}T{:02}:{:02}:{:02}Z",
                at.hour(),
                at.minute(),
                at.second()
            ),
            text,
        }
    }

    /// The date as a `<time>` element; the script swaps its text for the reader's locale. Both
    /// fields are digits and dashes, so nothing needs escaping.
    fn time(&self) -> String {
        format!("<time datetime=\"{}\">{}</time>", self.iso, self.text)
    }
}

struct PasskeyItem<'a> {
    name: &'a str,
    label: Option<&'a str>,
    added: Option<Date>,
    last_used: Option<Date>,
    storage: &'static str,
    this_device: bool,
    removable: bool,
}

impl PasskeyItem<'_> {
    fn remove_title(&self, m: &Messages) -> String {
        (m.remove_title)(self.label)
    }
}

struct LinkedItem<'a> {
    name: &'a str,
    provider: ProviderButton<'a>,
    linked: Option<Date>,
}

impl LinkedItem<'_> {
    /// When it was linked, as HTML.
    fn description(&self, m: &Messages) -> String {
        self.linked
            .as_ref()
            .map_or_else(|| m.linked.to_owned(), |date| (m.linked_on)(&date.time()))
    }
}

struct SessionItem<'a> {
    name: &'a str,
    title: &'a str,
    signed_in: Date,
    credential: Option<&'a str>,
    current: bool,
}

/// What a user with one way to sign in reads about it.
struct SecondWay {
    title: &'static str,
    body: String,
}

struct AccountItems<'a> {
    username: &'a str,
    passkeys: Vec<PasskeyItem<'a>>,
    linked: Vec<LinkedItem<'a>>,
    /// The providers offered for linking.
    unlinked: &'a [ProviderButton<'a>],
    providers_held_back: bool,
    password: Option<PasswordView>,
    working_methods: &'a [WorkingMethod<'a>],
    /// Why the user cannot remove the password.
    password_required: Option<&'static str>,
    password_addable: bool,
    passkey_confirms: bool,
    /// For a user with one way to sign in, of the passkeys, the password and the linked accounts.
    second_way: Option<SecondWay>,
    /// This session first.
    sessions: Vec<SessionItem<'a>>,
}

impl AccountItems<'_> {
    fn has_other_sessions(&self) -> bool {
        self.sessions.iter().any(|s| !s.current)
    }
}

fn session_item<'a>(s: &SessionRow<'a>, m: &'static Messages) -> SessionItem<'a> {
    SessionItem {
        name: s.name,
        title: s.app.unwrap_or(m.session_account),
        signed_in: Date::new(s.signed_in),
        credential: s.credential,
        current: s.current,
    }
}

#[derive(Template)]
#[template(path = "account.html")]
struct AccountPage<'a> {
    lang: Lang,
    langs: &'static [Lang],
    m: &'static Messages,
    view: AccountItems<'a>,
}

#[derive(Template)]
#[template(path = "account-sign-in.html")]
struct AccountSignInPage {
    lang: Lang,
    langs: &'static [Lang],
    m: &'static Messages,
    reset_command: &'static str,
}

/// The label the user gave a passkey, unless it is blank.
fn label<'a>(passkey: &PasskeyRow<'a>) -> Option<&'a str> {
    passkey.label.filter(|label| !label.trim().is_empty())
}

fn only_working_passkey<'a>(methods: &[WorkingMethod<'a>]) -> Option<&'a str> {
    let mut passkeys = methods.iter().filter_map(|method| match method {
        WorkingMethod::Passkey(name) => Some(*name),
        WorkingMethod::Linked(_) | WorkingMethod::Password => None,
    });
    let first = passkeys.next()?;
    passkeys.next().is_none().then_some(first)
}

fn second_way(view: &AccountView<'_>, m: &'static Messages) -> Option<SecondWay> {
    let body = match view.working_methods {
        [WorkingMethod::Passkey(name)] => {
            let passkey = view.passkeys.iter().find(|p| p.name == *name)?;
            (m.only_passkey_body)(label(passkey))
        }
        [WorkingMethod::Linked(_) | WorkingMethod::Password] => m.only_way_body.to_owned(),
        _ => return None,
    };
    Some(SecondWay {
        title: m.only_way_title,
        body,
    })
}

/// Renders the account page: a sign-in form without `view`, else the user's sign-in methods
/// (passkeys, password, linked accounts and the providers left to link) and sessions, this one
/// first.
#[must_use]
pub fn account_page(lang: Lang, view: Option<AccountView<'_>>) -> Response {
    let m = lang.messages();
    let Some(view) = view else {
        let page = AccountSignInPage {
            lang,
            langs: &Lang::ALL,
            m,
            reset_command: RESET_COMMAND,
        };
        return render(StatusCode::OK, &page);
    };
    let mut sessions: Vec<_> = view.sessions.iter().map(|s| session_item(s, m)).collect();
    sessions.sort_by_key(|s| !s.current);
    let only_passkey = only_working_passkey(view.working_methods);
    let view = AccountItems {
        username: view.username,
        passkeys: view
            .passkeys
            .iter()
            .map(|p| PasskeyItem {
                name: p.name,
                label: label(p),
                added: p.added.map(Date::new),
                last_used: p.last_used.map(Date::new),
                storage: match p.storage {
                    Storage::Synced => m.passkey_synced,
                    Storage::OneDevice => m.passkey_device_bound,
                    Storage::Unknown => "",
                },
                this_device: p.this_device,
                removable: only_passkey != Some(p.name),
            })
            .collect(),
        linked: view
            .linked
            .iter()
            .map(|l| LinkedItem {
                name: l.name,
                provider: l.provider,
                linked: l.linked.map(Date::new),
            })
            .collect(),
        unlinked: view.providers,
        providers_held_back: view.providers_held_back,
        password: view.password,
        working_methods: view.working_methods,
        password_required: matches!(view.working_methods, [WorkingMethod::Password])
            .then_some(m.password_only_way),
        password_addable: view.password_addable,
        passkey_confirms: view.passkey_confirms,
        second_way: second_way(&view, m),
        sessions,
    };
    let page = AccountPage {
        lang,
        langs: &Lang::ALL,
        m,
        view,
    };
    render(StatusCode::OK, &page)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A form that falls back to the browser's default `GET` would put the password in the URL.
    #[test]
    fn script_driven_forms_never_fall_back_to_get() {
        for (name, template) in [
            ("login", include_str!("../templates/login.html")),
            (
                "account-sign-in",
                include_str!("../templates/account-sign-in.html"),
            ),
            ("setup", include_str!("../templates/setup.html")),
            ("device", include_str!("../templates/device.html")),
        ] {
            let forms: Vec<&str> = template
                .split("<form")
                .skip(1)
                .map(|rest| rest.split('>').next().unwrap_or_default())
                .filter(|tag| !tag.contains(r#"method="dialog""#))
                .collect();
            assert!(!forms.is_empty(), "{name} has no script-driven form");
            for tag in forms {
                assert!(tag.contains(r#"method="post""#), "{name}: <form{tag}>");
            }
        }
    }

    const PASSKEY: PasskeyRow<'static> = PasskeyRow {
        name: "cred-1",
        label: None,
        added: None,
        last_used: None,
        storage: Storage::Unknown,
        this_device: true,
    };
    const LINKED: LinkedRow<'static> = LinkedRow {
        name: "cred-2",
        provider: ProviderButton {
            id: "github",
            label: "GitHub",
            icon: "Key",
        },
        linked: None,
    };

    async fn account_html(
        lang: Lang,
        passkeys: &[PasskeyRow<'_>],
        working_methods: &[WorkingMethod<'_>],
    ) -> String {
        let page = account_page(
            lang,
            Some(AccountView {
                username: "alice",
                working_methods,
                passkeys,
                linked: &[LINKED],
                providers: &[],
                providers_held_back: false,
                password: Some(PasswordView {
                    authenticator: true,
                    ends_session: true,
                }),
                password_addable: false,
                passkey_confirms: true,
                sessions: &[],
            }),
        );
        let body = axum::body::to_bytes(page.into_body(), usize::MAX)
            .await
            .unwrap();
        String::from_utf8(body.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn device_approval_announces_the_request_in_the_page_language() {
        for lang in Lang::ALL {
            let page = device_page(lang, "");
            let body = axum::body::to_bytes(page.into_body(), usize::MAX)
                .await
                .unwrap();
            let html = String::from_utf8(body.to_vec()).unwrap();
            assert!(html.contains(&format!(
                r#"data-msg-working="{}""#,
                lang.messages().device_loading
            )));
            assert!(html.contains(r#"id="confirm-header" hidden tabindex="-1""#));
        }
    }

    #[tokio::test]
    async fn backup_passkeys_start_on_the_account_page() {
        for lang in Lang::ALL {
            let page = setup_page(lang, None, &[], &[]);
            let body = axum::body::to_bytes(page.into_body(), usize::MAX)
                .await
                .unwrap();
            let html = String::from_utf8(body.to_vec()).unwrap();
            let backup = html
                .split_once(r#"data-slot="backup""#)
                .unwrap()
                .1
                .split_once("</div>")
                .unwrap()
                .0;
            assert!(backup.contains(&format!(r#"href="/account?lang={}""#, lang.tag())));
            assert!(backup.contains(lang.messages().add_passkey));
            assert!(!backup.contains("zeabur-identityctl"));
        }
    }

    #[tokio::test]
    async fn the_account_page_suggests_a_second_way_only_to_a_user_with_one() {
        use WorkingMethod::{Linked, Passkey, Password};

        let other = PasskeyRow {
            name: "cred-3",
            label: Some("Phone"),
            ..PASSKEY
        };
        for lang in Lang::ALL {
            let m = lang.messages();
            let unnamed = (m.only_passkey_body)(None);
            let passkey_body = (m.only_passkey_body)(other.label);
            let cases: &[(&[WorkingMethod<'_>], Option<&str>)] = &[
                (&[], None),
                (&[Passkey(PASSKEY.name)], Some(&unnamed)),
                (&[Passkey(other.name)], Some(&passkey_body)),
                (&[Password], Some(m.only_way_body)),
                (&[Linked(LINKED.name)], Some(m.only_way_body)),
                (&[Passkey(PASSKEY.name), Passkey(other.name)], None),
                (&[Passkey(PASSKEY.name), Password], None),
                (&[Linked(LINKED.name), Password], None),
            ];
            for &(working_methods, expected) in cases {
                let body = account_html(lang, &[PASSKEY, other], working_methods).await;
                for text in [unnamed.as_str(), passkey_body.as_str(), m.only_way_body] {
                    assert_eq!(
                        body.contains(text),
                        expected == Some(text),
                        "{lang:?}: {working_methods:?}"
                    );
                }
                assert_eq!(body.contains(m.only_way_title), expected.is_some());
                let password = body
                    .split_once(r#"<section id="password""#)
                    .unwrap()
                    .1
                    .split_once("</section>")
                    .unwrap()
                    .0;
                let required = working_methods == [Password];
                assert_eq!(password.contains(m.password_only_way), required);
                assert_eq!(
                    password.contains(&format!(">{}</p>", m.password_on)),
                    !required
                );
                assert_eq!(password.contains(r#"data-opens="confirm""#), !required);
                assert_eq!(password.contains("password-remove-title"), !required);
                if working_methods.is_empty() {
                    assert!(password.contains(m.password_remove_body));
                } else if working_methods == [Linked(LINKED.name), Password] {
                    assert!(password.contains(m.password_remove_reset));
                }
            }
        }
    }

    #[tokio::test]
    async fn only_the_last_working_passkey_has_no_remove_action() {
        use WorkingMethod::{Linked, Passkey, Password};

        fn check(body: &str, name: &str, removable: bool) {
            let row = body
                .split_once(&format!(r#"data-passkey="{name}""#))
                .unwrap()
                .1
                .split_once("</li>")
                .unwrap()
                .0;
            assert_eq!(row.contains(r#"data-opens="confirm""#), removable, "{name}");
            assert_eq!(
                row.contains(&format!("remove-title-{name}")),
                removable,
                "{name}"
            );
        }

        let phone = PasskeyRow {
            name: "phone",
            ..PASSKEY
        };
        let both = [PASSKEY, phone];
        let key = Passkey(PASSKEY.name);
        let other = Passkey(phone.name);

        let body = account_html(Lang::En, &[PASSKEY], &[]).await;
        check(&body, PASSKEY.name, true);
        let body = account_html(Lang::En, &[PASSKEY], &[key]).await;
        check(&body, PASSKEY.name, false);
        let body = account_html(Lang::En, &both, &[Password, other, Linked(LINKED.name)]).await;
        check(&body, PASSKEY.name, true);
        check(&body, phone.name, false);
        let body = account_html(Lang::En, &both, &[key, other]).await;
        check(&body, PASSKEY.name, true);
        check(&body, phone.name, true);
    }

    #[tokio::test]
    async fn dialogs_name_what_they_remove_as_text() {
        let label = "<b>Key</b>";
        let passkeys = [Some(label), None].map(|label| PasskeyRow {
            name: "cred",
            label,
            added: None,
            last_used: None,
            storage: Storage::Unknown,
            this_device: false,
        });
        let page = account_page(
            Lang::En,
            Some(AccountView {
                username: "alice",
                working_methods: &[],
                passkeys: &passkeys,
                linked: &[LinkedRow {
                    name: "linked",
                    provider: ProviderButton {
                        id: "corp",
                        label,
                        icon: "Key",
                    },
                    linked: None,
                }],
                providers: &[],
                providers_held_back: false,
                password: None,
                password_addable: false,
                passkey_confirms: true,
                sessions: &[],
            }),
        );
        let body = axum::body::to_bytes(page.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = std::str::from_utf8(&body).unwrap();
        assert!(!body.contains(label));
        for title in [
            "Remove “&#60;b&#62;Key&#60;/b&#62;”?",
            "Remove this passkey?",
            "Remove linked account “&#60;b&#62;Key&#60;/b&#62;”?",
        ] {
            assert!(body.contains(&format!(">{title}</h2>")), "{title}");
        }
    }

    #[test]
    fn dates_are_utc_civil_dates() {
        assert_eq!(Date::new(0).iso, "1970-01-01T00:00:00Z");
        assert_eq!(Date::new(951_782_400).text, "2000-02-29");
        let date = Date::new(1_792_651_380);
        assert_eq!(date.text, "2026-10-22");
        assert_eq!(date.iso, "2026-10-22T06:43:00Z");
    }
}
