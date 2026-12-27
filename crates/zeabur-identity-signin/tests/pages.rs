//! The sign-in pages through the HTTP router: security headers, languages, markup the CSP allows,
//! passkey autofill, and the HTML error page for untrusted authorization requests.

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use axum::Router;
    use axum::body::Body;
    use axum::http::{HeaderMap, Request, StatusCode, header};
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;
    use zeabur_identity_api::client::ClientType;
    use zeabur_identity_api::upstream::{Issuer, ProviderId};
    use zeabur_identity_core::account::Settings;
    use zeabur_identity_core::clock::SystemClock;
    use zeabur_identity_core::config::BaseUrl;
    use zeabur_identity_core::crypto::Sealer;
    use zeabur_identity_keys::Algorithm;
    use zeabur_identity_keys::manager::KeyManager;
    use zeabur_identity_keys::rotation::RotationPolicy;
    use zeabur_identity_keys::store::MemoryKeyStore;
    use zeabur_identity_oauth::endpoints::{self, FLOW_COOKIE};
    use zeabur_identity_oauth::{AuthorizationServer, Lifetimes, OneTimeIds};
    use zeabur_identity_signin::pages;
    use zeabur_identity_signin::upstream::provider::{
        ClientSecret, GOOGLE_ISSUER, GitHubEndpoints, Provider, Providers,
    };
    use zeabur_identity_store::{
        App, Client, Directory, MemoryCredentialStore, MemoryDirectory, MemoryGrantStore,
        StoreError, User,
    };
    use zeabur_identity_ui::CSP;

    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    const HOME: &str = "https://dashboard.example.com/";

    async fn app() -> Router {
        app_with(Arc::default()).await
    }

    /// A provider for each ID: `github` is GitHub, `google` Google, any other an OpenID provider
    /// named after its ID.
    fn registry(ids: &[&str]) -> Arc<Providers> {
        let mut list = Vec::new();
        for id in ids {
            let provider = if *id == "github" {
                Provider::github(
                    ProviderId::new(*id).unwrap(),
                    "client".into(),
                    ClientSecret::Fixed("secret".into()),
                    GitHubEndpoints::github_com(),
                )
                .unwrap()
            } else if *id == "google" {
                openid(id, "Google", GOOGLE_ISSUER)
            } else {
                openid(id, id, &format!("https://{id}.example"))
            };
            list.push(Arc::new(provider));
        }
        Arc::new(Providers::new(list))
    }

    fn openid(id: &str, label: &str, issuer: &str) -> Provider {
        Provider::openid(
            ProviderId::new(id).unwrap(),
            label.into(),
            Issuer::new(issuer.to_owned()).unwrap(),
            Vec::new(),
            "client".into(),
            ClientSecret::Fixed("secret".into()),
        )
    }

    /// The upstream buttons of `html` in page order: the provider ID each starts (its
    /// `data-provider`, which the script fills into `/upstream/{provider}/start`) and its text,
    /// with markup removed and entities decoded.
    fn provider_buttons(html: &str) -> Vec<(String, String)> {
        let mut buttons = Vec::new();
        let mut rest = html;
        while let Some(at) = rest.find("data-provider=\"") {
            rest = rest.get(at + "data-provider=\"".len()..).unwrap();
            let id = rest.get(..rest.find('"').unwrap()).unwrap().to_owned();
            let markup = rest.get(id.len() + 1..rest.find("</button>").unwrap());
            let mut text = String::new();
            // A `>` inside an attribute, such as a class, does not end the tag.
            let (mut in_tag, mut quoted) = (true, false);
            for c in markup.unwrap().chars() {
                match c {
                    '"' if in_tag => quoted = !quoted,
                    '<' => in_tag = true,
                    '>' if !quoted => in_tag = false,
                    c if !in_tag => text.push(c),
                    _ => {}
                }
            }
            let text = text
                .replace("&#38;", "&")
                .replace("&#60;", "<")
                .replace("&#62;", ">")
                .replace("&#34;", "\"")
                .replace("&#39;", "'");
            buttons.push((id, text));
        }
        buttons
    }

    /// Asserts that the page offers exactly `expected` (ID and display name), in order, and only
    /// after the passkey action `passkey`. The setup page (`id="setup"`) lists them as rows.
    fn assert_offers(page: &Page, passkey: &str, expected: &[(&str, &str)]) {
        let want: Vec<(String, String)> = expected
            .iter()
            .map(|(id, label)| {
                let text = if passkey == "id=\"setup\"" {
                    format!("{label} Sign in with an account from another service")
                } else {
                    format!("Continue with {label}")
                };
                ((*id).to_owned(), text)
            })
            .collect();
        assert_eq!(provider_buttons(&page.body), want);
        let passkey_at = page
            .body
            .find(passkey)
            .unwrap_or_else(|| panic!("no {passkey}"));
        if let Some(first) = page.body.find("data-provider=") {
            assert!(passkey_at < first, "a provider comes before the passkey");
        }
    }

    struct PageDirectory {
        inner: MemoryDirectory,
        unavailable: Arc<AtomicBool>,
    }

    impl Directory for PageDirectory {
        async fn client(&self, id: &str) -> Result<Option<Client>, StoreError> {
            if self.unavailable.load(Ordering::Relaxed) {
                return Err(StoreError::backend("unavailable"));
            }
            self.inner.client(id).await
        }

        fn apps(&self) -> Vec<App> {
            self.inner.apps()
        }

        fn client_name(&self, id: &str) -> Option<String> {
            self.inner.client_name(id)
        }

        async fn user(&self, name: &str) -> Result<Option<User>, StoreError> {
            self.inner.user(name).await
        }

        async fn user_by_subject(&self, subject: &str) -> Result<Option<User>, StoreError> {
            self.inner.user_by_subject(subject).await
        }

        async fn settings(&self) -> Result<Settings, StoreError> {
            self.inner.settings().await
        }
    }

    async fn app_with(providers: Arc<Providers>) -> Router {
        pages_with(providers, Arc::default()).await
    }

    async fn pages_with(providers: Arc<Providers>, unavailable: Arc<AtomicBool>) -> Router {
        let manager = KeyManager::new(
            MemoryKeyStore::default(),
            SystemClock,
            RotationPolicy::DEFAULT,
        );
        manager.reconcile().await.unwrap();
        let directory = MemoryDirectory::default();
        directory.put_client(Client {
            uid: "uid-client".into(),
            grant_types: zeabur_identity_api::client::GrantType::DEFAULT.to_vec(),
            id: "dashboard".into(),
            display_name: Some("Cluster Dashboard".into()),
            kind: ClientType::Public,
            redirect_uris: vec!["https://dashboard.example.com/cb".into()],
            audiences: vec![],
            secret_hash: None,
            id_token_alg: Algorithm::Es384,
            home_url: Some(HOME.into()),
        });
        let server = Arc::new(AuthorizationServer {
            issuer: BaseUrl::parse("issuer", "https://login.example.com").unwrap(),
            lifetimes: Lifetimes::DEFAULT,
            directory: PageDirectory {
                inner: directory,
                unavailable,
            },
            grants: MemoryGrantStore::new(MemoryCredentialStore::default()),
            clock: SystemClock,
            keys: manager.subscribe(),
            sealer: Sealer::ephemeral().unwrap(),
            used_codes: OneTimeIds::default(),
            used_request_uris: OneTimeIds::default(),
            devices: zeabur_identity_oauth::device::DeviceGrants::default(),
        });
        endpoints::router(Arc::clone(&server)).merge(pages::router(server, providers))
    }

    struct Page {
        status: StatusCode,
        headers: HeaderMap,
        body: String,
    }

    fn login(cookie: &str) -> String {
        let (name, _) = cookie.split_once('=').unwrap();
        format!(
            "/login?flow={}",
            name.strip_prefix(&format!("{FLOW_COOKIE}-")).unwrap()
        )
    }

    async fn get(app: &Router, uri: &str, headers: &[(&str, &str)]) -> Page {
        let mut request = Request::get(uri);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let response = app
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        Page {
            status,
            headers,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }

    /// Everything a page must satisfy regardless of content.
    fn assert_hardened(page: &Page) {
        let header = |name: &str| page.headers[name].to_str().unwrap().to_owned();
        assert_eq!(header("content-security-policy"), CSP);
        assert_eq!(header("x-frame-options"), "DENY");
        assert_eq!(header("x-content-type-options"), "nosniff");
        assert_eq!(header("cache-control"), "no-store");
        assert_eq!(header("referrer-policy"), "no-referrer");
        assert!(header("content-type").starts_with("text/html"));
        assert!(CSP.contains("frame-ancestors 'none'") && !CSP.contains("unsafe"));

        // The CSP would block these anyway; failing here catches the mistake before a browser does.
        let html = &page.body;
        for (index, _) in html.match_indices("<script") {
            let tag = html.get(index..).unwrap().split('>').next().unwrap();
            assert!(tag.contains(" src=\"/assets/"), "inline script: {tag}");
        }
        for (index, _) in html.match_indices("<link") {
            let tag = html.get(index..).unwrap().split('>').next().unwrap();
            assert!(tag.contains(" href=\"/assets/"), "external resource: {tag}");
        }
        assert!(!html.contains("<style"), "inline style element");
        assert!(!html.contains(" style=\""), "inline style attribute");
        assert!(!html.contains("javascript:"));
        for attribute in [
            " onclick=",
            " onload=",
            " onerror=",
            " onsubmit=",
            " oninput=",
        ] {
            assert!(!html.contains(attribute), "inline handler {attribute}");
        }
        // Nothing loads from, links to, or submits to another origin, except a registered
        // application's home URL. (An SVG namespace is a name, never fetched.)
        let html = html
            .replace("xmlns=\"http://www.w3.org/2000/svg\"", "")
            .replace(&format!("<a href=\"{HOME}\""), "");
        assert!(
            !html.contains("http://") && !html.contains("https://"),
            "absolute URL in page"
        );
    }

    #[tokio::test]
    async fn login_without_a_request_explains_itself() {
        let app = app().await;
        let page = get(&app, "/login", &[]).await;
        assert_eq!(page.status, StatusCode::OK);
        assert_hardened(&page);
        assert!(page.body.contains("<html lang=\"en\""));
        assert!(page.body.contains("Nothing to sign in to"));
        assert!(!page.body.contains("id=\"sign-in\""));
        // Clients with a home URL are offered by their display name.
        assert!(page.body.contains(&format!("<a href=\"{HOME}\"")));
        assert!(page.body.contains("Open Cluster Dashboard"));
        assert!(!page.body.contains("Can’t sign in?"));
    }

    #[tokio::test]
    async fn login_offers_passkey_autofill_for_a_pending_request() {
        let app = app().await;
        let authorize = get(
            &app,
            &format!(
                "/authorize?response_type=code&client_id=dashboard&redirect_uri=https%3A%2F%2Fdashboard.example.com%2Fcb\
                 &scope=openid&code_challenge={CHALLENGE}&code_challenge_method=S256&login_hint=alice"
            ),
            &[],
        )
        .await;
        assert_eq!(authorize.status, StatusCode::SEE_OTHER);
        let cookie = authorize.headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        assert_eq!(authorize.headers[header::LOCATION], login(&cookie));
        let other = pending_request(&app).await;
        let both = format!("{other}; {cookie}");
        let first = get(&app, &login(&cookie), &[("cookie", &both)]).await;
        assert!(first.body.contains("value=\"alice\""));
        let second = get(&app, &login(&other), &[("cookie", &both)]).await;
        assert!(!second.body.contains("value=\"alice\""));

        let page = get(&app, &login(&cookie), &[("cookie", &cookie)]).await;
        assert_eq!(page.status, StatusCode::OK);
        assert_hardened(&page);
        assert!(page.body.contains("Cluster Dashboard"));
        assert!(page.body.contains("autocomplete=\"username webauthn\""));
        assert!(page.body.contains("value=\"alice\""));
        assert!(page.body.contains("autocomplete=\"current-password\""));
        assert!(page.body.contains("Can’t sign in?"));
        assert!(
            page.body
                .replace("<span class=\"inline-block max-w-full\">", "")
                .replace("</span>", "")
                .contains("zeabur-identityctl setup-link --username &#60;name&#62; --reset")
        );
        // The apps wait, hidden, for the request to end; the form says when that is.
        let ended = section(
            &page.body,
            "<div id=\"ended-header\" hidden",
            "<div id=\"request\"",
        );
        assert!(ended.contains("This sign-in expired"));
        assert!(ended.contains("another browser. Open an app. It brings you here"));
        assert!(ended.contains("Open Cluster Dashboard"));
        assert!(
            !page
                .body
                .replace(ended, "")
                .contains("Open Cluster Dashboard")
        );
        let expires_in: u64 = section(&page.body, "data-expires-in=\"", ">")
            .trim_start_matches("data-expires-in=\"")
            .trim_end_matches('"')
            .parse()
            .unwrap();
        assert!((590..=600).contains(&expires_in), "{expires_in}");
        assert!(page.body.contains("<noscript>"));
        assert!(page.body.contains("id=\"passkey\""));
        assert!(page.body.contains("type=\"module\""));
    }

    #[tokio::test]
    async fn user_controlled_text_is_escaped() {
        let app = app().await;
        let authorize = get(
            &app,
            &format!(
                "/authorize?response_type=code&client_id=dashboard&redirect_uri=https%3A%2F%2Fdashboard.example.com%2Fcb\
                 &scope=openid&code_challenge={CHALLENGE}&code_challenge_method=S256\
                 &login_hint=%22%3E%3Cscript%3Ealert(1)%3C%2Fscript%3E"
            ),
            &[],
        )
        .await;
        let cookie = authorize.headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let page = get(&app, &login(&cookie), &[("cookie", &cookie)]).await;
        assert_hardened(&page);
        assert!(!page.body.contains("<script>alert"));
        assert!(
            page.body.contains("&#34;&#62;&#60;script&#62;")
                || page.body.contains("&quot;&gt;&lt;script&gt;")
        );
    }

    #[tokio::test]
    async fn chinese_sentences_join_without_a_space() {
        let app = app().await;
        let cookie = pending_request(&app).await;
        for (lang, joined) in [
            ("zh-TW", "開始的。開啟要使用"),
            ("zh-CN", "发起的。打开要使用"),
        ] {
            let page = get(
                &app,
                &format!("{}&lang={lang}", login(&cookie)),
                &[("cookie", &cookie)],
            )
            .await;
            let ended = section(
                &page.body,
                "<div id=\"ended-header\" hidden",
                "<div id=\"request\"",
            );
            assert!(ended.contains(joined), "{lang}");
        }
    }

    #[tokio::test]
    async fn language_follows_parameter_then_header() {
        let app = app().await;
        let page = get(
            &app,
            "/login",
            &[("accept-language", "fr, zh-Hant;q=0.9, en;q=0.8")],
        )
        .await;
        assert!(page.body.contains("<html lang=\"zh-TW\""));
        assert!(page.body.contains("目前沒有登入要求"));

        let page = get(&app, "/login?lang=zh-CN", &[("accept-language", "zh-TW")]).await;
        assert!(page.body.contains("<html lang=\"zh-CN\""));
        assert!(page.body.contains("当前没有登录请求"));

        let page = get(&app, "/login?lang=xx", &[("accept-language", "xx")]).await;
        assert!(page.body.contains("<html lang=\"en\""));
        // The switcher marks the current language and links to the others.
        assert!(page.body.contains("?lang=zh-TW"));
        assert!(page.body.contains("aria-current"));
    }

    /// The text of `html` from `start` up to `end`.
    fn section<'a>(html: &'a str, start: &str, end: &str) -> &'a str {
        let from = html.find(start).unwrap_or_else(|| panic!("no {start}"));
        let rest = html.get(from..).unwrap();
        rest.get(..rest.find(end).unwrap_or_else(|| panic!("no {end}")))
            .unwrap()
    }

    async fn pending_request(app: &Router) -> String {
        let authorize = get(
            app,
            &format!(
                "/authorize?response_type=code&client_id=dashboard&redirect_uri=https%3A%2F%2Fdashboard.example.com%2Fcb\
                 &scope=openid&code_challenge={CHALLENGE}&code_challenge_method=S256"
            ),
            &[],
        )
        .await;
        authorize.headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned()
    }

    #[tokio::test]
    async fn a_failed_client_read_preserves_the_request() {
        let unavailable = Arc::new(AtomicBool::new(false));
        let app = pages_with(Arc::default(), Arc::clone(&unavailable)).await;
        let cookie = pending_request(&app).await;
        let headers = [("cookie", cookie.as_str())];
        unavailable.store(true, Ordering::Relaxed);
        for path in [login(&cookie), "/setup".to_owned()] {
            let page = get(&app, &path, &headers).await;
            assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
            assert!(!page.body.contains("Nothing to sign in to"));
            assert!(!page.headers.contains_key(header::SET_COOKIE));
        }
        unavailable.store(false, Ordering::Relaxed);
        let page = get(&app, &login(&cookie), &headers).await;
        assert_eq!(page.status, StatusCode::OK);
        assert!(page.body.contains("id=\"sign-in\""));
    }

    #[tokio::test]
    async fn setup_leads_to_the_pending_sign_in_or_the_apps() {
        let app = app().await;
        // Without a request, enrolment ends with the apps to open.
        let page = get(&app, "/setup", &[]).await;
        let done = section(&page.body, "<div id=\"done-header\"", "<form");
        assert!(done.contains("Open an app. It brings you here"));
        assert!(done.contains(&format!("<a href=\"{HOME}\"")));
        assert!(!done.contains("href=\"/login\""));

        // Started from an app's sign-in, it leads straight back there.
        let cookie = pending_request(&app).await;
        let page = get(&app, "/setup", &[("cookie", &cookie)]).await;
        assert_hardened(&page);
        let done = section(&page.body, "<div id=\"done-header\"", "<form");
        assert!(done.contains(&login(&cookie)));
        assert!(done.contains("Continue to Cluster Dashboard"));
        assert!(!done.contains(HOME));

        // An expired request is no request.
        let page = get(
            &app,
            "/setup",
            &[("cookie", &format!("{FLOW_COOKIE}=forged"))],
        )
        .await;
        assert!(!page.body.contains("href=\"/login\""));
    }

    /// The script acts on this step and these elements; a rename on either side leaves only the
    /// server's message.
    #[tokio::test]
    async fn login_script_handles_an_ended_request() {
        if !built() {
            return;
        }
        let app = app().await;
        let login = get(&app, "/assets/login.js", &[]).await.body;
        for needle in [
            "\"code\"",
            "\"ended\"",
            "\"request\"",
            "expiresIn",
            "pageshow",
        ] {
            assert!(login.contains(needle), "login.js: {needle}");
        }
    }

    /// Whether the build embeds the built pages. Without `ZEABUR_IDENTITY_UI_DIST` it embeds no
    /// assets, so the tests that read styles and scripts return early; CI's `ui` job runs
    /// them with the built pages.
    fn built() -> bool {
        option_env!("ZEABUR_IDENTITY_UI_DIST").is_some_and(|dist| !dist.is_empty())
    }

    /// Styles and scripts go out brotli-encoded to a browser that takes it, as they are otherwise.
    #[tokio::test]
    async fn styles_and_scripts_are_brotli_when_accepted() {
        if !built() {
            return;
        }
        let app = app().await;
        let plain = get(&app, "/assets/app.css", &[]).await;
        assert_eq!(plain.status, StatusCode::OK);
        assert!(plain.headers.get(header::CONTENT_ENCODING).is_none());
        assert!(plain.body.contains("@font-face"));
        for accept in ["gzip, deflate, br, zstd", "br;q=1"] {
            let encoded = get(&app, "/assets/app.css", &[("accept-encoding", accept)]).await;
            assert_eq!(encoded.headers[header::CONTENT_ENCODING], "br", "{accept}");
            assert_eq!(encoded.headers[header::VARY], "accept-encoding");
            assert!(encoded.body.len() < plain.body.len());
        }
        let refused = get(&app, "/assets/login.js", &[("accept-encoding", "br;q=0")]).await;
        assert!(refused.headers.get(header::CONTENT_ENCODING).is_none());
        let font = get(
            &app,
            "/assets/Geist-Variable.woff2",
            &[("accept-encoding", "br")],
        )
        .await;
        assert!(font.headers.get(header::CONTENT_ENCODING).is_none());
    }

    #[tokio::test]
    async fn an_unusable_setup_link_has_its_own_heading_and_reason() {
        let app = app().await;
        for lang in zeabur_identity_ui::i18n::Lang::ALL {
            let page = get(&app, &format!("/setup?lang={}", lang.tag()), &[]).await;
            let heading = section(&page.body, r#"<div id="invalid-header" hidden"#, "</div>");
            assert!(heading.contains(&format!(">{}</h1>", lang.messages().err_setup_link.title)));
            assert!(heading.contains(r#"id="link-reason""#));
            assert!(!heading.contains(lang.messages().setup_subtitle));
            assert!(page.body.contains(lang.messages().new_link_body));
        }
    }

    /// A used or expired link leaves only the way to a new one: the script hides the form and the
    /// provider buttons and shows the new-link guidance, all found by these ids.
    #[tokio::test]
    async fn setup_page_has_what_a_used_link_hides() {
        if !built() {
            return;
        }
        let app = app_with(registry(&["github"])).await;
        let setup = get(&app, "/assets/setup.js", &[]).await.body;
        let page = get(&app, "/setup", &[]).await;
        for id in [
            "setup",
            "alternatives",
            "invalid-header",
            "link-reason",
            "new-link",
        ] {
            assert!(setup.contains(&format!("\"{id}\"")), "setup.js: {id}");
            assert!(page.body.contains(&format!("id=\"{id}\"")), "page: {id}");
        }
        assert!(page.body.contains("<div id=\"new-link\" hidden>"));
    }

    #[tokio::test]
    async fn account_script_links_unlinks_and_explains_refusals() {
        if !built() {
            return;
        }
        let app = app().await;
        let account = get(&app, "/assets/account.js", &[]).await.body;
        for needle in [
            "redirect_to",
            "\"reauth\"",
            "\"code\"",
            "#notice=",
            "data-notice-",
            "data-link",
            "minLength",
        ] {
            assert!(account.contains(needle), "account.js: {needle}");
        }
    }

    #[tokio::test]
    async fn setup_page_loads_its_script() {
        let app = app().await;
        let page = get(&app, "/setup", &[]).await;
        assert_eq!(page.status, StatusCode::OK);
        assert_hardened(&page);
        assert!(page.body.contains("/assets/setup.js?v="));
        assert!(page.body.contains("id=\"setup\""));
        // The token travels in the fragment; the page never asks for it in a form field.
        assert!(!page.body.contains("name=\"token\""));
    }

    /// The device page fills in the code from `verification_uri_complete`, escaped and cut short,
    /// and never asks for the approval ticket in a form field.
    #[tokio::test]
    async fn device_page_prefills_the_user_code() {
        let app = app().await;
        let page = get(&app, "/device?user_code=WDJB-MJHT", &[]).await;
        assert_eq!(page.status, StatusCode::OK);
        assert_hardened(&page);
        assert!(page.body.contains("/assets/device.js?v="));
        assert!(page.body.contains("value=\"WDJB-MJHT\""));
        assert!(!page.body.contains("name=\"approval\""));

        let page = get(&app, "/device?user_code=%22%3E%3Cscript%3E", &[]).await;
        assert_hardened(&page);
        assert!(!page.body.contains("\"><script>"));
        let long = "A".repeat(100);
        let page = get(&app, &format!("/device?user_code={long}"), &[]).await;
        assert!(!page.body.contains(&long));
        let page = get(&app, "/device", &[]).await;
        assert_eq!(page.status, StatusCode::OK);
    }

    /// The script finds every part of the page it fills in or shows by these ids.
    #[tokio::test]
    async fn device_page_has_what_its_script_shows() {
        if !built() {
            return;
        }
        let app = app().await;
        let script = get(&app, "/assets/device.js", &[]).await.body;
        let page = get(&app, "/device", &[]).await;
        for id in [
            "device",
            "user-code",
            "enter-header",
            "confirm-header",
            "confirm",
            "approve",
            "deny",
            "done-header",
            "done-title",
            "done-body",
        ] {
            assert!(script.contains(id), "device.js: {id}");
            assert!(page.body.contains(&format!("id=\"{id}\"")), "page: {id}");
        }
        for id in ["client", "audience", "user-code", "user"] {
            assert!(
                page.body.contains(&format!("id=\"confirm-{id}\"")),
                "page: {id}"
            );
        }
        assert!(script.contains("approval"));
        // The page drops the ticket from its address; the language links carry it instead.
        assert!(
            script.contains("a[data-lang-link]"),
            "device.js: language links"
        );
        assert!(page.body.contains("data-lang-link"), "page: language links");
    }

    #[tokio::test]
    async fn untrusted_authorization_requests_show_an_error_page() {
        let app = app().await;
        let page = get(
            &app,
            "/authorize?response_type=code&client_id=nobody&redirect_uri=https%3A%2F%2Fevil.example%2F&ui_locales=de%20zh-CN",
            &[("accept-language", "en")],
        )
        .await;
        assert_eq!(page.status, StatusCode::BAD_REQUEST);
        assert!(!page.headers.contains_key(header::LOCATION));
        assert_hardened(&page);
        assert!(page.body.contains("<html lang=\"zh-CN\""));
        assert!(page.body.contains("这个应用尚未注册"));
        assert!(page.body.contains("data-slot=\"detail\""));
        assert!(page.body.contains("invalid_request"));

        let page = get(
            &app,
            "/authorize?response_type=code&client_id=dashboard&redirect_uri=https%3A%2F%2Fevil.example%2F",
            &[("accept-language", "en")],
        )
        .await;
        assert_eq!(page.status, StatusCode::BAD_REQUEST);
        assert_hardened(&page);
        assert!(
            page.body
                .contains("This app’s return address isn’t registered")
        );
        assert!(!page.body.contains("evil.example"), "input is never echoed");

        let page = get(
            &app,
            "/authorize?client_id=dashboard&request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3Aforged",
            &[],
        )
        .await;
        assert_eq!(page.status, StatusCode::BAD_REQUEST);
        assert!(page.body.contains("This sign-in expired"));
    }

    #[tokio::test]
    async fn assets_are_embedded_versioned_and_immutable() {
        if !built() {
            return;
        }
        let app = app().await;
        let page = get(&app, "/login", &[]).await;
        let start = page.body.find("/assets/app.css?v=").unwrap();
        let href = page
            .body
            .get(start..)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .to_owned();
        let version = href.split("?v=").nth(1).unwrap();
        assert_ne!(version, "");

        for (path, kind) in [
            (href.as_str(), "text/css"),
            ("/assets/login.js", "text/javascript"),
            ("/assets/setup.js", "text/javascript"),
            ("/assets/device.js", "text/javascript"),
            ("/assets/Geist-Variable.woff2", "font/woff2"),
            ("/assets/favicon.svg", "image/svg+xml"),
        ] {
            let asset = get(&app, path, &[]).await;
            assert_eq!(asset.status, StatusCode::OK, "{path}");
            assert!(
                asset.headers[header::CONTENT_TYPE]
                    .to_str()
                    .unwrap()
                    .starts_with(kind)
            );
            assert!(
                asset.headers[header::CACHE_CONTROL]
                    .to_str()
                    .unwrap()
                    .contains("immutable")
            );
            assert_eq!(asset.headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        }
        for missing in ["/assets/nope.js", "/assets/..%2FCargo.toml", "/assets/"] {
            assert_ne!(
                get(&app, missing, &[]).await.status,
                StatusCode::OK,
                "{missing}"
            );
        }
    }

    /// Every page links the favicon and names itself in its language, then the product.
    #[tokio::test]
    async fn pages_link_the_favicon_and_have_a_title() {
        let app = app().await;
        for (lang, title) in [
            ("en", "<title>Set up sign-in – Zeabur Identity</title>"),
            ("zh-TW", "<title>設定登入方式 – Zeabur Identity</title>"),
            ("zh-CN", "<title>设置登录方式 – Zeabur Identity</title>"),
        ] {
            let page = get(&app, &format!("/setup?lang={lang}"), &[]).await;
            assert!(page.body.contains(title), "{lang}: {}", page.body);
            assert!(
                page.body
                    .contains(r#"<link rel="icon" href="/assets/favicon.svg?v="#)
            );
        }
    }

    #[tokio::test]
    async fn provider_buttons_appear_only_when_configured() {
        let plain = app().await;
        let page = get(&plain, "/setup", &[]).await;
        assert!(!page.body.contains("data-provider"));

        let app = app_with(registry(&["github", "google"])).await;
        let page = get(&app, "/setup", &[]).await;
        assert_hardened(&page);
        assert!(page.body.contains(r#"data-provider="github""#));
        assert_eq!(
            provider_buttons(&page.body),
            [("github", "GitHub"), ("google", "Google")].map(|(id, label)| (
                id.to_owned(),
                format!("{label} Sign in with an account from another service")
            ))
        );

        let reply = get(
            &app,
            &format!(
                "/authorize?response_type=code&client_id=dashboard&redirect_uri=https%3A%2F%2Fdashboard.example.com%2Fcb\
                 &scope=openid&code_challenge={CHALLENGE}&code_challenge_method=S256"
            ),
            &[],
        )
        .await;
        let cookie = reply.headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let page = get(&app, &login(&cookie), &[("cookie", &cookie)]).await;
        assert!(page.body.contains("data-provider"));
    }

    /// The login and setup pages offer exactly the configured providers, by display name, in
    /// the registry's order and after the passkey, for no provider, one, and several of any kind.
    #[tokio::test]
    async fn each_page_offers_exactly_the_configured_providers_after_the_passkey() {
        let sets: [&[(&str, &str, &str)]; 3] = [
            &[],
            &[("acme-sso", "Acme SSO", "https://sso.acme.example")],
            &[
                (
                    "okta-eu",
                    "Okta (EU) & <partners>",
                    "https://acme.okta.example",
                ),
                ("github", "GitHub", ""),
                ("google", "Google", GOOGLE_ISSUER),
                ("k", "Keycloak", "https://sso.example/realms/dev"),
            ],
        ];
        for set in sets {
            let mut list = Vec::new();
            for (id, label, issuer) in set {
                list.push(if *id == "github" {
                    Arc::clone(&registry(&["github"]).current()[0])
                } else {
                    Arc::new(openid(id, label, issuer))
                });
            }
            let app = app_with(Arc::new(Providers::new(list))).await;
            let expected: Vec<(&str, &str)> =
                set.iter().map(|(id, label, _)| (*id, *label)).collect();

            let cookie = pending_request(&app).await;
            let login = get(&app, &login(&cookie), &[("cookie", &cookie)]).await;
            assert_hardened(&login);
            assert_offers(&login, "id=\"sign-in\"", &expected);

            let setup = get(&app, "/setup", &[]).await;
            assert_hardened(&setup);
            assert_offers(&setup, "id=\"setup\"", &expected);
        }
    }

    /// `prompt=login` and `max_age=0` ask for a fresh sign-in; every provider stays on offer.
    #[tokio::test]
    async fn a_fresh_sign_in_request_still_offers_every_provider() {
        let app = app_with(registry(&["github", "google", "keycloak"])).await;
        let expected = [
            ("github", "GitHub"),
            ("google", "Google"),
            ("keycloak", "keycloak"),
        ];
        for extra in [
            "&prompt=login",
            "&max_age=0",
            "&prompt=login%20consent&max_age=0",
        ] {
            let reply = get(
                &app,
                &format!(
                    "/authorize?response_type=code&client_id=dashboard&redirect_uri=https%3A%2F%2Fdashboard.example.com%2Fcb\
                     &scope=openid&code_challenge={CHALLENGE}&code_challenge_method=S256{extra}"
                ),
                &[],
            )
            .await;
            assert_eq!(reply.status, StatusCode::SEE_OTHER, "{extra}");
            let cookie = reply.headers[header::SET_COOKIE]
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_owned();
            let page = get(&app, &login(&cookie), &[("cookie", &cookie)]).await;
            assert!(page.body.contains("Cluster Dashboard"), "{extra}");
            assert_offers(&page, "id=\"sign-in\"", &expected);
        }
    }

    /// The pages show the providers at the time of each request: an added, renamed or deleted
    /// provider shows on the next login and setup page, with the same router.
    #[tokio::test]
    async fn provider_buttons_follow_the_registry() {
        let providers = registry(&["github"]);
        let app = app_with(Arc::clone(&providers)).await;
        let cookie = pending_request(&app).await;
        let login = login(&cookie);
        let pages = [
            (login.as_str(), "id=\"sign-in\""),
            ("/setup", "id=\"setup\""),
        ];
        let check = async |expected: &[(&str, &str)]| {
            for (path, passkey) in pages {
                let page = get(&app, path, &[("cookie", &cookie)]).await;
                assert_offers(&page, passkey, expected);
            }
        };
        check(&[("github", "GitHub")]).await;

        let github = providers.get("github").unwrap();
        providers.replace(vec![
            Arc::clone(&github),
            Arc::new(openid(
                "keycloak",
                "Keycloak",
                "https://sso.example/realms/dev",
            )),
        ]);
        check(&[("github", "GitHub"), ("keycloak", "Keycloak")]).await;

        providers.replace(vec![
            Arc::clone(&github),
            Arc::new(openid(
                "keycloak",
                "Company SSO",
                "https://sso.example/realms/prod",
            )),
        ]);
        check(&[("github", "GitHub"), ("keycloak", "Company SSO")]).await;

        providers.replace(vec![Arc::new(openid(
            "keycloak",
            "Company SSO",
            "https://sso.example/realms/prod",
        ))]);
        check(&[("keycloak", "Company SSO")]).await;

        providers.replace(Vec::new());
        check(&[]).await;
    }
}
