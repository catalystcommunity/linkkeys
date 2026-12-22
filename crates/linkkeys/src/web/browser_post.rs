//! Browser hand-offs that carry signed requests and sealed tokens in form
//! POST bodies, never in URLs (docs/post-quantum-migration.md, D8).
//!
//! With ML-DSA and X-Wing, a signed request or a sealed token is several KB
//! to about 15 KB of base64. Many proxies limit the request line and the
//! response headers to 8 KB. A URL also goes into proxy logs and browser
//! history. So these values travel in form bodies:
//!
//! - **Entry.** A relying party sends the browser to `POST /auth/authorize`,
//!   `POST /auth/act-as` or `POST /auth/local-rp` with a form body. The
//!   server checks the request, then answers with the UI document
//!   (`index.html`) with one more element: a JSON data block
//!   (`<script type="application/json" id="linkkeys-handoff">`) that holds the
//!   signed request and the `/app/...` path. The UI moves the signed request
//!   to session storage and changes the address to that path. The signed
//!   request is not put in a URL, and the server stores nothing. This keeps
//!   the hand-off correct with more than one replica.
//! - **Return.** The UI gets `callback_url` and `encrypted_token` from the
//!   complete operation. The CSP of the UI documents has `form-action
//!   'self'`, so the UI cannot post a form to the application. The UI posts
//!   the two fields to `POST /auth/return` on its own origin. That route
//!   accepts same-origin requests only, so it is not an open POST relay. It
//!   answers with a small page that posts `encrypted_token` to the callback
//!   URL. The page has its own CSP: no sources except one inline script with
//!   a per-response nonce. It has no `form-action` directive: browsers apply
//!   `form-action` to the redirects after the submission, and an application
//!   callback can redirect to a different origin. The page has only
//!   server-written, escaped content, so a `form-action` would add no
//!   protection. Without JavaScript, the person selects "Continue".

use rand::Rng;
use rocket::form::{Form, FromForm};
use rocket::http::{ContentType, Status};
use rocket::request::{FromRequest, Outcome};
use rocket::response::{Redirect, Responder, Response};
use rocket::{Request, State};
use std::io::Cursor;

/// The form field that carries the sealed token to the application.
pub const ENCRYPTED_TOKEN_FIELD: &str = "encrypted_token";

/// The id of the JSON data block in the UI document of a POST entry.
const HANDOFF_ELEMENT_ID: &str = "linkkeys-handoff";

/// Where an application callback goes: the callback URL of the signed
/// request and the sealed token for the application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RpCallback {
    pub callback_url: String,
    pub encrypted_token: String,
}

impl RpCallback {
    /// The callback URL with the token in the query string. Only a device
    /// sign-in uses this: its client gets the value over TCP, not in a
    /// browser (`Device/authorize`).
    pub fn query_url(&self) -> String {
        let separator = if self.callback_url.contains('?') {
            '&'
        } else {
            '?'
        };
        format!(
            "{}{separator}{ENCRYPTED_TOKEN_FIELD}={}",
            self.callback_url, self.encrypted_token
        )
    }
}

/// A checked entry request for the browser app: the `/app/...` path of its
/// gateway page (with a `username` query when one was given) and the signed
/// request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AppEntry {
    pub app_path: String,
    pub signed_request: String,
}

impl AppEntry {
    pub fn new(base_path: &str, username: Option<&str>, signed_request: &str) -> Self {
        let username_query = username
            .filter(|value| !value.is_empty())
            .map(|value| format!("?username={}", urlencoding::encode(value)))
            .unwrap_or_default();
        Self {
            app_path: format!("{base_path}{username_query}"),
            signed_request: signed_request.to_string(),
        }
    }

    /// The GET entry: the signed request goes in the URL fragment. Kept for
    /// relying parties that still send a GET.
    pub fn fragment_redirect(&self) -> Redirect {
        Redirect::found(format!(
            "{}#request={}",
            self.app_path,
            urlencoding::encode(&self.signed_request)
        ))
    }

    /// The POST entry: the UI document with the hand-off data block.
    pub async fn handoff_page(
        &self,
        ui: &State<crate::services::ui::LoadedUiConfiguration>,
    ) -> Result<AppHandoffPage, Status> {
        let index = super::configured_ui_asset(std::path::Path::new("index.html"), ui)
            .await
            .ok_or(Status::NotFound)?;
        let html = String::from_utf8(index.bytes).map_err(|_| Status::InternalServerError)?;
        Ok(AppHandoffPage(inject_handoff(&html, self)))
    }
}

/// Put the hand-off data block in the UI document, before `</head>`.
fn inject_handoff(html: &str, entry: &AppEntry) -> String {
    let data = serde_json::json!({
        "path": entry.app_path,
        "request": entry.signed_request,
    })
    .to_string()
    // The block must not end early or open markup.
    .replace('<', "\\u003c")
    .replace('>', "\\u003e")
    .replace('&', "\\u0026");
    let block =
        format!(r#"<script type="application/json" id="{HANDOFF_ELEMENT_ID}">{data}</script>"#);
    match html.to_ascii_lowercase().find("</head>") {
        Some(at) => format!("{}{block}{}", &html[..at], &html[at..]),
        None => format!("{block}{html}"),
    }
}

/// The UI document of a POST entry. It holds a signed request, so it is
/// never cached.
pub(super) struct AppHandoffPage(String);

impl<'r> Responder<'r, 'static> for AppHandoffPage {
    fn respond_to(self, _request: &'r Request<'_>) -> rocket::response::Result<'static> {
        Response::build()
            .header(ContentType::HTML)
            .raw_header("Cache-Control", "no-store")
            .sized_body(self.0.len(), Cursor::new(self.0))
            .ok()
    }
}

/// A request that a document of this origin sent. A browser sends
/// `Sec-Fetch-Site`; an older browser sends only `Origin`, which must name
/// the host of the request.
pub(super) struct SameOrigin;

#[rocket::async_trait]
impl<'r> FromRequest<'r> for SameOrigin {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, ()> {
        let headers = request.headers();
        let same_origin = match headers.get_one("Sec-Fetch-Site") {
            Some(site) => site.eq_ignore_ascii_case("same-origin"),
            None => match (headers.get_one("Origin"), headers.get_one("Host")) {
                (Some(origin), Some(host)) => origin
                    .split_once("://")
                    .is_some_and(|(_, authority)| authority.eq_ignore_ascii_case(host)),
                _ => false,
            },
        };
        if same_origin {
            Outcome::Success(SameOrigin)
        } else {
            Outcome::Error((Status::Forbidden, ()))
        }
    }
}

/// The locale for a server-written page, from `Accept-Language`.
pub(super) struct PageLocale(String);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for PageLocale {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, ()> {
        let accept = request.headers().get_one("Accept-Language").unwrap_or("");
        Outcome::Success(PageLocale(liblinkkeys::i18n::negotiate(accept, None)))
    }
}

#[derive(FromForm)]
pub(super) struct ReturnForm {
    callback_url: String,
    encrypted_token: String,
}

/// A callback URL the return page can post to: `http` or `https`, with a
/// host. The signed request was checked when the token was sealed; this
/// check only keeps other schemes (such as `javascript:`) out of the page.
fn usable_callback_url(value: &str) -> bool {
    reqwest::Url::parse(value)
        .is_ok_and(|url| matches!(url.scheme(), "http" | "https") && url.host().is_some())
}

/// A sealed token as the server writes it: unpadded base64url, at most one
/// TCP frame long.
fn usable_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= crate::tcp::MAX_FRAME_SIZE
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The return step: the UI posts the result of a complete operation here,
/// and the answer posts the token to the application.
#[rocket::post("/auth/return", data = "<form>")]
pub(super) fn auth_return_post(
    _origin: SameOrigin,
    locale: PageLocale,
    form: Form<ReturnForm>,
) -> Result<AutoPostPage, Status> {
    let form = form.into_inner();
    if !usable_callback_url(&form.callback_url) || !usable_token(&form.encrypted_token) {
        return Err(Status::BadRequest);
    }
    Ok(AutoPostPage::new(
        &locale.0,
        &RpCallback {
            callback_url: form.callback_url,
            encrypted_token: form.encrypted_token,
        },
    ))
}

/// A page that posts the sealed token to the application callback.
pub(super) struct AutoPostPage {
    html: String,
    nonce: String,
}

impl AutoPostPage {
    fn new(locale: &str, callback: &RpCallback) -> Self {
        use base64ct::{Base64UrlUnpadded, Encoding};
        let mut nonce = [0u8; 18];
        rand::thread_rng().fill(&mut nonce);
        let nonce = Base64UrlUnpadded::encode_string(&nonce);
        let t = |key| html_escape(liblinkkeys::i18n::t(locale, key));
        let html = format!(
            concat!(
                "<!DOCTYPE html>\n",
                "<html lang=\"{lang}\"><head><meta charset=\"utf-8\">",
                "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">",
                "<title>{title}</title></head><body>",
                "<form id=\"linkkeys-return\" method=\"post\" action=\"{action}\">",
                "<input type=\"hidden\" name=\"{field}\" value=\"{token}\">",
                "<p>{body}</p><button type=\"submit\">{button}</button></form>",
                "<script nonce=\"{nonce}\">",
                "document.getElementById(\"linkkeys-return\").submit();",
                "</script></body></html>\n"
            ),
            lang = html_escape(locale),
            title = t("server.return.title"),
            action = html_escape(&callback.callback_url),
            field = ENCRYPTED_TOKEN_FIELD,
            token = html_escape(&callback.encrypted_token),
            body = t("server.return.body"),
            button = t("server.return.continue"),
            nonce = nonce,
        );
        Self { html, nonce }
    }
}

impl<'r> Responder<'r, 'static> for AutoPostPage {
    fn respond_to(self, _request: &'r Request<'_>) -> rocket::response::Result<'static> {
        Response::build()
            .header(ContentType::HTML)
            .raw_header(
                "Content-Security-Policy",
                format!(
                    "default-src 'none'; script-src 'nonce-{}'; base-uri 'none'; frame-ancestors 'none'",
                    self.nonce
                ),
            )
            .raw_header("Cache-Control", "no-store")
            .sized_body(self.html.len(), Cursor::new(self.html))
            .ok()
    }
}

fn html_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_url_appends_the_token() {
        let callback = RpCallback {
            callback_url: "https://app.test/cb".into(),
            encrypted_token: "abc".into(),
        };
        assert_eq!(
            callback.query_url(),
            "https://app.test/cb?encrypted_token=abc"
        );
        let callback = RpCallback {
            callback_url: "https://app.test/cb?x=1".into(),
            ..callback
        };
        assert_eq!(
            callback.query_url(),
            "https://app.test/cb?x=1&encrypted_token=abc"
        );
    }

    #[test]
    fn handoff_block_goes_before_head_end_and_cannot_close_the_script() {
        let entry = AppEntry::new("/app/authorize", Some("</script><b>"), "SR_1-x");
        let html = inject_handoff(
            "<html><head><title>x</title></HEAD><body></body></html>",
            &entry,
        );
        let block_at = html.find("id=\"linkkeys-handoff\"").unwrap();
        assert!(block_at < html.find("</HEAD>").unwrap());
        assert_eq!(html.matches("</script>").count(), 1);
        assert!(!html.contains("<b>"));
        assert!(html.contains(r#""request":"SR_1-x""#));
        assert!(html.contains("/app/authorize?username=%3C%2Fscript%3E%3Cb%3E"));
    }

    #[test]
    fn entry_without_username_has_no_query() {
        let entry = AppEntry::new("/app/local-rp", Some(""), "sr");
        assert_eq!(entry.app_path, "/app/local-rp");
    }

    #[test]
    fn return_page_checks_its_inputs() {
        assert!(usable_callback_url("https://app.test/cb?x=1"));
        assert!(usable_callback_url("http://127.0.0.1:8123/cb"));
        assert!(!usable_callback_url("javascript:alert(1)"));
        assert!(!usable_callback_url("data:text/html,x"));
        assert!(!usable_callback_url("/relative"));
        assert!(usable_token("AbC-_09"));
        assert!(!usable_token(""));
        assert!(!usable_token("a\"b"));
        assert!(!usable_token("a=b"));
    }

    #[test]
    fn return_page_escapes_and_uses_its_nonce() {
        let page = AutoPostPage::new(
            "en-US",
            &RpCallback {
                callback_url: "https://app.test/cb?a=1&b=\"2\"".into(),
                encrypted_token: "tok".into(),
            },
        );
        assert!(page
            .html
            .contains("action=\"https://app.test/cb?a=1&amp;b=&quot;2&quot;\""));
        assert!(page
            .html
            .contains("<input type=\"hidden\" name=\"encrypted_token\" value=\"tok\">"));
        assert!(page
            .html
            .contains(&format!("<script nonce=\"{}\">", page.nonce)));
        assert!(!page.html.contains("server.return."));
    }
}
