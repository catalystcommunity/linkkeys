package regularrp

import (
	"html"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Browser steps of a login. A signed request and a sealed token with
// post-quantum signatures and ciphertexts are several kilobytes, so both
// travel in form POST bodies, not in URL query strings
// (docs/post-quantum-migration.md, D8):
//
//   - Authorize: the application's page auto-submits a form
//     `POST <idp>/auth/authorize` with the field signed_request (the value
//     that Rp/sign-request returns) and an optional username. AuthorizeForm
//     builds it. BrowserForm.HTML renders it.
//   - Callback: the IDP sends the browser with `POST` to callback_url,
//     exactly as signed, with the form field encrypted_token. Read it with
//     CallbackEncryptedToken, then give it to Rp/decrypt-token.
//
// The callback POST is a cross-site top-level navigation. The browser does
// not send SameSite=Lax or SameSite=Strict cookies with it. Keep the pending
// login state in a cookie from PendingLoginCookie (SameSite=None; Secure),
// or keep state that does not depend on a cookie.

// BrowserForm is a form POST that the user's browser sends to the IDP.
type BrowserForm struct {
	// Action is the absolute target URL.
	Action string
	// Fields are the form fields, sent as
	// application/x-www-form-urlencoded.
	Fields url.Values
}

// AuthorizeForm builds the authorize form POST: target
// <browserBase>/auth/authorize, field signed_request, and the field username
// when username is not empty. signedRequest is the SignedRequest value that
// Rp/sign-request returns. The rules for browserBase are the same as for
// GrantRequestURL.
func AuthorizeForm(browserBase, signedRequest, username string) (BrowserForm, error) {
	if signedRequest == "" {
		return BrowserForm{}, &ProtocolError{Detail: "the signed request must not be empty"}
	}
	action, err := browserEndpoint(browserBase, "/auth/authorize")
	if err != nil {
		return BrowserForm{}, err
	}
	fields := url.Values{"signed_request": {signedRequest}}
	if username != "" {
		fields.Set("username", username)
	}
	return BrowserForm{Action: action, Fields: fields}, nil
}

// HTML renders a small page that submits the form at once. When JavaScript
// is off, the user clicks the Continue button. Every value is HTML-escaped.
// The page has one inline script; a Content-Security-Policy that blocks
// inline scripts leaves the Continue button, which still works.
func (f BrowserForm) HTML() string {
	var b strings.Builder
	b.WriteString("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>Continue</title></head><body>\n")
	b.WriteString(`<form method="post" enctype="application/x-www-form-urlencoded" action="`)
	b.WriteString(html.EscapeString(f.Action))
	b.WriteString("\">\n")
	names := make([]string, 0, len(f.Fields))
	for name := range f.Fields {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		for _, value := range f.Fields[name] {
			b.WriteString(`<input type="hidden" name="`)
			b.WriteString(html.EscapeString(name))
			b.WriteString(`" value="`)
			b.WriteString(html.EscapeString(value))
			b.WriteString("\">\n")
		}
	}
	b.WriteString("<button type=\"submit\">Continue</button>\n</form>\n")
	b.WriteString("<script>document.forms[0].submit();</script>\n</body></html>\n")
	return b.String()
}

// CallbackEncryptedToken reads the encrypted_token of a login callback. The
// IDP sends it as a form field of a POST
// (application/x-www-form-urlencoded). For one release, a GET with
// ?encrypted_token= is also accepted. The body is limited to maxCallbackBody
// bytes. Give the token to Rp/decrypt-token.
func CallbackEncryptedToken(r *http.Request) (string, error) {
	var token string
	switch r.Method {
	case http.MethodPost:
		if r.Body == nil {
			return "", &ProtocolError{Detail: "the callback POST has no body"}
		}
		r.Body = http.MaxBytesReader(nil, r.Body, maxCallbackBody)
		if err := r.ParseForm(); err != nil {
			return "", &ProtocolError{Detail: "the callback form does not parse: " + err.Error()}
		}
		token = r.PostForm.Get("encrypted_token")
	case http.MethodGet:
		token = r.URL.Query().Get("encrypted_token")
	default:
		return "", &ProtocolError{Detail: "the callback must be a POST"}
	}
	if token == "" {
		return "", &ProtocolError{Detail: "the callback has no encrypted_token"}
	}
	return token, nil
}

// maxCallbackBody bounds the callback form body. A sealed token is a few
// kilobytes.
const maxCallbackBody = 256 * 1024

// PendingLoginCookie makes a cookie for pending login state that the browser
// also sends with the cross-site callback POST: SameSite=None, Secure, and
// HttpOnly, for the path "/". The value must not be guessable, and the
// application must check it on the callback.
func PendingLoginCookie(name, value string, maxAge time.Duration) *http.Cookie {
	return &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   int(maxAge / time.Second),
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteNoneMode,
	}
}
