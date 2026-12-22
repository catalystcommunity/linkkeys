package regularrp

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// The browser steps of a login: the authorize form POST and the POST
// callback (docs/post-quantum-migration.md, D8).

func TestAuthorizeForm(t *testing.T) {
	form, err := AuthorizeForm("https://idp.example/base/", "c2lnbmVk", "alice@idp.example")
	if err != nil {
		t.Fatal(err)
	}
	if form.Action != "https://idp.example/base/auth/authorize" {
		t.Errorf("action %s", form.Action)
	}
	if form.Fields.Get("signed_request") != "c2lnbmVk" || form.Fields.Get("username") != "alice@idp.example" || len(form.Fields) != 2 {
		t.Errorf("fields %v", form.Fields)
	}
	noUser := must[BrowserForm](t)(AuthorizeForm("https://idp.example", "x", ""))
	if _, ok := noUser.Fields["username"]; ok {
		t.Error("an empty username was sent")
	}
	for name, base := range map[string]string{
		"http":        "http://idp.example",
		"query":       "https://idp.example?a=b",
		"credentials": "https://u:p@idp.example",
		"relative":    "/auth",
	} {
		if _, err := AuthorizeForm(base, "x", ""); err == nil {
			t.Errorf("%s: accepted %s", name, base)
		}
	}
	if _, err := AuthorizeForm("https://idp.example", "", ""); err == nil {
		t.Error("an empty signed request was accepted")
	}
	if _, err := AuthorizeForm("http://127.0.0.1:8080", "x", ""); err != nil {
		t.Errorf("loopback http: %v", err)
	}
}

func TestBrowserFormHTMLEscapesAndHasContinueButton(t *testing.T) {
	form := BrowserForm{
		Action: `https://idp.example/auth/authorize?"><script>`,
		Fields: url.Values{"signed_request": {`a"b<c>`}, "username": {"bob"}},
	}
	page := form.HTML()
	for _, want := range []string{
		`method="post"`,
		`action="https://idp.example/auth/authorize?&#34;&gt;&lt;script&gt;"`,
		`name="signed_request" value="a&#34;b&lt;c&gt;"`,
		`name="username" value="bob"`,
		`<button type="submit">Continue</button>`,
		`document.forms[0].submit()`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page has no %q:\n%s", want, page)
		}
	}
	if strings.Contains(page, `a"b<c>`) {
		t.Error("a field value is not escaped")
	}
}

func TestCallbackEncryptedTokenFromPOST(t *testing.T) {
	token := strings.Repeat("A", 6000) // a sealed X-Wing token is several kilobytes
	req := httptest.NewRequest(http.MethodPost, "https://app.example/callback?lk_state=s", strings.NewReader(url.Values{"encrypted_token": {token}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	got, err := CallbackEncryptedToken(req)
	if err != nil || got != token {
		t.Fatalf("POST callback: %v (%d bytes)", err, len(got))
	}

	// A token in the query of a POST is not the form field.
	req = httptest.NewRequest(http.MethodPost, "https://app.example/callback?encrypted_token=q", strings.NewReader(""))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if _, err := CallbackEncryptedToken(req); err == nil {
		t.Error("a POST with the token only in the query was accepted")
	}

	// An oversized body is refused.
	req = httptest.NewRequest(http.MethodPost, "https://app.example/callback", strings.NewReader("encrypted_token="+strings.Repeat("A", maxCallbackBody+1)))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if _, err := CallbackEncryptedToken(req); err == nil {
		t.Error("an oversized body was accepted")
	}
}

func TestCallbackEncryptedTokenGETFallbackAndRefusals(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "https://app.example/callback?encrypted_token=abc", nil)
	if got, err := CallbackEncryptedToken(req); err != nil || got != "abc" {
		t.Fatalf("GET fallback: %q %v", got, err)
	}
	if _, err := CallbackEncryptedToken(httptest.NewRequest(http.MethodGet, "https://app.example/callback", nil)); err == nil {
		t.Error("a callback without a token was accepted")
	}
	if _, err := CallbackEncryptedToken(httptest.NewRequest(http.MethodPut, "https://app.example/callback?encrypted_token=abc", nil)); err == nil {
		t.Error("a PUT callback was accepted")
	}
}

func TestPendingLoginCookieSurvivesCrossSitePOST(t *testing.T) {
	c := PendingLoginCookie("lk_pending", "v", 10*time.Minute)
	if c.SameSite != http.SameSiteNoneMode || !c.Secure || !c.HttpOnly || c.MaxAge != 600 || c.Path != "/" {
		t.Fatalf("cookie %+v", c)
	}
	if s := c.String(); !strings.Contains(s, "SameSite=None") || !strings.Contains(s, "Secure") {
		t.Fatalf("cookie header %s", s)
	}
}
