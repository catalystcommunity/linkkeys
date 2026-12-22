package localrp_test

// The browser form POST hand-offs (docs/post-quantum-migration.md, D8).

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	localrp "github.com/catalystcommunity/linkkeys/sdks/local-rp/go"
)

func formValue(form localrp.BrowserForm, name string) (string, bool) {
	for _, f := range form.Fields {
		if f.Name == name {
			return f.Value, true
		}
	}
	return "", false
}

func TestBeginReturnsAFormPostToTheDiscoveredHost(t *testing.T) {
	_, _, config := beginWith(t, apisResolver("v=lk1 https=login.example.test/linkkeys"))
	config.UserDomain = "Alice+work@" + browserTestDomain
	redirect, _, err := localrp.BeginLocalLogin(config)
	if err != nil {
		t.Fatalf("BeginLocalLogin: %v", err)
	}
	form := redirect.Form
	if form.Action != "https://login.example.test/linkkeys/auth/local-rp" {
		t.Fatalf("form action %q", form.Action)
	}
	signed, ok := formValue(form, localrp.SignedRequestField)
	if !ok || !strings.Contains(redirect.RedirectURL, "signed_request="+signed) {
		t.Fatal("the form's signed_request is not the redirect URL's request")
	}
	if _, err := localrp.SignedLocalRpLoginRequestFromURLParam(signed); err != nil {
		t.Fatalf("form signed_request does not decode: %v", err)
	}
	if user, ok := formValue(form, localrp.UsernameField); !ok || user != "Alice+work" {
		t.Fatalf("form username %q, %v", user, ok)
	}
	if len(form.Fields) != 2 || form.Fields[0].Name != localrp.SignedRequestField {
		t.Fatalf("form fields %+v", form.Fields)
	}
}

func TestBeginFormHasNoUsernameWhenNoneIsGiven(t *testing.T) {
	redirect, _, _ := beginWith(t, &mapDNSResolver{err: errors.New("SERVFAIL")})
	if redirect.Form.Action != "https://"+browserTestDomain+"/auth/local-rp" {
		t.Fatalf("fallback form action %q", redirect.Form.Action)
	}
	if _, ok := formValue(redirect.Form, localrp.UsernameField); ok || len(redirect.Form.Fields) != 1 {
		t.Fatalf("form fields %+v", redirect.Form.Fields)
	}
}

func TestBeginActAsReturnsAFormPost(t *testing.T) {
	dns := apisResolver("v=lk1 tcp=linkkeys.ident.example.test https=login.example.test/linkkeys")
	_, redirect, _, _ := beginActAsWith(t, dns, "alice@"+browserTestDomain)
	if redirect.Form.Action != "https://login.example.test/linkkeys/auth/act-as" {
		t.Fatalf("form action %q", redirect.Form.Action)
	}
	signed, ok := formValue(redirect.Form, localrp.SignedRequestField)
	if !ok || !strings.Contains(redirect.RedirectURL, "signed_request="+signed) {
		t.Fatal("the form's signed_request is not the redirect URL's request")
	}
}

func TestAutoSubmitHTMLEscapesAndHasANoScriptButton(t *testing.T) {
	form := localrp.BrowserForm{
		Action: `https://idp.example.test/auth/local-rp?a=1&b="2"`,
		Fields: []localrp.FormField{
			{Name: localrp.SignedRequestField, Value: `abc"><script>alert(1)</script>`},
			{Name: localrp.UsernameField, Value: "o'neil&co"},
		},
	}
	page := form.AutoSubmitHTML()
	if strings.Contains(page, "<script>alert") || strings.Contains(page, `"2"`) || strings.Contains(page, "o'neil") {
		t.Fatalf("a value is not escaped:\n%s", page)
	}
	for _, want := range []string{
		`method="post"`,
		`action="https://idp.example.test/auth/local-rp?a=1&amp;b=&#34;2&#34;"`,
		`name="signed_request" value="abc&#34;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"`,
		`name="username" value="o&#39;neil&amp;co"`,
		`<button type="submit">Continue</button>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page has no %q:\n%s", want, page)
		}
	}
}

func TestBuildBrowserFormRefusesABadBase(t *testing.T) {
	for _, base := range []string{"http://idp.example.test", "https://user@idp.example.test", "https://idp.example.test?x=1"} {
		if _, err := localrp.BuildBrowserForm(base, localrp.BrowserRouteLocalRp, "sr", ""); err == nil {
			t.Errorf("base %q accepted", base)
		}
	}
}

func TestEncryptedTokenFromRequest(t *testing.T) {
	post := httptest.NewRequest(http.MethodPost, "https://app.example.test/cb", strings.NewReader("encrypted_token=tok-1&other=x"))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if got, err := localrp.EncryptedTokenFromRequest(post); err != nil || got != "tok-1" {
		t.Fatalf("POST: %q, %v", got, err)
	}

	// A POST reads the body only; a token in the query string is ignored.
	queryOnly := httptest.NewRequest(http.MethodPost, "https://app.example.test/cb?encrypted_token=tok-q", strings.NewReader(""))
	queryOnly.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if _, err := localrp.EncryptedTokenFromRequest(queryOnly); err == nil {
		t.Fatal("POST with the token only in the query was accepted")
	}

	get := httptest.NewRequest(http.MethodGet, "https://app.example.test/cb?encrypted_token=tok-2", nil)
	if got, err := localrp.EncryptedTokenFromRequest(get); err != nil || got != "tok-2" {
		t.Fatalf("GET: %q, %v", got, err)
	}

	if _, err := localrp.EncryptedTokenFromRequest(httptest.NewRequest(http.MethodGet, "https://app.example.test/cb", nil)); err == nil {
		t.Fatal("a callback with no token was accepted")
	}
}
