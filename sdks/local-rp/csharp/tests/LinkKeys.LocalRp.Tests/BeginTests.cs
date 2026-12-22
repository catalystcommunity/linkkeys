using LinkKeys.LocalRp.Dns;

namespace LinkKeys.LocalRp.Tests;

/// <summary>
/// Unit tests for <see cref="Begin"/> (mirrors the Rust/Go/Java SDKs' own begin-module
/// tests). Every config here injects <see cref="NoDns"/>, a resolver that fails every
/// lookup, so begin takes its documented fallback (<c>https://&lt;identity domain&gt;</c>)
/// and no test performs a live DNS request. Discovery itself is covered by
/// <see cref="BrowserTests"/>.
/// </summary>
public class BeginTests
{
    private sealed class FailingDnsResolver : IDnsResolver
    {
        public IReadOnlyList<string> TxtLookup(string name) =>
            throw new SdkException(SdkException.ErrorKind.Dns, $"no DNS in unit tests: {name}");
    }

    private static readonly IDnsResolver NoDns = new FailingDnsResolver();

    private static Identity.LocalRpKeyMaterial Material() =>
        Identity.GenerateLocalRpIdentity(new Identity.GenerateLocalRpIdentityConfig("Test App", DateTimeOffset.UtcNow));

    [Fact]
    public void BeginDefaultsClaimsAndProducesPendingState()
    {
        var m = Material();
        var result = Begin.BeginLocalLogin(
            new Begin.BeginLocalLoginConfig(m, "http://localhost:8080/callback", "example.com", DateTimeOffset.UtcNow, Dns: NoDns));

        Assert.StartsWith("https://example.com/auth/local-rp?signed_request=", result.Redirect.RedirectUrl);
        Assert.Equal("example.com", result.Pending.UserDomain);
        Assert.Equal("http://localhost:8080/callback", result.Pending.CallbackUrl);
        Assert.Equal(32, result.Pending.Nonce.Length);
        Assert.Equal(32, result.Pending.State.Length);
        Assert.Equal(Begin.DefaultRequiredClaims, result.Pending.RequiredClaims);
    }

    [Fact]
    public void BeginReturnsAFormPostWithTheSignedRequest()
    {
        var m = Material();
        var now = DateTimeOffset.UtcNow;
        var result = Begin.BeginLocalLogin(
            new Begin.BeginLocalLoginConfig(m, "http://localhost:8080/callback", "alice@example.com", now, Dns: NoDns));

        var form = result.Redirect.Form;
        Assert.Equal("https://example.com/auth/local-rp", form.Action);
        Assert.Equal(["signed_request", "username"], form.Fields.Select(f => f.Key));
        Assert.Equal("alice", form.Fields[1].Value);

        // The form carries the same signed request as the GET URL, and it verifies.
        Assert.Contains("signed_request=" + form.Fields[0].Value + "&", result.Redirect.RedirectUrl);
        var signed = UrlEncoding.SignedLocalRpLoginRequestFromUrlParam(form.Fields[0].Value);
        var request = LocalRp.VerifyLocalRpLoginRequest(signed, now, LocalRp.DefaultClockSkewSeconds);
        Assert.Equal("http://localhost:8080/callback", request.CallbackUrl);
        Assert.Equal(m.Fingerprint, Wire.Codec.DecodeLocalRpDescriptor(request.Descriptor.Descriptor).Fingerprint);

        var html = form.AutoSubmitHtml();
        Assert.Contains("<form method=\"post\" action=\"https://example.com/auth/local-rp\"", html);
        Assert.Contains($"name=\"signed_request\" value=\"{form.Fields[0].Value}\"", html);
        Assert.Contains("<button type=\"submit\">Continue</button>", html);
        Assert.Contains("document.forms[0].submit()", html);
        Assert.Equal($"signed_request={form.Fields[0].Value}&username=alice", form.EncodedBody());
    }

    [Fact]
    public void AutoSubmitHtmlEscapesValues()
    {
        var form = new Browser.BrowserForm("https://example.com/a?x=\"1\"&y=<2>", [new("signed_request", "\"><script>x</script>")]);
        var html = form.AutoSubmitHtml();
        Assert.DoesNotContain("<script>x</script>", html);
        Assert.Contains("&quot;&gt;&lt;script&gt;", html);
        Assert.Contains("action=\"https://example.com/a?x=&quot;1&quot;&amp;y=&lt;2&gt;\"", html);
    }

    /// <summary>
    /// SEC fix: <see cref="Begin.PendingLogin.RequiredClaims"/> must retain whatever the
    /// caller supplied (not silently fall back to the default set) -- it is what
    /// <see cref="Complete.CompleteLocalLogin"/> later enforces the redeemed claims
    /// against.
    /// </summary>
    [Fact]
    public void BeginRetainsCallerSuppliedRequiredClaimsInPendingState()
    {
        var m = Material();
        var config = new Begin.BeginLocalLoginConfig(
            m, "http://localhost/callback", "example.com", DateTimeOffset.UtcNow, RequiredClaims: ["email", "handle"], Dns: NoDns);
        var result = Begin.BeginLocalLogin(config);
        Assert.Equal(["email", "handle"], result.Pending.RequiredClaims);
    }

    [Fact]
    public void BeginParsesIdentityInput()
    {
        var m = Material();
        var result = Begin.BeginLocalLogin(
            new Begin.BeginLocalLoginConfig(m, "http://localhost/callback", "Alice+work@ID.Example.TEST", DateTimeOffset.UtcNow, Dns: NoDns));
        Assert.EndsWith("&username=Alice%2Bwork", result.Redirect.RedirectUrl);
        Assert.Equal("id.example.test", result.Pending.UserDomain);
        foreach (var input in new[] { "alice", "alice@@example.test", "https://example.test" })
        {
            Assert.Throws<SdkException>(() => Begin.BeginLocalLogin(
                new Begin.BeginLocalLoginConfig(m, "http://localhost/callback", input, DateTimeOffset.UtcNow, Dns: NoDns)));
        }
    }

    /// <summary>
    /// <see cref="Begin.PendingLogin"/> is what the app persists between
    /// <see cref="Begin.BeginLocalLogin"/> and <see cref="Complete.CompleteLocalLogin"/>
    /// (e.g. in a server-side session store) -- it must round-trip through an ordinary
    /// app-side serialize form, RequiredClaims included, or a login that began requiring
    /// e.g. <c>handle</c> could silently lose that requirement between begin and
    /// complete. Uses the BCL's <see cref="System.Text.Json"/> (no extra dependency,
    /// records serialize natively) as a representative serialize form.
    /// </summary>
    [Fact]
    public void PendingLoginRoundTripsThroughJsonSerialization()
    {
        var m = Material();
        var config = new Begin.BeginLocalLoginConfig(
            m, "http://localhost/callback", "example.com", DateTimeOffset.UtcNow, RequiredClaims: ["email", "handle"], Dns: NoDns);
        var result = Begin.BeginLocalLogin(config);

        var json = System.Text.Json.JsonSerializer.Serialize(result.Pending);
        var roundTripped = System.Text.Json.JsonSerializer.Deserialize<Begin.PendingLogin>(json);

        // Field-by-field, not record Equals: byte[]-typed record members compare by
        // reference (arrays don't override Equals), so a synthesized record equality
        // check would fail here even on a fully correct round-trip.
        Assert.NotNull(roundTripped);
        Assert.Equal(result.Pending.Nonce, roundTripped.Nonce);
        Assert.Equal(result.Pending.State, roundTripped.State);
        Assert.Equal(result.Pending.UserDomain, roundTripped.UserDomain);
        Assert.Equal(result.Pending.CallbackUrl, roundTripped.CallbackUrl);
        Assert.Equal(["email", "handle"], roundTripped.RequiredClaims);
    }

    [Fact]
    public void BeginRejectsNonHttpCallbackScheme()
    {
        var m = Material();
        Assert.Throws<SdkException>(() => Begin.BeginLocalLogin(
            new Begin.BeginLocalLoginConfig(m, "myapp://callback", "example.com", DateTimeOffset.UtcNow, Dns: NoDns)));
    }

    [Fact]
    public void BeginRejectsEmptyUserDomain()
    {
        var m = Material();
        Assert.Throws<SdkException>(() => Begin.BeginLocalLogin(
            new Begin.BeginLocalLoginConfig(m, "http://localhost/callback", "", DateTimeOffset.UtcNow, Dns: NoDns)));
    }

    [Fact]
    public void BeginTwoCallsNeverReuseNonceOrState()
    {
        var m = Material();
        var r1 = Begin.BeginLocalLogin(
            new Begin.BeginLocalLoginConfig(m, "http://localhost/callback", "example.com", DateTimeOffset.UtcNow, Dns: NoDns));
        var r2 = Begin.BeginLocalLogin(
            new Begin.BeginLocalLoginConfig(m, "http://localhost/callback", "example.com", DateTimeOffset.UtcNow, Dns: NoDns));
        Assert.NotEqual(r1.Pending.Nonce, r2.Pending.Nonce);
        Assert.NotEqual(r1.Pending.State, r2.Pending.State);
    }
}
