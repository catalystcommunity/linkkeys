namespace LinkKeys.LocalRp.Tests;

/// <summary><see cref="Complete.ReadCallback"/>: the POST form callback (D8) and the legacy GET form.</summary>
public class CallbackInputTests
{
    private const string Url = "https://app.example/callback";

    [Fact]
    public void PostFormFieldIsRead()
    {
        var input = Complete.ReadCallback("POST", Url, "application/x-www-form-urlencoded; charset=utf-8", "a=1&encrypted_token=abc-_x&b=2");
        Assert.Equal("abc-_x", input.EncryptedToken);
        Assert.Equal(Url, input.ArrivedUrl);
    }

    [Fact]
    public void PostFormFieldIsPercentDecoded()
    {
        var input = Complete.ReadCallback("post", Url, "application/x-www-form-urlencoded", "encrypted_token=ab%2Dc");
        Assert.Equal("ab-c", input.EncryptedToken);
    }

    [Fact]
    public void LegacyGetQueryIsRead()
    {
        var arrived = $"{Url}?encrypted_token=tok#frag";
        var input = Complete.ReadCallback("GET", arrived, null, null);
        Assert.Equal("tok", input.EncryptedToken);
        Assert.Equal(arrived, input.ArrivedUrl);
        Assert.Equal(Url, Complete.StripEncryptedTokenParam(input.ArrivedUrl.Split('#')[0]));
    }

    [Theory]
    [InlineData("POST", "application/json", "encrypted_token=x")]
    [InlineData("POST", null, "encrypted_token=x")]
    [InlineData("POST", "application/x-www-form-urlencoded", "other=x")]
    [InlineData("POST", "application/x-www-form-urlencoded", "encrypted_token=")]
    [InlineData("POST", "application/x-www-form-urlencoded", "encrypted_token=a&encrypted_token=b")]
    [InlineData("PUT", "application/x-www-form-urlencoded", "encrypted_token=x")]
    public void MalformedCallbacksAreRefused(string method, string? contentType, string body) =>
        Assert.Equal(
            SdkException.ErrorKind.InvalidInput,
            Assert.Throws<SdkException>(() => Complete.ReadCallback(method, Url, contentType, body)).Kind);

    [Fact]
    public void GetWithoutTokenIsRefused() =>
        Assert.Throws<SdkException>(() => Complete.ReadCallback("GET", Url, null, null));

    [Fact]
    public void PendingLoginCookieIsCrossSiteSafe()
    {
        Assert.Contains("SameSite=None", Complete.PendingLoginCookieAttributes);
        Assert.Contains("Secure", Complete.PendingLoginCookieAttributes);
    }
}
