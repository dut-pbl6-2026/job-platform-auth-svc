using Auth.Core.OAuth;
using Xunit;

namespace Auth.Tests;

public class OAuthRedirectUriTests
{
    [Theory]
    [InlineData("https://example.com/callback")]
    [InlineData("https://example.com:8443/callback?state=1")]
    [InlineData("http://localhost:3000/callback")]
    [InlineData("http://127.0.0.1:5000/callback")]
    [InlineData("http://[::1]:5000/callback")]
    public void ValidUris_AreAccepted(string uri)
    {
        Assert.True(OAuthRedirectUri.IsValid(uri));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("/relative")]
    [InlineData("http://example.com/callback")]
    [InlineData("ftp://example.com/callback")]
    [InlineData("javascript:alert(1)")]
    [InlineData("https://user:secret@example.com/callback")]
    [InlineData("https://example.com/callback#fragment")]
    public void InvalidUris_AreRejected(string? uri)
    {
        Assert.False(OAuthRedirectUri.IsValid(uri));
    }

    [Fact]
    public void Matches_RequiresExactUri()
    {
        Assert.True(OAuthRedirectUri.Matches("https://example.com/cb", "https://example.com/cb"));
        Assert.False(OAuthRedirectUri.Matches("https://example.com/cb", "https://example.com/cb2"));
        Assert.False(OAuthRedirectUri.Matches("https://example.com/cb", "https://evil.example.com/cb"));
    }

    [Fact]
    public void Matches_AllowsADifferentPortOnlyForLoopback()
    {
        Assert.True(OAuthRedirectUri.Matches("http://127.0.0.1:1111/cb", "http://127.0.0.1:2222/cb"));
        Assert.False(OAuthRedirectUri.Matches("https://example.com:1111/cb", "https://example.com:2222/cb"));
    }

    [Fact]
    public void Matches_RejectsDifferentLoopbackPathOrHost()
    {
        Assert.False(OAuthRedirectUri.Matches("http://127.0.0.1:1111/cb", "http://127.0.0.1:1111/other"));
        Assert.False(OAuthRedirectUri.Matches("http://127.0.0.1:1111/cb", "http://localhost:1111/cb"));
    }

    [Fact]
    public void Matches_NullIsRejected()
    {
        Assert.False(OAuthRedirectUri.Matches(null, "https://example.com/cb"));
        Assert.False(OAuthRedirectUri.Matches("https://example.com/cb", null));
    }
}
