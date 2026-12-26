using System.Text;
using Auth.Core.OAuth;
using Xunit;

namespace Auth.Tests;

public class OAuthClientAuthenticationTests
{
    private static string Basic(string value) =>
        "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(value));

    [Fact]
    public void Parse_ReadsBasicCredentials()
    {
        var credentials = OAuthClientAuthentication.Parse(Basic("client-1:secret"), bodyClientId: null);

        Assert.NotNull(credentials);
        Assert.Equal("client-1", credentials.ClientId);
        Assert.Equal("secret", credentials.ClientSecret);
    }

    [Fact]
    public void Parse_FormDecodesBasicCredentials()
    {
        var credentials = OAuthClientAuthentication.Parse(Basic("client%3A1:sec+ret"), bodyClientId: null);

        Assert.NotNull(credentials);
        Assert.Equal("client:1", credentials.ClientId);
        Assert.Equal("sec ret", credentials.ClientSecret);
    }

    [Fact]
    public void Parse_UsesBodyClientIdForPublicClients()
    {
        var credentials = OAuthClientAuthentication.Parse(authorizationHeader: null, bodyClientId: "client-1");

        Assert.NotNull(credentials);
        Assert.Equal("client-1", credentials.ClientId);
        Assert.Null(credentials.ClientSecret);
    }

    [Fact]
    public void Parse_RejectsMismatchedBodyClientId()
    {
        Assert.Null(OAuthClientAuthentication.Parse(Basic("client-1:secret"), "client-2"));
    }

    [Theory]
    [InlineData("Bearer abc")]
    [InlineData("Basic !!!not-base64!!!")]
    [InlineData("Basic " + "bm9jb2xvbg==")]
    public void Parse_RejectsMalformedAuthorization(string header)
    {
        Assert.Null(OAuthClientAuthentication.Parse(header, bodyClientId: null));
    }

    [Fact]
    public void Parse_WithoutHeaderOrBody_ReturnsNull()
    {
        Assert.Null(OAuthClientAuthentication.Parse(null, null));
        Assert.Null(OAuthClientAuthentication.Parse("", "  "));
    }

    [Fact]
    public void Verify_PublicClientRequiresNoSecret()
    {
        Assert.True(OAuthClientAuthentication.Verify(new("client-1", null), storedSecretHash: null));
        Assert.False(OAuthClientAuthentication.Verify(new("client-1", "secret"), storedSecretHash: null));
    }

    [Fact]
    public void Verify_ConfidentialClientRequiresTheMatchingSecret()
    {
        var hash = OAuthTokenHasher.Hash("secret");

        Assert.True(OAuthClientAuthentication.Verify(new("client-1", "secret"), hash));
        Assert.False(OAuthClientAuthentication.Verify(new("client-1", "wrong"), hash));
        Assert.False(OAuthClientAuthentication.Verify(new("client-1", null), hash));
    }
}
