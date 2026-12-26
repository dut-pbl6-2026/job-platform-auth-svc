using Auth.Core.OAuth;
using Xunit;

namespace Auth.Tests;

public class OAuthServerMetadataTests
{
    [Fact]
    public void Metadata_DescribesTheAuthorizationServer()
    {
        var metadata = OAuthServerMetadata.Create("https://auth.example.com/");

        Assert.Equal("https://auth.example.com", metadata["issuer"]);
        Assert.Equal("https://auth.example.com/oauth/authorize", metadata["authorization_endpoint"]);
        Assert.Equal("https://auth.example.com/oauth/token", metadata["token_endpoint"]);
        Assert.Equal("https://auth.example.com/oauth/register", metadata["registration_endpoint"]);
        Assert.Equal("https://auth.example.com/oauth/revoke", metadata["revocation_endpoint"]);
    }

    [Fact]
    public void Metadata_AdvertisesOnlyPkceS256()
    {
        var metadata = OAuthServerMetadata.Create("https://auth.example.com");

        Assert.Equal(["S256"], (string[])metadata["code_challenge_methods_supported"]);
        Assert.Equal(["code"], (string[])metadata["response_types_supported"]);
    }

    [Fact]
    public void Metadata_AdvertisesRefreshAndTokenExchange()
    {
        var grants = (string[])OAuthServerMetadata.Create("https://auth.example.com")["grant_types_supported"];

        Assert.Contains("authorization_code", grants);
        Assert.Contains("refresh_token", grants);
        Assert.Contains(OAuthServerMetadata.TokenExchangeGrant, grants);
        Assert.DoesNotContain("implicit", grants);
        Assert.DoesNotContain("password", grants);
    }

    [Fact]
    public void Metadata_ListsEveryKnownScope()
    {
        var scopes = (IReadOnlyList<string>)OAuthServerMetadata.Create("https://auth.example.com")["scopes_supported"];

        Assert.Equal(OAuthScopes.All, scopes);
    }

    [Fact]
    public void Metadata_SupportsPublicAndConfidentialClients()
    {
        var methods = (string[])OAuthServerMetadata.Create("https://auth.example.com")["token_endpoint_auth_methods_supported"];

        Assert.Contains("none", methods);
        Assert.Contains("client_secret_basic", methods);
    }
}
