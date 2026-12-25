using Auth.Core.OAuth;
using Xunit;

namespace Auth.Tests;

public class OAuthClientRegistrationTests
{
    private static OAuthClientRegistrationRequest Request(
        string? name = "MCP Client",
        IReadOnlyList<string>? redirects = null,
        IReadOnlyList<string>? grants = null,
        IReadOnlyList<string>? responses = null,
        string? authMethod = null,
        string? scope = null) => new()
        {
            ClientName = name,
            RedirectUris = redirects ?? ["https://client.example.com/callback"],
            GrantTypes = grants,
            ResponseTypes = responses,
            TokenEndpointAuthMethod = authMethod,
            Scope = scope,
        };

    [Fact]
    public void MinimalRequest_IsValidWithDefaults()
    {
        var valid = OAuthClientRegistrationValidator.TryValidate(Request(), out var registration, out var errors);

        Assert.True(valid);
        Assert.Empty(errors);
        Assert.Equal("MCP Client", registration.ClientName);
        Assert.Equal(["authorization_code", "refresh_token"], registration.GrantTypes);
        Assert.Equal(OAuthClientRegistrationValidator.PublicClientAuthMethod, registration.TokenEndpointAuthMethod);
        Assert.Equal(OAuthScopes.All, registration.Scopes);
    }

    [Fact]
    public void Metadata_IsReadFromRfc7591MemberNames()
    {
        var request = System.Text.Json.JsonSerializer.Deserialize<OAuthClientRegistrationRequest>(
            """
            {"client_name":"Agent","redirect_uris":["https://client.example.com/cb"],"grant_types":["authorization_code"],
             "response_types":["code"],"token_endpoint_auth_method":"none","scope":"profile:read cv:read","logo_uri":"x"}
            """);

        Assert.True(OAuthClientRegistrationValidator.TryValidate(request, out var registration, out _));
        Assert.Equal("Agent", registration.ClientName);
        Assert.Equal(["authorization_code"], registration.GrantTypes);
        Assert.Equal([OAuthScopes.ProfileRead, OAuthScopes.CvRead], registration.Scopes);
    }

    [Fact]
    public void RedirectUriTooLong_IsRejected()
    {
        var uri = "https://client.example.com/" + new string('a', OAuthClientRegistrationValidator.MaxRedirectUriLength);

        Assert.False(OAuthClientRegistrationValidator.TryValidate(Request(redirects: [uri]), out _, out var errors));
        Assert.Contains(errors, error => error.StartsWith("redirect_uri", StringComparison.Ordinal));
    }

    [Fact]
    public void TokenExchange_CannotBeSelfRegistered()
    {
        Assert.False(OAuthClientRegistrationValidator.TryValidate(
            Request(grants: [OAuthServerMetadata.TokenExchangeGrant]), out _, out var errors));
        Assert.Contains(errors, error => error.Contains("grant_type", StringComparison.Ordinal));
    }

    [Fact]
    public void FullRequest_IsValid()
    {
        var valid = OAuthClientRegistrationValidator.TryValidate(
            Request(
                redirects: ["https://client.example.com/cb", "http://127.0.0.1:33418/cb"],
                grants: ["authorization_code"],
                responses: ["code"],
                authMethod: OAuthClientRegistrationValidator.ConfidentialClientAuthMethod,
                scope: $"{OAuthScopes.ProfileRead} {OAuthScopes.CvGenerate}"),
            out var registration,
            out var errors);

        Assert.True(valid);
        Assert.Empty(errors);
        Assert.Equal(2, registration.RedirectUris.Count);
        Assert.Equal(2, registration.Scopes.Count);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void MissingName_IsRejected(string? name)
    {
        Assert.False(OAuthClientRegistrationValidator.TryValidate(Request(name: name), out _, out var errors));
        Assert.Contains(errors, error => error.Contains("client_name", StringComparison.Ordinal));
    }

    [Fact]
    public void NameTooLong_IsRejected()
    {
        var name = new string('x', OAuthClientRegistrationValidator.MaxClientNameLength + 1);

        Assert.False(OAuthClientRegistrationValidator.TryValidate(Request(name: name), out _, out var errors));
        Assert.Contains(errors, error => error.Contains("client_name", StringComparison.Ordinal));
    }

    [Fact]
    public void NoRedirectUris_IsRejected()
    {
        Assert.False(OAuthClientRegistrationValidator.TryValidate(Request(redirects: []), out _, out var errors));
        Assert.Contains(errors, error => error.Contains("redirect_uris", StringComparison.Ordinal));
    }

    [Fact]
    public void TooManyRedirectUris_IsRejected()
    {
        var redirects = Enumerable.Range(0, OAuthClientRegistrationValidator.MaxRedirectUris + 1)
            .Select(index => $"https://client.example.com/cb/{index}")
            .ToArray();

        Assert.False(OAuthClientRegistrationValidator.TryValidate(Request(redirects: redirects), out _, out var errors));
        Assert.Contains(errors, error => error.Contains("redirect_uris", StringComparison.Ordinal));
    }

    [Fact]
    public void InvalidRedirectUri_IsRejected()
    {
        Assert.False(OAuthClientRegistrationValidator.TryValidate(
            Request(redirects: ["http://example.com/cb"]), out _, out var errors));
        Assert.Contains(errors, error => error.Contains("redirect_uri", StringComparison.Ordinal));
    }

    [Fact]
    public void DuplicateRedirectUris_AreRejected()
    {
        Assert.False(OAuthClientRegistrationValidator.TryValidate(
            Request(redirects: ["https://client.example.com/cb", "https://client.example.com/cb"]),
            out _,
            out var errors));
        Assert.Contains(errors, error => error.Contains("duplicates", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("implicit")]
    [InlineData("password")]
    [InlineData("client_credentials")]
    public void UnsupportedGrantType_IsRejected(string grant)
    {
        Assert.False(OAuthClientRegistrationValidator.TryValidate(
            Request(grants: [grant]), out _, out var errors));
        Assert.Contains(errors, error => error.Contains("grant_type", StringComparison.Ordinal));
    }

    [Fact]
    public void UnsupportedResponseType_IsRejected()
    {
        Assert.False(OAuthClientRegistrationValidator.TryValidate(
            Request(responses: ["token"]), out _, out var errors));
        Assert.Contains(errors, error => error.Contains("response type", StringComparison.Ordinal));
    }

    [Fact]
    public void UnsupportedAuthMethod_IsRejected()
    {
        Assert.False(OAuthClientRegistrationValidator.TryValidate(
            Request(authMethod: "client_secret_post"), out _, out var errors));
        Assert.Contains(errors, error => error.Contains("token_endpoint_auth_method", StringComparison.Ordinal));
    }

    [Fact]
    public void UnknownScope_IsRejected()
    {
        Assert.False(OAuthClientRegistrationValidator.TryValidate(
            Request(scope: "profile:super"), out _, out var errors));
        Assert.Contains(errors, error => error.Contains("scope", StringComparison.Ordinal));
    }

    [Fact]
    public void NullRequest_IsRejected()
    {
        Assert.False(OAuthClientRegistrationValidator.TryValidate(null, out _, out var errors));
        Assert.NotEmpty(errors);
    }
}
