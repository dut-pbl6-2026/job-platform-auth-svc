using Auth.Core.OAuth;
using Xunit;

namespace Auth.Tests;

public class OAuthTokenRequestTests
{
    private const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private const string Resource = "https://mcp.example.com/mcp";

    private static OAuthTokenRequest CodeRequest(
        string? code = "code",
        string? redirectUri = "https://client.example.com/cb",
        string? clientId = "client-1",
        string? verifier = Verifier,
        string? resource = Resource) =>
        new("authorization_code", code, redirectUri, clientId, verifier, null, null, resource, null, null, null, null);

    [Fact]
    public void Parser_ReadsFormFieldsAndDropsBlanks()
    {
        var request = OAuthTokenRequestParser.From(new Dictionary<string, string?>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = "abc",
            ["redirect_uri"] = " ",
            ["client_id"] = "client-1",
        });

        Assert.Equal("authorization_code", request.GrantType);
        Assert.Equal("abc", request.Code);
        Assert.Null(request.RedirectUri);
        Assert.Equal("client-1", request.ClientId);
    }

    [Fact]
    public void ValidCodeRequest_HasNoErrors()
    {
        Assert.Empty(OAuthTokenRequestValidator.Validate(CodeRequest()));
    }

    [Theory]
    [InlineData(null, "https://client.example.com/cb", "client-1", Verifier, Resource)]
    [InlineData("code", null, "client-1", Verifier, Resource)]
    [InlineData("code", "https://client.example.com/cb", null, Verifier, Resource)]
    [InlineData("code", "https://client.example.com/cb", "client-1", null, Resource)]
    [InlineData("code", "https://client.example.com/cb", "client-1", Verifier, null)]
    public void CodeRequest_MissingRequiredField_IsInvalid(
        string? code, string? redirectUri, string? clientId, string? verifier, string? resource)
    {
        var request = CodeRequest(code, redirectUri, clientId, verifier, resource);

        Assert.Contains(OAuthErrorCodes.InvalidRequest, OAuthTokenRequestValidator.Validate(request));
    }

    [Fact]
    public void CodeRequest_InvalidVerifier_IsInvalid()
    {
        Assert.Contains(
            OAuthErrorCodes.InvalidRequest,
            OAuthTokenRequestValidator.Validate(CodeRequest(verifier: "short")));
    }

    [Fact]
    public void CodeRequest_InvalidResource_IsInvalidTarget()
    {
        Assert.Contains(
            OAuthErrorCodes.InvalidTarget,
            OAuthTokenRequestValidator.Validate(CodeRequest(resource: "/mcp")));
    }

    [Fact]
    public void ValidRefreshRequest_HasNoErrors()
    {
        var request = new OAuthTokenRequest(
            "refresh_token", null, null, "client-1", null, "refresh", null, Resource, null, null, null, null);

        Assert.Empty(OAuthTokenRequestValidator.Validate(request));
    }

    [Fact]
    public void RefreshRequest_MissingToken_IsInvalid()
    {
        var request = new OAuthTokenRequest(
            "refresh_token", null, null, "client-1", null, null, null, null, null, null, null, null);

        Assert.Contains(OAuthErrorCodes.InvalidRequest, OAuthTokenRequestValidator.Validate(request));
    }

    [Fact]
    public void ValidExchangeRequest_HasNoErrors()
    {
        var request = new OAuthTokenRequest(
            OAuthServerMetadata.TokenExchangeGrant, null, null, "client-1", null, null, "profile:read",
            null, "subject-token", OAuthServerMetadata.AccessTokenType, null, "https://profile.example.com");

        Assert.Empty(OAuthTokenRequestValidator.Validate(request));
    }

    [Fact]
    public void ExchangeRequest_WrongSubjectTokenType_IsInvalid()
    {
        var request = new OAuthTokenRequest(
            OAuthServerMetadata.TokenExchangeGrant, null, null, "client-1", null, null, null,
            null, "subject-token", "urn:ietf:params:oauth:token-type:refresh_token", null, null);

        Assert.Contains(OAuthErrorCodes.InvalidRequest, OAuthTokenRequestValidator.Validate(request));
    }

    [Fact]
    public void UnknownGrantType_IsUnsupported()
    {
        var request = new OAuthTokenRequest("password", null, null, null, null, null, null, null, null, null, null, null);

        Assert.Equal([OAuthErrorCodes.UnsupportedGrantType], OAuthTokenRequestValidator.Validate(request));
    }

    [Fact]
    public void MissingGrantType_IsInvalid()
    {
        var request = new OAuthTokenRequest(null, null, null, null, null, null, null, null, null, null, null, null);

        Assert.Equal([OAuthErrorCodes.InvalidRequest], OAuthTokenRequestValidator.Validate(request));
    }
}
