using Auth.Core.OAuth;
using Xunit;

namespace Auth.Tests;

public class OAuthAuthorizationRequestTests
{
    private const string Resource = "https://mcp.example.com/mcp";
    private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    private static readonly OAuthClientPolicy Client = new(
        "client-1",
        ["https://client.example.com/cb"],
        [OAuthScopes.ProfileRead, OAuthScopes.CvGenerate, OAuthScopes.CollaborationWrite],
        ["authorization_code", "refresh_token"]);

    private static OAuthAuthorizationRequest Request(
        string? responseType = "code",
        string? clientId = "client-1",
        string? redirectUri = "https://client.example.com/cb",
        string? scope = OAuthScopes.ProfileRead,
        string? state = "state-1",
        string? challenge = Challenge,
        string? method = "S256",
        string? resource = Resource) =>
        new(responseType, clientId, redirectUri, scope, state, challenge, method, resource);

    [Theory]
    [InlineData(OAuthScopes.CandidateRole)]
    [InlineData(OAuthScopes.RecruiterRole)]
    public void ValidRequest_IsAccepted(string role)
    {
        var scope = role == OAuthScopes.CandidateRole ? OAuthScopes.CvGenerate : OAuthScopes.CollaborationWrite;

        var result = OAuthAuthorizationRequestValidator.Validate(Request(scope: scope), Client, Resource, role);

        Assert.True(result.IsValid);
        Assert.Empty(result.Errors);
        Assert.Equal("https://client.example.com/cb", result.RedirectUri);
        Assert.Equal([scope], result.Scopes);
        Assert.Equal("state-1", result.State);
    }

    [Fact]
    public void Admin_IsDenied()
    {
        var result = OAuthAuthorizationRequestValidator.Validate(
            Request(), Client, Resource, OAuthScopes.AdminRole);

        Assert.False(result.IsValid);
        Assert.Contains("access_denied", result.Errors);
    }

    [Theory]
    [InlineData(null, "S256")]
    [InlineData(Challenge, null)]
    [InlineData(Challenge, "plain")]
    public void MissingOrWeakPkce_IsRejected(string? challenge, string? method)
    {
        var result = OAuthAuthorizationRequestValidator.Validate(
            Request(challenge: challenge, method: method), Client, Resource, OAuthScopes.CandidateRole);

        Assert.False(result.IsValid);
        Assert.Contains("invalid_request", result.Errors);
    }

    [Fact]
    public void MalformedChallenge_IsRejected()
    {
        var result = OAuthAuthorizationRequestValidator.Validate(
            Request(challenge: "too-short"), Client, Resource, OAuthScopes.CandidateRole);

        Assert.False(result.IsValid);
        Assert.Contains("invalid_request", result.Errors);
    }

    [Fact]
    public void ResourceMismatch_IsRejected()
    {
        var result = OAuthAuthorizationRequestValidator.Validate(
            Request(resource: "https://other.example.com/mcp"), Client, Resource, OAuthScopes.CandidateRole);

        Assert.False(result.IsValid);
        Assert.Contains("invalid_target", result.Errors);
    }

    [Theory]
    [InlineData(OAuthScopes.CandidateRole, "profile:read cv:generate")]
    [InlineData(OAuthScopes.RecruiterRole, "profile:read collaboration:write")]
    public void EverySupportedScope_IsNarrowedToTheClientAndRole(string role, string expected)
    {
        var result = OAuthAuthorizationRequestValidator.Validate(
            Request(scope: string.Join(' ', OAuthScopes.All)), Client, Resource, role);

        Assert.True(result.IsValid);
        Assert.Equal(expected.Split(' '), result.Scopes);
    }

    [Theory]
    [InlineData(OAuthScopes.CollaborationWrite, OAuthScopes.CandidateRole)]
    [InlineData(OAuthScopes.JobsRead, OAuthScopes.RecruiterRole)]
    public void NothingGrantable_IsDenied(string scope, string role)
    {
        var result = OAuthAuthorizationRequestValidator.Validate(Request(scope: scope), Client, Resource, role);

        Assert.False(result.IsValid);
        Assert.Equal(["access_denied"], result.Errors);
    }

    [Fact]
    public void UnknownScope_IsInvalid()
    {
        var result = OAuthAuthorizationRequestValidator.Validate(
            Request(scope: "profile:read admin:write"), Client, Resource, OAuthScopes.CandidateRole);

        Assert.False(result.IsValid);
        Assert.Contains("invalid_scope", result.Errors);
    }

    [Fact]
    public void OmittedScope_UsesTheClientAndRoleIntersection()
    {
        var result = OAuthAuthorizationRequestValidator.Validate(
            Request(scope: null), Client, Resource, OAuthScopes.CandidateRole);

        Assert.True(result.IsValid);
        Assert.Equal([OAuthScopes.ProfileRead, OAuthScopes.CvGenerate], result.Scopes);
    }

    [Fact]
    public void RedirectMismatch_IsRejectedAndNotEchoed()
    {
        var result = OAuthAuthorizationRequestValidator.Validate(
            Request(redirectUri: "https://evil.example.com/cb"), Client, Resource, OAuthScopes.CandidateRole);

        Assert.False(result.IsValid);
        Assert.Null(result.RedirectUri);
        Assert.Contains("invalid_request", result.Errors);
    }

    [Fact]
    public void ClientMismatch_IsRejected()
    {
        var result = OAuthAuthorizationRequestValidator.Validate(
            Request(clientId: "other"), Client, Resource, OAuthScopes.CandidateRole);

        Assert.False(result.IsValid);
        Assert.Contains("unauthorized_client", result.Errors);
    }

    [Fact]
    public void ClientWithoutAuthorizationCodeGrant_IsRejected()
    {
        var client = Client with { GrantTypes = ["refresh_token"] };

        var result = OAuthAuthorizationRequestValidator.Validate(
            Request(), client, Resource, OAuthScopes.CandidateRole);

        Assert.False(result.IsValid);
        Assert.Contains("unauthorized_client", result.Errors);
    }

    [Fact]
    public void UnsupportedResponseType_IsRejected()
    {
        var result = OAuthAuthorizationRequestValidator.Validate(
            Request(responseType: "token"), Client, Resource, OAuthScopes.CandidateRole);

        Assert.False(result.IsValid);
        Assert.Contains("unsupported_response_type", result.Errors);
    }

    [Fact]
    public void ValidateRequest_DoesNotApplyTheRoleCeiling()
    {
        var result = OAuthAuthorizationRequestValidator.ValidateRequest(
            Request(scope: OAuthScopes.CollaborationWrite), Client, Resource);

        Assert.True(result.IsValid);
        Assert.Equal([OAuthScopes.CollaborationWrite], result.Scopes);
    }

    [Fact]
    public void ValidateRequest_StillRejectsUnknownScopes()
    {
        var result = OAuthAuthorizationRequestValidator.ValidateRequest(
            Request(scope: "admin:write"), Client, Resource);

        Assert.False(result.IsValid);
        Assert.Contains("invalid_scope", result.Errors);
    }

    [Fact]
    public void ValidateRequest_StillRejectsBadPkceAndResource()
    {
        var result = OAuthAuthorizationRequestValidator.ValidateRequest(
            Request(method: "plain", resource: "https://other.example.com/mcp"), Client, Resource);

        Assert.False(result.IsValid);
        Assert.Contains("invalid_request", result.Errors);
        Assert.Contains("invalid_target", result.Errors);
    }
}
