using Auth.Api.OAuth;
using Auth.Core.OAuth;
using Auth.Infrastructure.Services;
using Auth.Tests.Fixtures;
using Microsoft.Extensions.Options;
using SharedKernel;
using Xunit;

namespace Auth.Tests;

public class OAuthConsentTokenServiceTests
{
    private static readonly JwtOptions Options = new() { Issuer = "job-platform" };

    private static OAuthConsentTokenService Service(JwtSigningKeys? keys = null) =>
        new(keys ?? TestSigningKeys.Keys, Microsoft.Extensions.Options.Options.Create(Options));

    private static OAuthConsentPayload Payload() => new(
        Guid.NewGuid(),
        "client-1",
        "https://client.example.com/cb",
        [OAuthScopes.ProfileRead],
        "state-1",
        new string('a', 43),
        "https://mcp.example.com/mcp");

    [Fact]
    public void CreatedToken_DoesNotExposeCleartextPayloadInJwtBody()
    {
        var service = Service();
        var payload = Payload();

        var token = service.Create(payload);
        var parts = token.Split('.');
        Assert.Equal(3, parts.Length);

        var bodyPadded = parts[1].Replace('-', '+').Replace('_', '/');
        bodyPadded = bodyPadded.PadRight(bodyPadded.Length + (4 - bodyPadded.Length % 4) % 4, '=');
        var decodedBody = System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(bodyPadded));

        Assert.DoesNotContain(payload.UserId.ToString(), token);
        Assert.DoesNotContain(payload.UserId.ToString(), decodedBody);
        Assert.DoesNotContain(payload.CodeChallenge, token);
        Assert.DoesNotContain(payload.CodeChallenge, decodedBody);
    }

    [Fact]
    public void CreatedToken_RoundTrips()
    {
        var service = Service();
        var payload = Payload();

        var validated = service.Validate(service.Create(payload));

        Assert.NotNull(validated);
        Assert.Equal(payload.UserId, validated.UserId);
        Assert.Equal(payload.ClientId, validated.ClientId);
        Assert.Equal(payload.RedirectUri, validated.RedirectUri);
        Assert.Equal(payload.Scopes, validated.Scopes);
        Assert.Equal(payload.State, validated.State);
        Assert.Equal(payload.CodeChallenge, validated.CodeChallenge);
        Assert.Equal(payload.Resource, validated.Resource);
    }

    [Fact]
    public void TokenSignedByAnotherKey_IsRejected()
    {
        var foreign = new OAuthConsentTokenService(
            JwtSigningKeys.Create(TestSigningKeys.ForeignKey, []),
            Microsoft.Extensions.Options.Options.Create(Options));
        var token = foreign.Create(Payload());

        Assert.Null(Service().Validate(token));
    }

    [Fact]
    public void TamperedToken_IsRejected()
    {
        var token = Service().Create(Payload());
        var tampered = token[..^2] + (token.EndsWith("a", StringComparison.Ordinal) ? "bb" : "aa");

        Assert.Null(Service().Validate(tampered));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not-a-token")]
    public void MissingOrGarbageToken_IsRejected(string? token)
    {
        Assert.Null(Service().Validate(token));
    }
}
