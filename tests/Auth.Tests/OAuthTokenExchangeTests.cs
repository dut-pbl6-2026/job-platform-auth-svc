using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Security.Claims;
using Auth.Core.OAuth;
using Auth.Infrastructure.Services;
using Auth.Tests.Fixtures;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Auth.Tests;

/// <summary>RFC 8693 exchange by the MCP server for a short-lived REST token (MCP-AUTH-07).</summary>
public sealed class OAuthTokenExchangeTests(OAuthHost host) : IClassFixture<OAuthHost>, IAsyncLifetime
{
    public Task InitializeAsync() => host.ResetAsync();

    public Task DisposeAsync() => Task.CompletedTask;

    private async Task<(Core.Entities.User User, string ClientId, string Access)> ConnectAsync(
        string role = "User", string scope = "profile:read cv:read", Guid? companyId = null)
    {
        var user = await host.SeedUserAsync(role, companyId);
        var clientId = await host.RegisterClientAsync();
        var tokens = await host.TokensAsync(clientId, user, scope);
        return (user, clientId, tokens.Access);
    }

    private static string ExchangedToken(System.Text.Json.JsonElement body) =>
        body.GetProperty("access_token").GetString()!;

    [Fact]
    public async Task Mcp_server_gets_a_short_lived_rest_token_with_the_users_claims()
    {
        var companyId = Guid.NewGuid();
        var (user, _, access) = await ConnectAsync("Recruiter", "jobs:read", companyId);

        var body = await OAuthHost.ReadAsync(await host.ExchangeAsync(access), HttpStatusCode.OK);

        var expiresIn = body.GetProperty("expires_in").GetInt32();
        Assert.InRange(expiresIn, 1, 60);
        Assert.Equal(OAuthServerMetadata.AccessTokenType, body.GetProperty("issued_token_type").GetString());
        Assert.Equal("Bearer", body.GetProperty("token_type").GetString());
        Assert.False(body.TryGetProperty("refresh_token", out _));

        var jwt = new JwtSecurityTokenHandler().ReadJwtToken(ExchangedToken(body));
        Assert.Equal(OAuthHost.PlatformAudience, jwt.Audiences.Single());
        Assert.True(jwt.ValidTo <= DateTime.UtcNow.AddSeconds(60));
        Assert.Equal(user.Id.ToString(), jwt.Subject);
        Assert.False(string.IsNullOrEmpty(jwt.Id));
        Assert.False(string.IsNullOrEmpty(jwt.Header.Kid));
        Assert.Contains(jwt.Claims, c => c.Value == user.Email);
        Assert.Contains(jwt.Claims, c => c.Value == "Recruiter" && c.Type is "role" or ClaimTypes.Role);
        Assert.Contains(jwt.Claims, c => c.Type == "company_id" && c.Value == companyId.ToString());
        Assert.Contains(jwt.Claims, c => c.Type == "scope" && c.Value == "jobs:read");

        var me = await host.SendAsync(HttpMethod.Get, "/api/auth/me", ExchangedToken(body));
        Assert.Equal(HttpStatusCode.OK, me.StatusCode);
    }

    [Fact]
    public async Task The_result_never_outlives_the_subject_token()
    {
        var (user, clientId, _) = await ConnectAsync();
        var nearlyExpired = host.Factory.Services.GetRequiredService<JwtTokenService>().GenerateOAuthAccessToken(
            user.Id, user.Email, user.Role, "profile:read", clientId, OAuthHost.Resource,
            lifetime: TimeSpan.FromSeconds(20));

        var body = await OAuthHost.ReadAsync(await host.ExchangeAsync(nearlyExpired), HttpStatusCode.OK);

        Assert.InRange(body.GetProperty("expires_in").GetInt32(), 1, 20);
    }

    [Fact]
    public async Task No_other_client_may_exchange()
    {
        var (_, publicClient, access) = await ConnectAsync();
        var registered = await OAuthHost.ReadAsync(
            await System.Net.Http.Json.HttpClientJsonExtensions.PostAsJsonAsync(host.Client, "/oauth/register", new
            {
                client_name = "Confidential",
                redirect_uris = new[] { OAuthHost.Callback },
                token_endpoint_auth_method = "client_secret_basic",
            }),
            HttpStatusCode.Created);

        var asPublic = await host.TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = OAuthServerMetadata.TokenExchangeGrant,
            ["subject_token"] = access,
            ["subject_token_type"] = OAuthServerMetadata.AccessTokenType,
            ["audience"] = OAuthHost.PlatformAudience,
            ["client_id"] = publicClient,
        });
        var asConfidential = await host.ExchangeAsync(
            access,
            clientId: registered.GetProperty("client_id").GetString()!,
            clientSecret: registered.GetProperty("client_secret").GetString()!);
        var wrongSecret = await host.ExchangeAsync(access, clientSecret: new string('x', 40));

        await OAuthHost.AssertErrorAsync(asPublic, "unauthorized_client");
        await OAuthHost.AssertErrorAsync(asConfidential, "unauthorized_client");
        await OAuthHost.AssertErrorAsync(wrongSecret, "invalid_client", HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task The_mcp_client_has_no_other_grant()
    {
        var response = await host.TokenAsync(
            new Dictionary<string, string>
            {
                ["grant_type"] = "refresh_token",
                ["refresh_token"] = "anything",
                ["client_id"] = RecordingAuthFactory.McpClientId,
            },
            OAuthHost.Basic(RecordingAuthFactory.McpClientId, RecordingAuthFactory.McpClientSecret));

        await OAuthHost.AssertErrorAsync(response, "unauthorized_client");
    }

    [Theory]
    [InlineData("audience", "https://mcp.test/mcp", "invalid_target")]
    [InlineData("audience", "https://profile.test", "invalid_target")]
    [InlineData("audience", "", "invalid_target")]
    [InlineData("resource", "https://mcp.test/mcp", "invalid_target")]
    [InlineData("requested_token_type", "urn:ietf:params:oauth:token-type:refresh_token", "invalid_request")]
    [InlineData("scope", "jobs:write", "invalid_scope")]
    [InlineData("scope", "admin:all", "invalid_scope")]
    public async Task A_request_outside_the_contract_is_refused(string field, string value, string error)
    {
        var (_, _, access) = await ConnectAsync();

        var response = await host.ExchangeAsync(access, form => form[field] = value);

        await OAuthHost.AssertErrorAsync(response, error);
    }

    [Fact]
    public async Task Scopes_can_only_be_narrowed()
    {
        var (_, _, access) = await ConnectAsync();

        var body = await OAuthHost.ReadAsync(
            await host.ExchangeAsync(access, form => form["scope"] = "cv:read jobs:write"), HttpStatusCode.OK);

        Assert.Equal("cv:read", body.GetProperty("scope").GetString());
    }

    [Fact]
    public async Task Only_a_token_for_the_mcp_resource_can_be_exchanged()
    {
        var (user, _, access) = await ConnectAsync();
        var exchanged = ExchangedToken(await OAuthHost.ReadAsync(await host.ExchangeAsync(access), HttpStatusCode.OK));

        await OAuthHost.AssertErrorAsync(await host.ExchangeAsync(await host.WebTokenAsync(user)), "invalid_grant");
        await OAuthHost.AssertErrorAsync(await host.ExchangeAsync(exchanged), "invalid_grant");
        await OAuthHost.AssertErrorAsync(await host.ExchangeAsync("not-a-token"), "invalid_grant");
    }

    [Theory]
    [InlineData("deactivated")]
    [InlineData("role-changed")]
    public async Task A_changed_account_cannot_be_exchanged(string change)
    {
        var (user, _, access) = await ConnectAsync();
        await host.DbAsync(db => change == "deactivated"
            ? db.Users.Where(u => u.Id == user.Id).ExecuteUpdateAsync(s => s.SetProperty(u => u.IsActive, false))
            : db.Users.Where(u => u.Id == user.Id).ExecuteUpdateAsync(s => s.SetProperty(u => u.Role, "Recruiter")));

        await OAuthHost.AssertErrorAsync(await host.ExchangeAsync(access), "invalid_grant");
    }

    [Fact]
    public async Task The_mcp_server_is_not_held_to_the_per_ip_token_limit()
    {
        for (var call = 0; call < 65; call++)
            await OAuthHost.AssertErrorAsync(await host.ExchangeAsync("not-a-token"), "invalid_grant");

        HttpResponseMessage last = null!;
        for (var call = 0; call < 61; call++)
            last = await host.ExchangeAsync("not-a-token", clientSecret: new string('x', 40));

        Assert.Equal(HttpStatusCode.TooManyRequests, last.StatusCode);
    }
}
