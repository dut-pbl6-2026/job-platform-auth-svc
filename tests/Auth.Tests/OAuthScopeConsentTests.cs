using System.Net;
using Auth.Core.OAuth;
using Auth.Tests.Fixtures;
using Microsoft.EntityFrameworkCore;

namespace Auth.Tests;

/// <summary>Scopes follow the user's role ceiling on the way to the token (MCP-AUTH-05, MCP-AUTH-08).</summary>
public sealed class OAuthScopeConsentTests(OAuthHost host) : IClassFixture<OAuthHost>, IAsyncLifetime
{
    private static readonly string Everything = string.Join(' ', OAuthScopes.All);

    public Task InitializeAsync() => host.ResetAsync();

    public Task DisposeAsync() => Task.CompletedTask;

    [Theory]
    [InlineData("User", null)]
    [InlineData("User", "all")]
    [InlineData("Recruiter", null)]
    [InlineData("Recruiter", "all")]
    public async Task Consent_and_token_carry_only_the_role_ceiling(string role, string? requested)
    {
        var user = await host.SeedUserAsync(role);
        var clientId = await host.RegisterClientAsync();

        var tokens = await host.TokensAsync(clientId, user, requested is null ? null : Everything);

        var expected = OAuthScopes.All.Where(OAuthScopes.ForRole(role).Contains).ToArray();
        Assert.Equal(expected, tokens.Scope.Split(' '));
    }

    [Fact]
    public async Task Consent_screen_shows_the_filtered_set_and_where_to_revoke_it()
    {
        var user = await host.SeedUserAsync();
        var clientId = await host.RegisterClientAsync(name: "Trợ lý CV");

        var page = await (await host.SignInAsync(clientId, user, Everything)).Content.ReadAsStringAsync();

        Assert.Contains("Xem CV của bạn", WebUtility.HtmlDecode(page));
        Assert.DoesNotContain("Đăng và quản lý tin tuyển dụng", WebUtility.HtmlDecode(page));
        Assert.Contains("Cài đặt → Ứng dụng đã kết nối", WebUtility.HtmlDecode(page));
    }

    [Theory]
    [InlineData("User", "collaboration:write", "access_denied")]
    [InlineData("Admin", "profile:read", "access_denied")]
    [InlineData("User", "profile:read admin:write", "invalid_scope")]
    public async Task Ungrantable_requests_redirect_with_an_error(string role, string scope, string error)
    {
        var user = await host.SeedUserAsync(role);
        var clientId = await host.RegisterClientAsync();

        var response = await host.SignInAsync(clientId, user, scope);

        Assert.Equal(HttpStatusCode.Found, response.StatusCode);
        Assert.Contains($"error={error}", response.Headers.Location!.ToString());
        Assert.Equal(0, await host.DbAsync(db => db.OAuthConsents.CountAsync()));
    }

    [Fact]
    public async Task Refresh_narrows_but_keeps_the_original_grant()
    {
        var user = await host.SeedUserAsync();
        var clientId = await host.RegisterClientAsync();
        var tokens = await host.TokensAsync(clientId, user, "profile:read cv:read");

        var narrowed = await OAuthHost.ReadAsync(
            await host.RefreshAsync(clientId, tokens.Refresh, "cv:read jobs:write"), HttpStatusCode.OK);
        Assert.Equal("cv:read", narrowed.GetProperty("scope").GetString());

        var again = await OAuthHost.ReadAsync(
            await host.RefreshAsync(clientId, narrowed.GetProperty("refresh_token").GetString()!), HttpStatusCode.OK);
        Assert.Equal("profile:read cv:read", again.GetProperty("scope").GetString());

        await OAuthHost.AssertErrorAsync(
            await host.RefreshAsync(clientId, again.GetProperty("refresh_token").GetString()!, "jobs:write"),
            "invalid_scope");
    }

    [Fact]
    public async Task A_client_without_the_refresh_grant_gets_no_refresh_token()
    {
        var user = await host.SeedUserAsync();
        var clientId = await host.RegisterClientAsync(grantTypes: ["authorization_code"]);

        var body = await OAuthHost.ReadAsync(
            await host.RedeemAsync(clientId, await host.CodeAsync(clientId, user)), HttpStatusCode.OK);

        Assert.False(body.TryGetProperty("refresh_token", out _));
        await OAuthHost.AssertErrorAsync(await host.RefreshAsync(clientId, "anything"), "unauthorized_client");
    }

    [Fact]
    public async Task Consent_page_sign_in_shares_the_login_rate_limit()
    {
        var user = await host.SeedUserAsync();
        var clientId = await host.RegisterClientAsync();

        for (var attempt = 0; attempt < 10; attempt++)
            Assert.Equal(HttpStatusCode.OK, (await host.SignInAsync(clientId, user, "profile:read")).StatusCode);

        Assert.Equal(HttpStatusCode.TooManyRequests, (await host.SignInAsync(clientId, user, "profile:read")).StatusCode);
    }
}
