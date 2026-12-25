using System.Net;
using System.Text.Json;
using Auth.Core.Entities;
using Auth.Core.OAuth;
using Auth.Tests.Fixtures;
using Microsoft.EntityFrameworkCore;

namespace Auth.Tests;

/// <summary>Stored consents and the signed-in user's connected apps.</summary>
public sealed class ConnectedAppsTests(OAuthHost host) : IClassFixture<OAuthHost>, IAsyncLifetime
{
    private const string Consents = "/api/auth/oauth/consents";

    public Task InitializeAsync() => host.ResetAsync();

    public Task DisposeAsync() => Task.CompletedTask;

    private async Task<JsonElement> ListAsync(string bearer) =>
        (await OAuthHost.ReadAsync(await host.SendAsync(HttpMethod.Get, Consents, bearer), HttpStatusCode.OK))
        .GetProperty("items");

    private Task<HttpResponseMessage> DisconnectAsync(string clientId, string bearer) =>
        host.SendAsync(HttpMethod.Delete, $"{Consents}/{clientId}", bearer);

    [Fact]
    public async Task Approval_is_stored_and_listed_for_that_user_only()
    {
        var user = await host.SeedUserAsync();
        var other = await host.SeedUserAsync();
        var clientId = await host.RegisterClientAsync(name: "My agent");
        await host.TokensAsync(clientId, user, "profile:read");
        await host.TokensAsync(clientId, user, "cv:read");

        var items = await ListAsync(await host.WebTokenAsync(user));

        var app = Assert.Single(items.EnumerateArray().ToArray());
        Assert.Equal(clientId, app.GetProperty("clientId").GetString());
        Assert.Equal("My agent", app.GetProperty("clientName").GetString());
        Assert.Equal(["profile:read", "cv:read"], app.GetProperty("scopes").EnumerateArray().Select(s => s.GetString()));
        Assert.True(app.GetProperty("grantedAt").GetDateTime() > DateTime.UtcNow.AddMinutes(-5));
        Assert.Equal(0, (await ListAsync(await host.WebTokenAsync(other))).GetArrayLength());
    }

    [Fact]
    public async Task Denying_stores_no_consent_and_is_audited()
    {
        var user = await host.SeedUserAsync();
        var clientId = await host.RegisterClientAsync();

        var response = await host.DecideAsync(await host.ConsentTokenAsync(clientId, user), "deny");

        Assert.Contains("error=access_denied", response.Headers.Location!.ToString());
        Assert.Equal(0, await host.DbAsync(db => db.OAuthConsents.CountAsync()));
        Assert.True(await host.DbAsync(db => db.OAuthAuditLogs.AnyAsync(a => a.Event == OAuthAuditEvents.ConsentDenied)));
    }

    [Fact]
    public async Task Disconnecting_ends_that_apps_tokens_and_codes_only()
    {
        var user = await host.SeedUserAsync();
        var removed = await host.RegisterClientAsync(name: "Removed");
        var kept = await host.RegisterClientAsync(name: "Kept");
        var removedTokens = await host.TokensAsync(removed, user);
        var keptTokens = await host.TokensAsync(kept, user);
        var pendingCode = await host.CodeAsync(removed, user);
        var web = await host.WebTokenAsync(user);

        Assert.Equal(HttpStatusCode.NoContent, (await DisconnectAsync(removed, web)).StatusCode);

        await OAuthHost.AssertErrorAsync(await host.RefreshAsync(removed, removedTokens.Refresh), "invalid_grant");
        await OAuthHost.AssertErrorAsync(await host.RedeemAsync(removed, pendingCode), "invalid_grant");
        await OAuthHost.AssertErrorAsync(await host.ExchangeAsync(removedTokens.Access), "invalid_grant");
        Assert.Equal(HttpStatusCode.OK, (await host.RefreshAsync(kept, keptTokens.Refresh)).StatusCode);
        var remaining = Assert.Single((await ListAsync(web)).EnumerateArray().ToArray());
        Assert.Equal(kept, remaining.GetProperty("clientId").GetString());
        Assert.Equal(HttpStatusCode.NotFound, (await DisconnectAsync(removed, web)).StatusCode);
    }

    [Fact]
    public async Task Approving_again_does_not_revive_old_tokens_or_scopes()
    {
        var user = await host.SeedUserAsync();
        var clientId = await host.RegisterClientAsync();
        var old = await host.TokensAsync(clientId, user, "profile:read");
        var web = await host.WebTokenAsync(user);
        await DisconnectAsync(clientId, web);

        await host.TokensAsync(clientId, user, "cv:read");

        await OAuthHost.AssertErrorAsync(await host.RefreshAsync(clientId, old.Refresh), "invalid_grant");
        var app = Assert.Single((await ListAsync(web)).EnumerateArray().ToArray());
        Assert.Equal(["cv:read"], app.GetProperty("scopes").EnumerateArray().Select(s => s.GetString()));
    }

    [Fact]
    public async Task Another_user_cannot_disconnect_the_app()
    {
        var user = await host.SeedUserAsync();
        var other = await host.SeedUserAsync();
        var clientId = await host.RegisterClientAsync();
        var tokens = await host.TokensAsync(clientId, user);

        var response = await DisconnectAsync(clientId, await host.WebTokenAsync(other));

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await host.RefreshAsync(clientId, tokens.Refresh)).StatusCode);
    }

    [Fact]
    public async Task Only_the_users_own_session_may_manage_apps()
    {
        var user = await host.SeedUserAsync();
        var clientId = await host.RegisterClientAsync();
        var tokens = await host.TokensAsync(clientId, user);
        var exchanged = (await OAuthHost.ReadAsync(await host.ExchangeAsync(tokens.Access), HttpStatusCode.OK))
            .GetProperty("access_token").GetString()!;

        Assert.Equal(HttpStatusCode.Unauthorized, (await host.SendAsync(HttpMethod.Get, Consents, null)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await host.SendAsync(HttpMethod.Get, Consents, tokens.Access)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await host.SendAsync(HttpMethod.Get, Consents, exchanged)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await DisconnectAsync(clientId, exchanged)).StatusCode);
    }

    [Fact]
    public async Task The_audit_log_records_the_grant_lifecycle_without_secrets()
    {
        var user = await host.SeedUserAsync();
        var clientId = await host.RegisterClientAsync();
        var code = await host.CodeAsync(clientId, user);
        var issued = await OAuthHost.ReadAsync(await host.RedeemAsync(clientId, code), HttpStatusCode.OK);
        var refresh = issued.GetProperty("refresh_token").GetString()!;
        var rotated = await OAuthHost.ReadAsync(await host.RefreshAsync(clientId, refresh), HttpStatusCode.OK);
        var access = rotated.GetProperty("access_token").GetString()!;
        var exchanged = await OAuthHost.ReadAsync(await host.ExchangeAsync(access), HttpStatusCode.OK);
        await host.RefreshAsync(clientId, refresh);
        var second = await host.TokensAsync(clientId, user);
        await DisconnectAsync(clientId, await host.WebTokenAsync(user));

        var rows = await host.DbAsync(db => db.OAuthAuditLogs.Where(a => a.ClientId == clientId).ToListAsync());

        foreach (var expected in new[]
                 {
                     OAuthAuditEvents.ClientRegistered, OAuthAuditEvents.ConsentGranted, OAuthAuditEvents.TokenIssued,
                     OAuthAuditEvents.TokenRefreshed, OAuthAuditEvents.TokenExchanged,
                     OAuthAuditEvents.RefreshReuseDetected, OAuthAuditEvents.ConsentRevoked, OAuthAuditEvents.TokenRevoked,
                 })
            Assert.Contains(rows, row => row.Event == expected);
        Assert.All(rows.Where(r => r.Event != OAuthAuditEvents.ClientRegistered), r => Assert.Equal(user.Id, r.UserId));

        var written = JsonSerializer.Serialize(rows);
        foreach (var secret in new[]
                 {
                     code, refresh, access, second.Refresh, exchanged.GetProperty("access_token").GetString()!,
                     RecordingAuthFactory.McpClientSecret, OAuthTokenHasher.Hash(refresh),
                 })
            Assert.DoesNotContain(secret, written);
    }

    [Fact]
    public async Task The_revocation_endpoint_is_audited()
    {
        var user = await host.SeedUserAsync();
        var clientId = await host.RegisterClientAsync();
        var tokens = await host.TokensAsync(clientId, user);

        var response = await host.Client.PostAsync("/oauth/revoke", new FormUrlEncodedContent(
            new Dictionary<string, string> { ["token"] = tokens.Refresh, ["client_id"] = clientId }));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(await host.DbAsync(db => db.OAuthAuditLogs.AnyAsync(
            a => a.Event == OAuthAuditEvents.TokenRevoked && a.UserId == user.Id)));
    }
}
