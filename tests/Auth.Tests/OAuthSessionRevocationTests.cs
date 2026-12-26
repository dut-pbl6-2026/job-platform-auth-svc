using System.Net;
using System.Net.Http.Json;
using Auth.Core.Contracts;
using Auth.Core.Interfaces;
using Auth.Tests.Fixtures;
using Microsoft.Extensions.DependencyInjection;

namespace Auth.Tests;

/// <summary>Ending a user's sessions also ends what connected agents hold.</summary>
public sealed class OAuthSessionRevocationTests(OAuthHost host) : IClassFixture<OAuthHost>, IAsyncLifetime
{
    public Task InitializeAsync() => host.ResetAsync();

    public Task DisposeAsync() => Task.CompletedTask;

    [Fact]
    public async Task Password_reset_revokes_agent_tokens_and_codes()
    {
        var user = await host.SeedUserAsync();
        var clientId = await host.RegisterClientAsync();
        var tokens = await host.TokensAsync(clientId, user);
        var code = await host.CodeAsync(clientId, user);
        await host.Client.PostAsJsonAsync("/api/auth/forgot-password", new ForgotPasswordRequest(user.Email));
        await host.Factory.DeliverPendingEmailsAsync();
        var resetToken = RecordingEmailSender.TokenFrom(host.Factory.Emails.Single("PasswordReset").Link!);

        var reset = await host.Client.PostAsJsonAsync(
            "/api/auth/reset-password", new ResetPasswordRequest(resetToken, "N3wPassword!"));

        Assert.Equal(HttpStatusCode.OK, reset.StatusCode);
        await OAuthHost.AssertErrorAsync(await host.RefreshAsync(clientId, tokens.Refresh), "invalid_grant");
        await OAuthHost.AssertErrorAsync(await host.RedeemAsync(clientId, code), "invalid_grant");
        await OAuthHost.AssertErrorAsync(await host.ExchangeAsync(tokens.Access), "invalid_grant");
    }

    [Fact]
    public async Task Logout_all_revokes_agent_tokens_and_voids_a_pending_approval()
    {
        var user = await host.SeedUserAsync();
        var clientId = await host.RegisterClientAsync();
        var tokens = await host.TokensAsync(clientId, user);
        var pendingApproval = await host.ConsentTokenAsync(clientId, user);
        var web = await host.WebTokenAsync(user);

        var logout = await host.SendAsync(HttpMethod.Post, "/api/auth/logout", web, new { });

        Assert.Equal(HttpStatusCode.NoContent, logout.StatusCode);
        await OAuthHost.AssertErrorAsync(await host.RefreshAsync(clientId, tokens.Refresh), "invalid_grant");
        await OAuthHost.AssertErrorAsync(await host.ExchangeAsync(tokens.Access), "invalid_grant");
        var decision = await host.DecideAsync(pendingApproval);
        Assert.Contains("error=access_denied", decision.Headers.Location!.ToString());
    }

    [Fact]
    public async Task Single_session_logout_leaves_agents_connected()
    {
        var user = await host.SeedUserAsync();
        var clientId = await host.RegisterClientAsync();
        var tokens = await host.TokensAsync(clientId, user);
        var login = await OAuthHost.ReadAsync(
            await host.Client.PostAsJsonAsync("/api/auth/login", new LoginRequest(user.Email, OAuthHost.Password)),
            HttpStatusCode.OK);

        await host.SendAsync(
            HttpMethod.Post, "/api/auth/logout", login.GetProperty("accessToken").GetString(),
            new { refreshToken = login.GetProperty("refreshToken").GetString() });

        Assert.Equal(HttpStatusCode.OK, (await host.RefreshAsync(clientId, tokens.Refresh)).StatusCode);
    }

    [Fact]
    public async Task Deactivation_revokes_agent_tokens_for_good()
    {
        var admin = await host.SeedUserAsync("Admin");
        var user = await host.SeedUserAsync();
        var clientId = await host.RegisterClientAsync();
        var tokens = await host.TokensAsync(clientId, user);

        await using (var scope = host.Factory.Services.CreateAsyncScope())
        {
            var admins = scope.ServiceProvider.GetRequiredService<IAdminService>();
            Assert.True((await admins.DeactivateUserAsync(admin.Id, user.Id, null)).IsSuccess);
            Assert.True((await admins.ActivateUserAsync(admin.Id, user.Id)).IsSuccess);
        }

        await OAuthHost.AssertErrorAsync(await host.RefreshAsync(clientId, tokens.Refresh), "invalid_grant");
    }
}
