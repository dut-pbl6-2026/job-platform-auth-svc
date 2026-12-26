using System.Net;
using System.Net.Http.Json;
using System.Text;
using Auth.Core.Entities;
using Auth.Core.OAuth;
using Auth.Tests.Fixtures;
using Microsoft.EntityFrameworkCore;

namespace Auth.Tests;

/// <summary>RFC 7591 over HTTP (MCP-AUTH-03).</summary>
public sealed class OAuthRegistrationEndpointTests(OAuthHost host) : IClassFixture<OAuthHost>, IAsyncLifetime
{
    public Task InitializeAsync() => host.ResetAsync();

    public Task DisposeAsync() => Task.CompletedTask;

    [Fact]
    public async Task Public_client_gets_snake_case_metadata_and_no_secret()
    {
        var response = await host.Client.PostAsJsonAsync("/oauth/register", new
        {
            client_name = "Agent",
            redirect_uris = new[] { OAuthHost.Callback },
            grant_types = new[] { "authorization_code", "refresh_token" },
            response_types = new[] { "code" },
            token_endpoint_auth_method = "none",
            scope = "profile:read cv:read",
        });

        var body = await OAuthHost.ReadAsync(response, HttpStatusCode.Created);
        Assert.Equal("Agent", body.GetProperty("client_name").GetString());
        Assert.Equal(OAuthHost.Callback, body.GetProperty("redirect_uris")[0].GetString());
        Assert.Equal(2, body.GetProperty("grant_types").GetArrayLength());
        Assert.Equal("code", body.GetProperty("response_types")[0].GetString());
        Assert.Equal("none", body.GetProperty("token_endpoint_auth_method").GetString());
        Assert.Equal("profile:read cv:read", body.GetProperty("scope").GetString());
        Assert.True(body.GetProperty("client_id_issued_at").GetInt64() > 0);
        Assert.False(body.TryGetProperty("client_secret", out _));
        Assert.False(body.TryGetProperty("client_secret_expires_at", out _));

        var clientId = body.GetProperty("client_id").GetString();
        var audit = await host.DbAsync(db => db.OAuthAuditLogs.SingleAsync(a => a.ClientId == clientId));
        Assert.Equal(OAuthAuditEvents.ClientRegistered, audit.Event);
    }

    [Fact]
    public async Task Confidential_client_gets_a_non_expiring_secret_and_all_scopes_by_default()
    {
        var response = await host.Client.PostAsJsonAsync("/oauth/register", new
        {
            client_name = "Server agent",
            redirect_uris = new[] { OAuthHost.Callback },
            token_endpoint_auth_method = "client_secret_basic",
        });

        var body = await OAuthHost.ReadAsync(response, HttpStatusCode.Created);
        Assert.False(string.IsNullOrEmpty(body.GetProperty("client_secret").GetString()));
        Assert.Equal(0, body.GetProperty("client_secret_expires_at").GetInt64());
        Assert.Equal(string.Join(' ', OAuthScopes.All), body.GetProperty("scope").GetString());
    }

    [Theory]
    [InlineData("""{"clientName":"Agent","redirectUris":["https://agent.example.test/cb"]}""", "invalid_redirect_uri")]
    [InlineData("""{"client_name":"Agent","redirect_uris":["http://example.com/cb"]}""", "invalid_redirect_uri")]
    [InlineData("""{"redirect_uris":["https://agent.example.test/cb"]}""", "invalid_client_metadata")]
    [InlineData("""{"client_name":"Agent","redirect_uris":["https://agent.example.test/cb"],"scope":["profile:read"]}""", "invalid_client_metadata")]
    [InlineData("""{"client_name":"Agent","redirect_uris":["https://agent.example.test/cb"],"scope":"admin:all"}""", "invalid_client_metadata")]
    [InlineData("null", "invalid_redirect_uri")]
    [InlineData("not json", "invalid_client_metadata")]
    public async Task Invalid_metadata_is_refused_with_an_oauth_error(string json, string error)
    {
        var response = await host.Client.PostAsync(
            "/oauth/register", new StringContent(json, Encoding.UTF8, "application/json"));

        await OAuthHost.AssertErrorAsync(response, error);
        Assert.Equal(1, await host.DbAsync(db => db.OAuthClients.CountAsync()));
    }

    [Fact]
    public async Task A_form_body_is_refused()
    {
        var response = await host.Client.PostAsync(
            "/oauth/register", new FormUrlEncodedContent(new Dictionary<string, string> { ["client_name"] = "x" }));

        await OAuthHost.AssertErrorAsync(response, "invalid_client_metadata");
    }
}
