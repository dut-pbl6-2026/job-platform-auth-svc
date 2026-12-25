using System.Text.Json;
using Auth.Api.Endpoints;
using Auth.Core.OAuth;
using Auth.Tests.Fixtures;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Auth.Tests;

/// <summary>
/// DB-backed tests for the OAuth dynamic client registration endpoint (SRS Part 11, MCP-AUTH-03).
/// Uses the shared PostgreSQL fixture (TEST_POSTGRES or a Testcontainer).
/// </summary>
public class OAuthRegistrationTests(PostgresFixture postgres) : IClassFixture<PostgresFixture>
{
    [Fact]
    public async Task Register_persists_a_public_client()
    {
        await postgres.ResetAsync();
        await using var db = postgres.CreateDbContext();

        var result = await OAuthEndpoints.Register(
            new OAuthClientRegistrationRequest
            {
                ClientName = "AI Agent",
                RedirectUris = ["https://agent.example.test/callback"],
            },
            db,
            NullLogger<Program>.Instance,
            CancellationToken.None);

        Assert.Equal(201, ((IStatusCodeHttpResult)result).StatusCode);
        var client = await db.OAuthClients.SingleAsync();
        Assert.Null(client.ClientSecretHash);
        Assert.Equal(["https://agent.example.test/callback"], client.RedirectUriList);
        Assert.Contains("authorization_code", client.GrantTypeList);
    }

    [Fact]
    public async Task Register_rejects_invalid_metadata_and_persists_nothing()
    {
        await postgres.ResetAsync();
        await using var db = postgres.CreateDbContext();

        var result = await OAuthEndpoints.Register(
            new OAuthClientRegistrationRequest
            {
                ClientName = "Bad Client",
                RedirectUris = ["http://insecure.example.test/cb"],
            },
            db,
            NullLogger<Program>.Instance,
            CancellationToken.None);

        Assert.Equal(400, ((IStatusCodeHttpResult)result).StatusCode);
        Assert.Empty(await db.OAuthClients.ToListAsync());
    }

    [Fact]
    public async Task Register_a_confidential_client_returns_the_secret_but_stores_only_its_hash()
    {
        await postgres.ResetAsync();
        await using var db = postgres.CreateDbContext();

        var result = await OAuthEndpoints.Register(
            new OAuthClientRegistrationRequest
            {
                ClientName = "MCP server",
                RedirectUris = ["https://mcp.example.test/callback"],
                TokenEndpointAuthMethod = OAuthClientRegistrationValidator.ConfidentialClientAuthMethod,
            },
            db,
            NullLogger<Program>.Instance,
            CancellationToken.None);

        Assert.Equal(201, ((IStatusCodeHttpResult)result).StatusCode);

        var value = ((IValueHttpResult)result).Value;
        using var body = JsonDocument.Parse(JsonSerializer.Serialize(value));
        var secret = body.RootElement.GetProperty("client_secret").GetString();

        var client = await db.OAuthClients.SingleAsync();
        Assert.NotNull(secret);
        Assert.NotNull(client.ClientSecretHash);
        Assert.NotEqual(secret, client.ClientSecretHash);
        Assert.True(OAuthTokenHasher.Matches(secret!, client.ClientSecretHash!));
    }
}
