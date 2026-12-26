using Auth.Core.Entities;
using Auth.Core.OAuth;
using Xunit;

namespace Auth.Tests;

public class OAuthEntityTests
{
    [Fact]
    public void Client_RoundTripsItsRegistration()
    {
        var client = new OAuthClient(
            "client-1",
            "  MCP Client  ",
            ["https://client.example.com/cb"],
            ["authorization_code", "refresh_token", "authorization_code"],
            [OAuthScopes.ProfileRead, OAuthScopes.ProfileRead],
            "secret-hash");

        Assert.Equal("MCP Client", client.ClientName);
        Assert.Equal(["https://client.example.com/cb"], client.RedirectUriList);
        Assert.Equal(["authorization_code", "refresh_token"], client.GrantTypeList);
        Assert.Equal([OAuthScopes.ProfileRead], client.ScopeList);
        Assert.Equal("client-1", client.ToPolicy().ClientId);
        Assert.True(client.IsActive);
    }

    [Fact]
    public void Client_Deactivate_IsNotActive()
    {
        var client = new OAuthClient(
            "client-1", "MCP", ["https://client.example.com/cb"], ["authorization_code"], []);

        client.Deactivate();

        Assert.False(client.IsActive);
    }

    [Theory]
    [InlineData("", "MCP", "https://client.example.com/cb")]
    [InlineData("client-1", "", "https://client.example.com/cb")]
    [InlineData("client-1", "MCP", "http://example.com/cb")]
    public void Client_RejectsInvalidRegistration(string clientId, string name, string redirect)
    {
        Assert.ThrowsAny<ArgumentException>(() =>
            new OAuthClient(clientId, name, [redirect], ["authorization_code"], []));
    }

    [Fact]
    public void Client_RejectsUnknownScopeAndEmptyGrants()
    {
        Assert.Throws<ArgumentException>(() =>
            new OAuthClient("client-1", "MCP", ["https://client.example.com/cb"], ["authorization_code"], ["profile:super"]));

        Assert.Throws<ArgumentException>(() =>
            new OAuthClient("client-1", "MCP", ["https://client.example.com/cb"], [], []));
    }

    [Fact]
    public void AuthorizationCode_IsUsableUntilConsumed()
    {
        var code = new OAuthAuthorizationCode(
            Guid.NewGuid(), "client-1", "hash", "https://client.example.com/cb",
            OAuthScopes.ProfileRead, "https://mcp.example.com/mcp", new string('a', 43),
            DateTime.UtcNow.AddMinutes(5));

        Assert.True(code.IsUsable);

        code.Consume();

        Assert.True(code.IsConsumed);
        Assert.False(code.IsUsable);
    }

    [Fact]
    public void AuthorizationCode_RejectsPastExpiry()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new OAuthAuthorizationCode(
                Guid.NewGuid(), "client-1", "hash", "https://client.example.com/cb",
                "", "https://mcp.example.com/mcp", new string('a', 43),
                DateTime.UtcNow.AddMinutes(-1)));
    }

    [Fact]
    public void RefreshToken_RevokeInvalidatesIt()
    {
        var token = new OAuthRefreshToken(
            Guid.NewGuid(), "client-1", "hash", OAuthScopes.ProfileRead,
            "https://mcp.example.com/mcp", DateTime.UtcNow.AddDays(30));
        var before = token.ConcurrencyStamp;

        Assert.True(token.IsActive);

        token.Revoke();

        Assert.False(token.IsActive);
        Assert.True(token.IsRevoked);
        Assert.NotEqual(before, token.ConcurrencyStamp);
    }

    [Fact]
    public void RefreshToken_RejectsPastExpiry()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new OAuthRefreshToken(
                Guid.NewGuid(), "client-1", "hash", "", "https://mcp.example.com/mcp",
                DateTime.UtcNow.AddMinutes(-1)));
    }
}
