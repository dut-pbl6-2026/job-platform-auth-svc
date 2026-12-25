using Auth.Core.OAuth;
using Auth.Tests.Fixtures;

namespace Auth.Tests;

public class McpClientSettingsTests
{
    private static readonly string Secret = new('s', McpClientSettings.MinSecretLength);

    [Fact]
    public void Unset_is_allowed_and_authenticates_nobody()
    {
        var settings = McpClientSettings.Create("", null);

        Assert.False(settings.IsConfigured);
        Assert.False(settings.Authenticates(OAuthHost.Basic("mcp", Secret).ToString()));
    }

    [Theory]
    [InlineData("mcp", null)]
    [InlineData(null, "ssssssssssssssssssssssssssssssss")]
    [InlineData("mcp", "too-short")]
    [InlineData("mcp:server", "ssssssssssssssssssssssssssssssss")]
    public void Half_or_weak_configuration_stops_startup(string? id, string? secret) =>
        Assert.Throws<InvalidOperationException>(() => McpClientSettings.Create(id, secret));

    [Theory]
    [InlineData("mcp", true, true)]
    [InlineData("other", true, false)]
    [InlineData("mcp", false, false)]
    public void Authenticates_only_the_configured_credentials(string id, bool rightSecret, bool expected)
    {
        var settings = McpClientSettings.Create("mcp", Secret);
        var header = OAuthHost.Basic(id, rightSecret ? Secret : new string('x', 40)).ToString();

        Assert.Equal(expected, settings.Authenticates(header));
    }
}
