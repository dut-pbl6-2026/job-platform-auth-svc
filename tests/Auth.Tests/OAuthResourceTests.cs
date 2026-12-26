using Auth.Core.OAuth;
using Xunit;

namespace Auth.Tests;

public class OAuthResourceTests
{
    [Fact]
    public void Matches_ExactResource()
    {
        Assert.True(OAuthResource.Matches("https://mcp.example.com/mcp", "https://mcp.example.com/mcp"));
    }

    [Fact]
    public void Matches_NormalizesSchemeHostPortAndTrailingSlash()
    {
        Assert.True(OAuthResource.Matches("HTTPS://MCP.Example.com:443/mcp/", "https://mcp.example.com/mcp"));
    }

    [Fact]
    public void Matches_RejectsDifferentPathOrHost()
    {
        Assert.False(OAuthResource.Matches("https://mcp.example.com/other", "https://mcp.example.com/mcp"));
        Assert.False(OAuthResource.Matches("https://evil.example.com/mcp", "https://mcp.example.com/mcp"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("/mcp")]
    [InlineData("https://mcp.example.com/mcp?x=1")]
    [InlineData("https://mcp.example.com/mcp#fragment")]
    [InlineData("ftp://mcp.example.com/mcp")]
    public void InvalidResource_DoesNotMatch(string? resource)
    {
        Assert.False(OAuthResource.Matches(resource, "https://mcp.example.com/mcp"));
    }
}
