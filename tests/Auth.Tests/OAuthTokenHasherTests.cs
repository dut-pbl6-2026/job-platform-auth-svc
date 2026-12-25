using Auth.Core.OAuth;
using Xunit;

namespace Auth.Tests;

public class OAuthTokenHasherTests
{
    [Fact]
    public void Hash_IsDeterministicLowercaseHexSha256()
    {
        var hash = OAuthTokenHasher.Hash("secret");

        Assert.Equal(64, hash.Length);
        Assert.Equal(hash.ToLowerInvariant(), hash);
        Assert.All(hash, value => Assert.True(char.IsAsciiHexDigit(value)));
        Assert.Equal(hash, OAuthTokenHasher.Hash("secret"));
        Assert.NotEqual(hash, OAuthTokenHasher.Hash("secret2"));
    }

    [Fact]
    public void Matches_ComparesAgainstTheStoredHash()
    {
        var hash = OAuthTokenHasher.Hash("secret");

        Assert.True(OAuthTokenHasher.Matches("secret", hash));
        Assert.False(OAuthTokenHasher.Matches("other", hash));
        Assert.False(OAuthTokenHasher.Matches("secret", OAuthTokenHasher.Hash("other")));
    }

    [Fact]
    public void NewSecret_IsUniqueBase64Url()
    {
        var first = OAuthTokenHasher.NewSecret();
        var second = OAuthTokenHasher.NewSecret();

        Assert.NotEqual(first, second);
        Assert.Equal(43, first.Length);
        Assert.DoesNotContain('=', first);
        Assert.DoesNotContain('+', first);
        Assert.DoesNotContain('/', first);
    }
}
