using Auth.Core.OAuth;
using Xunit;

namespace Auth.Tests;

public class OAuthPkceTests
{
    private const string RfcVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private const string RfcChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    [Fact]
    public void Rfc7636Example_Verifies()
    {
        Assert.True(OAuthPkce.IsValidVerifier(RfcVerifier));
        Assert.True(OAuthPkce.IsValidChallenge(RfcChallenge));
        Assert.True(OAuthPkce.Verifies(RfcVerifier, RfcChallenge));
    }

    [Fact]
    public void WrongVerifier_DoesNotVerify()
    {
        Assert.False(OAuthPkce.Verifies(new string('a', 43), RfcChallenge));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("short")]
    [InlineData("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjX+")]
    [InlineData("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjX=")]
    public void InvalidVerifier_IsRejected(string? verifier)
    {
        Assert.False(OAuthPkce.IsValidVerifier(verifier));
        Assert.False(OAuthPkce.Verifies(verifier, RfcChallenge));
    }

    [Fact]
    public void VerifierTooLong_IsRejected()
    {
        Assert.False(OAuthPkce.IsValidVerifier(new string('a', OAuthPkce.MaxVerifierLength + 1)));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("too-short")]
    [InlineData("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw+cM")]
    public void InvalidChallenge_IsRejected(string? challenge)
    {
        Assert.False(OAuthPkce.IsValidChallenge(challenge));
        Assert.False(OAuthPkce.Verifies(RfcVerifier, challenge));
    }
}
