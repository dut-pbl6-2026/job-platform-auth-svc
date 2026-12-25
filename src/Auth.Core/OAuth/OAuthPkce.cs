using System.Security.Cryptography;
using System.Text;

namespace Auth.Core.OAuth;

public static class OAuthPkce
{
    public const int MinVerifierLength = 43;
    public const int MaxVerifierLength = 128;
    public const int ChallengeLength = 43;

    public static bool IsValidVerifier(string? verifier)
    {
        if (verifier is null || verifier.Length is < MinVerifierLength or > MaxVerifierLength)
            return false;

        return verifier.All(IsUnreserved);
    }

    public static bool IsValidChallenge(string? challenge) =>
        challenge is { Length: ChallengeLength } && challenge.All(IsBase64Url);

    public static bool Verifies(string? verifier, string? challenge)
    {
        if (!IsValidVerifier(verifier) || !IsValidChallenge(challenge))
            return false;

        var hash = SHA256.HashData(Encoding.ASCII.GetBytes(verifier!));
        var computed = Convert.ToBase64String(hash)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');

        return CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(computed),
            Encoding.ASCII.GetBytes(challenge!));
    }

    private static bool IsUnreserved(char value) =>
        char.IsAsciiLetterOrDigit(value) || value is '-' or '.' or '_' or '~';

    private static bool IsBase64Url(char value) =>
        char.IsAsciiLetterOrDigit(value) || value is '-' or '_';
}
