using System.Text;

namespace Auth.Core.OAuth;

public sealed record OAuthClientCredentials(string ClientId, string? ClientSecret);

public static class OAuthClientAuthentication
{
    private const string BasicPrefix = "Basic ";

    public static OAuthClientCredentials? Parse(string? authorizationHeader, string? bodyClientId)
    {
        if (!string.IsNullOrWhiteSpace(authorizationHeader))
        {
            if (!authorizationHeader.StartsWith(BasicPrefix, StringComparison.OrdinalIgnoreCase))
                return null;

            try
            {
                var decoded = Encoding.UTF8.GetString(Convert.FromBase64String(authorizationHeader[BasicPrefix.Length..]));
                var separator = decoded.IndexOf(':');
                if (separator < 0)
                    return null;

                var clientId = FormDecode(decoded[..separator]);
                var clientSecret = FormDecode(decoded[(separator + 1)..]);

                if (string.IsNullOrEmpty(clientId))
                    return null;

                if (!string.IsNullOrEmpty(bodyClientId)
                    && !string.Equals(bodyClientId, clientId, StringComparison.Ordinal))
                    return null;

                return new OAuthClientCredentials(clientId, clientSecret);
            }
            catch (FormatException)
            {
                return null;
            }
        }

        return string.IsNullOrWhiteSpace(bodyClientId)
            ? null
            : new OAuthClientCredentials(bodyClientId, null);
    }

    public static bool Verify(OAuthClientCredentials credentials, string? storedSecretHash)
    {
        if (storedSecretHash is null)
            return credentials.ClientSecret is null;

        return credentials.ClientSecret is not null
            && OAuthTokenHasher.Matches(credentials.ClientSecret, storedSecretHash);
    }

    private static string FormDecode(string value) =>
        Uri.UnescapeDataString(value.Replace('+', ' '));
}
