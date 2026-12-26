namespace Auth.Core.OAuth;

public static class OAuthResource
{
    public static bool IsValid(string? value) => TryNormalize(value, out _);

    public static bool Matches(string? requested, string? configured) =>
        TryNormalize(requested, out var normalizedRequested)
        && TryNormalize(configured, out var normalizedConfigured)
        && string.Equals(normalizedRequested, normalizedConfigured, StringComparison.Ordinal);

    private static bool TryNormalize(string? value, out string normalized)
    {
        normalized = "";

        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri))
            return false;

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal)
            && !string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.Ordinal))
            return false;

        if (!string.IsNullOrEmpty(uri.Fragment) || !string.IsNullOrEmpty(uri.Query))
            return false;

        var path = uri.AbsolutePath.TrimEnd('/');
        normalized = $"{uri.Scheme.ToLowerInvariant()}://{uri.Authority.ToLowerInvariant()}{path}";
        return true;
    }
}
