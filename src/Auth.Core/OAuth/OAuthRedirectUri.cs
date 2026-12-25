namespace Auth.Core.OAuth;

public static class OAuthRedirectUri
{
    public static bool IsValid(string? value)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri))
            return false;

        if (!string.IsNullOrEmpty(uri.Fragment) || !string.IsNullOrEmpty(uri.UserInfo))
            return false;

        if (uri.Scheme == Uri.UriSchemeHttps)
            return true;

        return uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback;
    }

    public static bool Matches(string? registered, string? requested)
    {
        if (registered is null || requested is null)
            return false;

        if (string.Equals(registered, requested, StringComparison.Ordinal))
            return true;

        if (!Uri.TryCreate(registered, UriKind.Absolute, out var registeredUri)
            || !Uri.TryCreate(requested, UriKind.Absolute, out var requestedUri))
            return false;

        if (!registeredUri.IsLoopback || !requestedUri.IsLoopback)
            return false;

        return registeredUri.Scheme == Uri.UriSchemeHttp
            && requestedUri.Scheme == Uri.UriSchemeHttp
            && string.Equals(registeredUri.Host, requestedUri.Host, StringComparison.OrdinalIgnoreCase)
            && string.Equals(registeredUri.AbsolutePath, requestedUri.AbsolutePath, StringComparison.Ordinal)
            && string.Equals(registeredUri.Query, requestedUri.Query, StringComparison.Ordinal);
    }
}
