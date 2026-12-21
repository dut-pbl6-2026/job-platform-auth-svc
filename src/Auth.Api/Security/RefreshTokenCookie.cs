namespace Auth.Api.Security;

/// <summary>
/// Refresh token as an HttpOnly cookie for the web client, so no script on the page can read it.
/// Opt-in per request with <c>X-Auth-Transport: cookie</c>: without the header (mobile) the token stays in
/// the JSON body and no cookie is read or written. The header is also the CSRF guard on top of
/// <c>SameSite=Strict</c>: a cross-origin page cannot send it without a CORS preflight, and the gateway only
/// allows the configured origins.
/// </summary>
public static class RefreshTokenCookie
{
    public const string TransportHeader = "X-Auth-Transport";
    public const string Name = "__Secure-jp_rt";

    /// <summary>Path as the browser sees it (behind the gateway), so the cookie only goes to the auth routes.</summary>
    public const string Path = "/api/auth";

    public static bool IsRequested(HttpRequest request) =>
        string.Equals(request.Headers[TransportHeader].ToString(), "cookie", StringComparison.OrdinalIgnoreCase);

    public static string? Read(HttpRequest request) =>
        request.Cookies.TryGetValue(Name, out var value) && !string.IsNullOrWhiteSpace(value) ? value : null;

    public static void Write(HttpResponse response, string token, DateTime expiresAtUtc) =>
        response.Cookies.Append(Name, token, Options(new DateTimeOffset(expiresAtUtc, TimeSpan.Zero)));

    public static void Clear(HttpResponse response) => response.Cookies.Delete(Name, Options(null));

    private static CookieOptions Options(DateTimeOffset? expires) => new()
    {
        HttpOnly = true,
        Secure = true,
        SameSite = SameSiteMode.Strict,
        Path = Path,
        Expires = expires,
        IsEssential = true,
    };
}
