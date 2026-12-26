using Auth.Core.Contracts;
using Microsoft.IdentityModel.JsonWebTokens;

namespace Auth.Api.Security;

/// <summary>
/// Cookie mode for the web client: both tokens travel as HttpOnly cookies, so no script on the page can
/// read either of them.
/// <list type="bullet">
/// <item>Access token: <c>__Host-jp_at</c> on <c>/</c>, expires with the JWT. The gateway, and this service,
/// read it as the bearer token.</item>
/// <item>Refresh token: <c>__Secure-jp_rt</c> on <c>/api/auth</c> only, expires with the refresh token.</item>
/// </list>
/// Opt-in per request with <c>X-Auth-Transport: cookie</c>: without the header (mobile) the tokens stay in
/// the JSON body and no cookie is read or written. The header is also the CSRF guard on top of
/// <c>SameSite=Strict</c>: a cross-origin page cannot send it without a CORS preflight, and the gateway only
/// allows the configured origins.
/// </summary>
public static class AuthCookies
{
    public const string TransportHeader = "X-Auth-Transport";
    public const string AccessName = "__Host-jp_at";
    public const string RefreshName = "__Secure-jp_rt";

    /// <summary>The <c>__Host-</c> prefix requires path <c>/</c> and no domain.</summary>
    public const string AccessPath = "/";

    /// <summary>Path as the browser sees it (behind the gateway), so the refresh cookie only goes to the auth routes.</summary>
    public const string RefreshPath = "/api/auth";

    public static bool IsRequested(HttpRequest request) =>
        string.Equals(request.Headers[TransportHeader].ToString(), "cookie", StringComparison.OrdinalIgnoreCase);

    /// <summary>The refresh cookie, only for a cookie-mode request.</summary>
    public static string? ReadRefresh(HttpRequest request) =>
        IsRequested(request) ? Read(request, RefreshName) : null;

    /// <summary>
    /// The access cookie as the bearer token, only for a cookie-mode request without an Authorization header
    /// (an explicit header always wins).
    /// </summary>
    public static string? ReadAccess(HttpRequest request) =>
        IsRequested(request) && !request.Headers.ContainsKey("Authorization") ? Read(request, AccessName) : null;

    /// <summary>
    /// In cookie mode, sets both cookies and returns the response without its tokens; otherwise returns it
    /// unchanged (mobile keeps the tokens in the body).
    /// </summary>
    public static AuthResponse Issue(HttpContext http, AuthResponse response)
    {
        if (!IsRequested(http.Request) || response.AccessToken is null || response.RefreshToken is null)
            return response;
        var accessExpires = new JsonWebToken(response.AccessToken).ValidTo;
        http.Response.Cookies.Append(AccessName, response.AccessToken, Options(AccessPath, accessExpires));
        http.Response.Cookies.Append(RefreshName, response.RefreshToken, Options(RefreshPath, response.RefreshTokenExpiresAtUtc));
        return response with { AccessToken = null, RefreshToken = null };
    }

    public static void Clear(HttpResponse response)
    {
        response.Cookies.Delete(AccessName, Options(AccessPath, null));
        response.Cookies.Delete(RefreshName, Options(RefreshPath, null));
    }

    private static string? Read(HttpRequest request, string name) =>
        request.Cookies.TryGetValue(name, out var value) && !string.IsNullOrWhiteSpace(value) ? value : null;

    private static CookieOptions Options(string path, DateTime? expiresAtUtc) => new()
    {
        HttpOnly = true,
        Secure = true,
        SameSite = SameSiteMode.Strict,
        Path = path,
        Expires = expiresAtUtc is { } at ? new DateTimeOffset(DateTime.SpecifyKind(at, DateTimeKind.Utc)) : null,
        IsEssential = true,
    };
}
