using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Auth.Core.Contracts;
using Auth.Infrastructure.Data;
using Auth.Tests.Fixtures;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;

namespace Auth.Tests;

/// <summary>
/// The web client asks for the refresh token as an HttpOnly cookie (<c>X-Auth-Transport: cookie</c>), so
/// no script on the page can read it. Without the header (mobile) the token stays in the body, as before.
/// Cookies are handled by hand: the attributes are part of what is tested.
/// </summary>
public class RefreshTokenCookieTests : IClassFixture<CustomAuthFactory>, IAsyncLifetime
{
    private const string Password = "SecureP@ss123";
    private const string CookieName = "__Secure-jp_rt";
    private readonly CustomAuthFactory _factory;

    public RefreshTokenCookieTests(CustomAuthFactory factory) => _factory = factory;

    public Task InitializeAsync() => _factory.ResetAsync();

    public Task DisposeAsync() => Task.CompletedTask;

    private HttpClient Client() => _factory.CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri("https://localhost"),
        HandleCookies = false,
    });

    private async Task<string> RegisterAndVerifyAsync(HttpClient client)
    {
        var email = $"cookie{Guid.NewGuid():N}@test.com";
        await client.PostAsJsonAsync("/api/auth/register", new RegisterRequest(email, Password, "Cookie User"));
        await using var scope = _factory.Services.CreateAsyncScope();
        await AccountHelpers.VerifyEmailAsync(scope.ServiceProvider.GetRequiredService<AuthDbContext>(), email);
        return email;
    }

    private static HttpRequestMessage Post(string path, object? body = null, string? cookie = null, bool cookieTransport = true, string? bearer = null)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, path);
        if (body is not null) req.Content = JsonContent.Create(body);
        if (cookieTransport) req.Headers.Add("X-Auth-Transport", "cookie");
        if (cookie is not null) req.Headers.Add("Cookie", $"{CookieName}={cookie}");
        if (bearer is not null) req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        return req;
    }

    private static string? RefreshCookie(HttpResponseMessage res) =>
        res.Headers.TryGetValues("Set-Cookie", out var values)
            ? values.FirstOrDefault(v => v.StartsWith(CookieName + "=", StringComparison.Ordinal))
            : null;

    private static string CookieValue(string setCookie) => setCookie[(CookieName.Length + 1)..setCookie.IndexOf(';')];

    private static async Task<JsonElement> BodyAsync(HttpResponseMessage res) =>
        JsonDocument.Parse(await res.Content.ReadAsStringAsync()).RootElement;

    private async Task<(string Cookie, string Access)> LoginWithCookieAsync(HttpClient client)
    {
        var email = await RegisterAndVerifyAsync(client);
        var res = await client.SendAsync(Post("/api/auth/login", new LoginRequest(email, Password)));
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        var body = await BodyAsync(res);
        return (CookieValue(RefreshCookie(res)!), body.GetProperty("accessToken").GetString()!);
    }

    [Fact]
    public async Task Login_WithCookieTransport_SetsHttpOnlyCookieAndLeavesTokenOutOfBody()
    {
        var client = Client();
        var email = await RegisterAndVerifyAsync(client);

        var res = await client.SendAsync(Post("/api/auth/login", new LoginRequest(email, Password)));

        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        var setCookie = RefreshCookie(res);
        Assert.NotNull(setCookie);
        var attributes = setCookie!.ToLowerInvariant();
        Assert.Contains("path=/api/auth", attributes);
        Assert.Contains("secure", attributes);
        Assert.Contains("samesite=strict", attributes);
        Assert.Contains("httponly", attributes);
        Assert.Contains("expires=", attributes);
        var body = await BodyAsync(res);
        Assert.Equal(JsonValueKind.Null, body.GetProperty("refreshToken").ValueKind);
        Assert.False(string.IsNullOrWhiteSpace(body.GetProperty("accessToken").GetString()));
    }

    [Fact]
    public async Task Login_WithoutHeader_KeepsTokenInBodyAndSetsNoCookie()
    {
        var client = Client();
        var email = await RegisterAndVerifyAsync(client);

        var res = await client.SendAsync(Post("/api/auth/login", new LoginRequest(email, Password), cookieTransport: false));

        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        Assert.Null(RefreshCookie(res));
        var body = await BodyAsync(res);
        Assert.False(string.IsNullOrWhiteSpace(body.GetProperty("refreshToken").GetString()));
    }

    [Fact]
    public async Task Refresh_WithCookieAndNoBody_RotatesTheCookie()
    {
        var client = Client();
        var (cookie, _) = await LoginWithCookieAsync(client);

        var res = await client.SendAsync(Post("/api/auth/refresh", cookie: cookie));

        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        var rotated = RefreshCookie(res);
        Assert.NotNull(rotated);
        Assert.NotEqual(cookie, CookieValue(rotated!));
        var body = await BodyAsync(res);
        Assert.Equal(JsonValueKind.Null, body.GetProperty("refreshToken").ValueKind);
        Assert.False(string.IsNullOrWhiteSpace(body.GetProperty("accessToken").GetString()));
    }

    [Fact]
    public async Task Refresh_WithAnAlreadyRotatedCookie_401_ClearsTheCookie_AndRevokesTheFamily()
    {
        var client = Client();
        var (first, _) = await LoginWithCookieAsync(client);
        var second = CookieValue(RefreshCookie(await client.SendAsync(Post("/api/auth/refresh", cookie: first)))!);

        var reuse = await client.SendAsync(Post("/api/auth/refresh", cookie: first));

        Assert.Equal(HttpStatusCode.Unauthorized, reuse.StatusCode);
        var cleared = RefreshCookie(reuse);
        Assert.NotNull(cleared);
        Assert.StartsWith($"{CookieName}=;", cleared);
        Assert.Contains("path=/api/auth", cleared!.ToLowerInvariant());
        var afterReuse = await client.SendAsync(Post("/api/auth/refresh", cookie: second));
        Assert.Equal(HttpStatusCode.Unauthorized, afterReuse.StatusCode);
    }

    [Fact]
    public async Task Refresh_CookieWithoutTheHeader_IsIgnored()
    {
        var client = Client();
        var (cookie, _) = await LoginWithCookieAsync(client);

        var res = await client.SendAsync(Post("/api/auth/refresh", cookie: cookie, cookieTransport: false));

        Assert.Equal(HttpStatusCode.BadRequest, res.StatusCode);
        Assert.Null(RefreshCookie(res));
        // The cookie was not spent: the web client can still use it.
        var stillValid = await client.SendAsync(Post("/api/auth/refresh", cookie: cookie));
        Assert.Equal(HttpStatusCode.OK, stillValid.StatusCode);
    }

    [Fact]
    public async Task Refresh_WithTheHeaderButNoToken_401()
    {
        var client = Client();

        var res = await client.SendAsync(Post("/api/auth/refresh"));

        Assert.Equal(HttpStatusCode.Unauthorized, res.StatusCode);
    }

    [Fact]
    public async Task Refresh_WithTheHeaderAndABodyToken_MovesTheSessionIntoTheCookie()
    {
        var client = Client();
        var email = await RegisterAndVerifyAsync(client);
        var login = await BodyAsync(await client.SendAsync(Post("/api/auth/login", new LoginRequest(email, Password), cookieTransport: false)));

        var res = await client.SendAsync(Post("/api/auth/refresh", new RefreshRequest(login.GetProperty("refreshToken").GetString()!)));

        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        Assert.NotNull(RefreshCookie(res));
        Assert.Equal(JsonValueKind.Null, (await BodyAsync(res)).GetProperty("refreshToken").ValueKind);
    }

    [Fact]
    public async Task Logout_WithTheCookie_RevokesItAndClearsTheCookie()
    {
        var client = Client();
        var (cookie, access) = await LoginWithCookieAsync(client);

        var res = await client.SendAsync(Post("/api/auth/logout", cookie: cookie, bearer: access));

        Assert.Equal(HttpStatusCode.NoContent, res.StatusCode);
        Assert.StartsWith($"{CookieName}=;", RefreshCookie(res));
        var refresh = await client.SendAsync(Post("/api/auth/refresh", cookie: cookie));
        Assert.Equal(HttpStatusCode.Unauthorized, refresh.StatusCode);
    }
}
