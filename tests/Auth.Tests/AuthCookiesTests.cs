using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Auth.Core.Contracts;
using Auth.Infrastructure.Data;
using Auth.Tests.Fixtures;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.DependencyInjection;

namespace Auth.Tests;

/// <summary>
/// The web client asks for both tokens as HttpOnly cookies (<c>X-Auth-Transport: cookie</c>), so no script
/// on the page can read them. Without the header (mobile) the tokens stay in the body, as before. Cookies
/// are handled by hand: the attributes are part of what is tested.
/// </summary>
public class AuthCookiesTests : IClassFixture<CustomAuthFactory>, IAsyncLifetime
{
    private const string Password = "SecureP@ss123";
    private const string AccessCookie = "__Host-jp_at";
    private const string RefreshCookie = "__Secure-jp_rt";
    private readonly CustomAuthFactory _factory;

    public AuthCookiesTests(CustomAuthFactory factory) => _factory = factory;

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

    private sealed record Cookies(string? Access = null, string? Refresh = null);

    private static HttpRequestMessage Request(
        HttpMethod method, string path, object? body = null, Cookies? cookies = null, bool cookieTransport = true, string? bearer = null)
    {
        var req = new HttpRequestMessage(method, path);
        if (body is not null) req.Content = JsonContent.Create(body);
        if (cookieTransport) req.Headers.Add("X-Auth-Transport", "cookie");
        var pairs = new List<string>();
        if (cookies?.Access is { } access) pairs.Add($"{AccessCookie}={access}");
        if (cookies?.Refresh is { } refresh) pairs.Add($"{RefreshCookie}={refresh}");
        if (pairs.Count > 0) req.Headers.Add("Cookie", string.Join("; ", pairs));
        if (bearer is not null) req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        return req;
    }

    private static HttpRequestMessage Post(string path, object? body = null, Cookies? cookies = null, bool cookieTransport = true, string? bearer = null) =>
        Request(HttpMethod.Post, path, body, cookies, cookieTransport, bearer);

    private static string? SetCookie(HttpResponseMessage res, string name) =>
        res.Headers.TryGetValues("Set-Cookie", out var values)
            ? values.FirstOrDefault(v => v.StartsWith(name + "=", StringComparison.Ordinal))
            : null;

    private static string CookieValue(string setCookie, string name) => setCookie[(name.Length + 1)..setCookie.IndexOf(';')];

    private static Cookies CookiesFrom(HttpResponseMessage res) => new(
        CookieValue(SetCookie(res, AccessCookie)!, AccessCookie),
        CookieValue(SetCookie(res, RefreshCookie)!, RefreshCookie));

    private static async Task<JsonElement> BodyAsync(HttpResponseMessage res) =>
        JsonDocument.Parse(await res.Content.ReadAsStringAsync()).RootElement;

    private async Task<Cookies> LoginWithCookiesAsync(HttpClient client)
    {
        var email = await RegisterAndVerifyAsync(client);
        var res = await client.SendAsync(Post("/api/auth/login", new LoginRequest(email, Password)));
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        return CookiesFrom(res);
    }

    [Fact]
    public async Task Logout_WhenRevocationCacheIsDown_Returns204AndClearsCookies()
    {
        using var factory = _factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(
            services => services.AddSingleton<IDistributedCache, UnreachableCache>()));
        var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            HandleCookies = false,
        });
        // Signs up through this host, so the class-wide register limit of the shared host is not used.
        var cookies = await LoginWithCookiesAsync(client);

        var res = await client.SendAsync(Post("/api/auth/logout", cookies: cookies));

        Assert.Equal(HttpStatusCode.NoContent, res.StatusCode);
        Assert.Contains("expires=Thu, 01 Jan 1970", SetCookie(res, AccessCookie));
        Assert.Contains("expires=Thu, 01 Jan 1970", SetCookie(res, RefreshCookie));
    }

    private sealed class UnreachableCache : IDistributedCache
    {
        private static InvalidOperationException Down() => new("Simulated cache outage");

        public byte[]? Get(string key) => throw Down();
        public Task<byte[]?> GetAsync(string key, CancellationToken token = default) => throw Down();
        public void Refresh(string key) => throw Down();
        public Task RefreshAsync(string key, CancellationToken token = default) => throw Down();
        public void Remove(string key) => throw Down();
        public Task RemoveAsync(string key, CancellationToken token = default) => throw Down();
        public void Set(string key, byte[] value, DistributedCacheEntryOptions options) => throw Down();
        public Task SetAsync(string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default) => throw Down();
    }

    [Fact]
    public async Task Login_WithCookieTransport_SetsBothHttpOnlyCookiesAndLeavesTokensOutOfBody()
    {
        var client = Client();
        var email = await RegisterAndVerifyAsync(client);

        var res = await client.SendAsync(Post("/api/auth/login", new LoginRequest(email, Password)));

        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        var access = SetCookie(res, AccessCookie)!.ToLowerInvariant();
        Assert.Contains("path=/;", access + ";");
        Assert.DoesNotContain("domain=", access);
        var refresh = SetCookie(res, RefreshCookie)!.ToLowerInvariant();
        Assert.Contains("path=/api/auth", refresh);
        foreach (var cookie in new[] { access, refresh })
        {
            Assert.Contains("secure", cookie);
            Assert.Contains("samesite=strict", cookie);
            Assert.Contains("httponly", cookie);
            Assert.Contains("expires=", cookie);
        }
        var body = await BodyAsync(res);
        Assert.Equal(JsonValueKind.Null, body.GetProperty("accessToken").ValueKind);
        Assert.Equal(JsonValueKind.Null, body.GetProperty("refreshToken").ValueKind);
        Assert.Equal(email, body.GetProperty("user").GetProperty("email").GetString());
    }

    [Fact]
    public async Task Login_AccessCookieExpiresWithTheAccessToken()
    {
        var client = Client();
        var email = await RegisterAndVerifyAsync(client);
        var before = DateTimeOffset.UtcNow;

        var res = await client.SendAsync(Post("/api/auth/login", new LoginRequest(email, Password)));

        var expires = SetCookie(res, AccessCookie)!.Split(';').Select(p => p.Trim())
            .First(p => p.StartsWith("expires=", StringComparison.OrdinalIgnoreCase))["expires=".Length..];
        var at = DateTimeOffset.Parse(expires, System.Globalization.CultureInfo.InvariantCulture);
        // The access token lives minutes; the refresh token lives days.
        Assert.InRange(at, before.AddMinutes(1), before.AddHours(2));
    }

    [Fact]
    public async Task Login_WithoutHeader_KeepsTokensInBodyAndSetsNoCookie()
    {
        var client = Client();
        var email = await RegisterAndVerifyAsync(client);

        var res = await client.SendAsync(Post("/api/auth/login", new LoginRequest(email, Password), cookieTransport: false));

        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        Assert.False(res.Headers.Contains("Set-Cookie"));
        var body = await BodyAsync(res);
        Assert.False(string.IsNullOrWhiteSpace(body.GetProperty("accessToken").GetString()));
        Assert.False(string.IsNullOrWhiteSpace(body.GetProperty("refreshToken").GetString()));
    }

    [Fact]
    public async Task Me_WithTheAccessCookieAndHeader_Authenticates()
    {
        var client = Client();
        var cookies = await LoginWithCookiesAsync(client);

        var res = await client.SendAsync(Request(HttpMethod.Get, "/api/auth/me", cookies: new Cookies(Access: cookies.Access)));

        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
    }

    [Fact]
    public async Task Me_AccessCookieWithoutTheHeader_IsIgnored()
    {
        var client = Client();
        var cookies = await LoginWithCookiesAsync(client);

        var res = await client.SendAsync(Request(HttpMethod.Get, "/api/auth/me", cookies: new Cookies(Access: cookies.Access), cookieTransport: false));

        Assert.Equal(HttpStatusCode.Unauthorized, res.StatusCode);
    }

    [Fact]
    public async Task Refresh_WithTheRefreshCookieAndNoBody_RotatesBothCookies()
    {
        var client = Client();
        var cookies = await LoginWithCookiesAsync(client);

        var res = await client.SendAsync(Post("/api/auth/refresh", cookies: new Cookies(Refresh: cookies.Refresh)));

        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        var rotated = CookiesFrom(res);
        Assert.NotEqual(cookies.Refresh, rotated.Refresh);
        Assert.False(string.IsNullOrWhiteSpace(rotated.Access));
        var body = await BodyAsync(res);
        Assert.Equal(JsonValueKind.Null, body.GetProperty("accessToken").ValueKind);
        Assert.Equal(JsonValueKind.Null, body.GetProperty("refreshToken").ValueKind);
    }

    [Fact]
    public async Task Refresh_WithAnAlreadyRotatedCookie_401_ClearsBothCookies_AndRevokesTheFamily()
    {
        var client = Client();
        var first = await LoginWithCookiesAsync(client);
        var second = CookiesFrom(await client.SendAsync(Post("/api/auth/refresh", cookies: new Cookies(Refresh: first.Refresh))));

        var reuse = await client.SendAsync(Post("/api/auth/refresh", cookies: new Cookies(Refresh: first.Refresh)));

        Assert.Equal(HttpStatusCode.Unauthorized, reuse.StatusCode);
        Assert.StartsWith($"{RefreshCookie}=;", SetCookie(reuse, RefreshCookie));
        Assert.Contains("path=/api/auth", SetCookie(reuse, RefreshCookie)!.ToLowerInvariant());
        Assert.StartsWith($"{AccessCookie}=;", SetCookie(reuse, AccessCookie));
        var afterReuse = await client.SendAsync(Post("/api/auth/refresh", cookies: new Cookies(Refresh: second.Refresh)));
        Assert.Equal(HttpStatusCode.Unauthorized, afterReuse.StatusCode);
    }

    [Fact]
    public async Task Refresh_CookieWithoutTheHeader_IsIgnored()
    {
        var client = Client();
        var cookies = await LoginWithCookiesAsync(client);

        var res = await client.SendAsync(Post("/api/auth/refresh", cookies: new Cookies(Refresh: cookies.Refresh), cookieTransport: false));

        Assert.Equal(HttpStatusCode.BadRequest, res.StatusCode);
        Assert.False(res.Headers.Contains("Set-Cookie"));
        // The cookie was not spent: the web client can still use it.
        var stillValid = await client.SendAsync(Post("/api/auth/refresh", cookies: new Cookies(Refresh: cookies.Refresh)));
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
    public async Task Refresh_WithTheHeaderAndABodyToken_MovesTheSessionIntoTheCookies()
    {
        var client = Client();
        var email = await RegisterAndVerifyAsync(client);
        var login = await BodyAsync(await client.SendAsync(Post("/api/auth/login", new LoginRequest(email, Password), cookieTransport: false)));

        var res = await client.SendAsync(Post("/api/auth/refresh", new RefreshRequest(login.GetProperty("refreshToken").GetString()!)));

        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        Assert.NotNull(SetCookie(res, AccessCookie));
        Assert.NotNull(SetCookie(res, RefreshCookie));
        var body = await BodyAsync(res);
        Assert.Equal(JsonValueKind.Null, body.GetProperty("accessToken").ValueKind);
        Assert.Equal(JsonValueKind.Null, body.GetProperty("refreshToken").ValueKind);
    }

    [Fact]
    public async Task Logout_WithOnlyTheCookies_RevokesAndClearsBoth()
    {
        var client = Client();
        var cookies = await LoginWithCookiesAsync(client);

        var res = await client.SendAsync(Post("/api/auth/logout", cookies: cookies));

        Assert.Equal(HttpStatusCode.NoContent, res.StatusCode);
        Assert.StartsWith($"{AccessCookie}=;", SetCookie(res, AccessCookie));
        Assert.StartsWith($"{RefreshCookie}=;", SetCookie(res, RefreshCookie));
        var refresh = await client.SendAsync(Post("/api/auth/refresh", cookies: new Cookies(Refresh: cookies.Refresh)));
        Assert.Equal(HttpStatusCode.Unauthorized, refresh.StatusCode);
    }
}
