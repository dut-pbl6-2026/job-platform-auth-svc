using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Auth.Core.Contracts;
using Auth.Core.Entities;
using Auth.Core.Interfaces;
using Auth.Core.OAuth;
using Auth.Infrastructure.Data;
using Auth.Infrastructure.Services;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;

namespace Auth.Tests.Fixtures;

/// <summary>A host with clearable rate limits, plus the steps of the OAuth flow as an agent performs them.</summary>
public sealed class OAuthHost : IAsyncLifetime
{
    public const string Resource = "https://mcp.test/mcp";
    public const string Callback = "https://agent.example.test/callback";
    public const string Password = "Passw0rd!123";
    public const string PlatformAudience = "job-platform";
    private const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    private readonly ResettableRateLimitCounterStore _limits = new();

    public OAuthHost() => Factory = new RecordingAuthFactory { RateLimitStore = _limits };

    public RecordingAuthFactory Factory { get; }

    public HttpClient Client { get; private set; } = null!;

    public async Task InitializeAsync()
    {
        await Factory.InitializeAsync();
        Client = Factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
    }

    public Task DisposeAsync() => Factory.DisposeAsync();

    public async Task ResetAsync()
    {
        _limits.Clear();
        await Factory.ResetAsync();
        await Factory.Services.GetRequiredService<McpClientSeeder>().SeedAsync();
    }

    public void ClearRateLimits() => _limits.Clear();

    public async Task<T> DbAsync<T>(Func<AuthDbContext, Task<T>> query)
    {
        await using var scope = Factory.Services.CreateAsyncScope();
        return await query(scope.ServiceProvider.GetRequiredService<AuthDbContext>());
    }

    public async Task<User> SeedUserAsync(string role = "User", Guid? companyId = null, string fullName = "OAuth User")
    {
        var hasher = Factory.Services.GetRequiredService<IPasswordHasher>();
        var user = new User($"oauth-{Guid.NewGuid():N}@example.test", hasher.Hash(Password), fullName, role, companyId);
        user.VerifyEmail();
        return await DbAsync(async db =>
        {
            db.Users.Add(user);
            await db.SaveChangesAsync();
            return user;
        });
    }

    public async Task<string> RegisterClientAsync(string? scope = null, string name = "Agent", string[]? grantTypes = null)
    {
        var response = await Client.PostAsJsonAsync("/oauth/register", new
        {
            client_name = name,
            redirect_uris = new[] { Callback },
            grant_types = grantTypes,
            scope,
        });
        var body = await ReadAsync(response, HttpStatusCode.Created);
        return body.GetProperty("client_id").GetString()!;
    }

    public static Dictionary<string, string> AuthorizeParameters(string clientId, string? scope)
    {
        var parameters = new Dictionary<string, string>
        {
            ["response_type"] = "code",
            ["client_id"] = clientId,
            ["redirect_uri"] = Callback,
            ["state"] = "state-1",
            ["code_challenge"] = Convert.ToBase64String(SHA256.HashData(Encoding.ASCII.GetBytes(Verifier)))
                .TrimEnd('=').Replace('+', '-').Replace('/', '_'),
            ["code_challenge_method"] = "S256",
            ["resource"] = Resource,
        };
        if (scope is not null)
            parameters["scope"] = scope;
        return parameters;
    }

    /// <summary>Submits the sign-in form: a consent page (200) or an error redirect.</summary>
    public Task<HttpResponseMessage> SignInAsync(string clientId, User user, string? scope)
    {
        var form = AuthorizeParameters(clientId, scope);
        form["email"] = user.Email;
        form["password"] = Password;
        return Client.PostAsync("/oauth/authorize/login", new FormUrlEncodedContent(form));
    }

    public async Task<string> ConsentTokenAsync(string clientId, User user, string? scope = "profile:read")
    {
        var response = await SignInAsync(clientId, user, scope);
        var html = await response.Content.ReadAsStringAsync();
        var match = Regex.Match(html, "name=\"consent_token\" value=\"([^\"]+)\"");
        Assert.True(match.Success, $"{response.StatusCode} {response.Headers.Location} {html}");
        return match.Groups[1].Value;
    }

    public Task<HttpResponseMessage> DecideAsync(string consentToken, string decision = "allow") =>
        Client.PostAsync("/oauth/authorize/decision", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["consent_token"] = consentToken,
            ["decision"] = decision,
        }));

    public async Task<string> CodeAsync(string clientId, User user, string? scope = "profile:read")
    {
        var response = await DecideAsync(await ConsentTokenAsync(clientId, user, scope));
        var location = response.Headers.Location!.ToString();
        var match = Regex.Match(location, "[?&]code=([^&]+)");
        Assert.True(match.Success, location);
        return Uri.UnescapeDataString(match.Groups[1].Value);
    }

    public Task<HttpResponseMessage> RedeemAsync(string clientId, string code) =>
        TokenAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = Callback,
            ["client_id"] = clientId,
            ["code_verifier"] = Verifier,
            ["resource"] = Resource,
        });

    public async Task<(string Access, string Refresh, string Scope)> TokensAsync(
        string clientId, User user, string? scope = "profile:read")
    {
        var body = await ReadAsync(await RedeemAsync(clientId, await CodeAsync(clientId, user, scope)), HttpStatusCode.OK);
        return (
            body.GetProperty("access_token").GetString()!,
            body.GetProperty("refresh_token").GetString()!,
            body.GetProperty("scope").GetString()!);
    }

    public Task<HttpResponseMessage> RefreshAsync(string clientId, string refreshToken, string? scope = null)
    {
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = refreshToken,
            ["client_id"] = clientId,
        };
        if (scope is not null)
            form["scope"] = scope;
        return TokenAsync(form);
    }

    public Task<HttpResponseMessage> ExchangeAsync(
        string subjectToken,
        Action<Dictionary<string, string>>? change = null,
        string clientId = RecordingAuthFactory.McpClientId,
        string clientSecret = RecordingAuthFactory.McpClientSecret)
    {
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = OAuthServerMetadata.TokenExchangeGrant,
            ["subject_token"] = subjectToken,
            ["subject_token_type"] = OAuthServerMetadata.AccessTokenType,
            ["audience"] = PlatformAudience,
        };
        change?.Invoke(form);
        return TokenAsync(form, Basic(clientId, clientSecret));
    }

    public static AuthenticationHeaderValue Basic(string clientId, string clientSecret) =>
        new("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{clientId}:{clientSecret}")));

    public async Task<HttpResponseMessage> TokenAsync(
        Dictionary<string, string> form, AuthenticationHeaderValue? authorization = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/oauth/token")
        {
            Content = new FormUrlEncodedContent(form),
        };
        request.Headers.Authorization = authorization;
        return await Client.SendAsync(request);
    }

    /// <summary>The user's own web session, as the web app holds it.</summary>
    public async Task<string> WebTokenAsync(User user)
    {
        var response = await Client.PostAsJsonAsync("/api/auth/login", new LoginRequest(user.Email, Password));
        return (await ReadAsync(response, HttpStatusCode.OK)).GetProperty("accessToken").GetString()!;
    }

    public async Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, string? bearer, object? body = null)
    {
        using var request = new HttpRequestMessage(method, path);
        if (bearer is not null)
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        if (body is not null)
            request.Content = JsonContent.Create(body);
        return await Client.SendAsync(request);
    }

    public static async Task<JsonElement> ReadAsync(HttpResponseMessage response, HttpStatusCode expected)
    {
        var body = await response.Content.ReadAsStringAsync();
        Assert.True(response.StatusCode == expected, $"{response.StatusCode}: {body}");
        return JsonDocument.Parse(body).RootElement.Clone();
    }

    public static async Task AssertErrorAsync(
        HttpResponseMessage response, string error, HttpStatusCode status = HttpStatusCode.BadRequest) =>
        Assert.Equal(error, (await ReadAsync(response, status)).GetProperty("error").GetString());
}
