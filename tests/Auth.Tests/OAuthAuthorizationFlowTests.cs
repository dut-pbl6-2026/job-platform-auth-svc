using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Auth.Core.Entities;
using Auth.Core.Interfaces;
using Auth.Infrastructure.Data;
using Auth.Tests.Fixtures;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using StackExchange.Redis;
using Xunit;

namespace Auth.Tests;

/// <summary>
/// PostgreSQL-backed end-to-end OAuth 2.1 flow (SRS Part 11, MCP-AUTH-02..06):
/// dynamic registration, authorize + login + consent, code redemption with PKCE,
/// refresh rotation and reuse detection.
/// </summary>
public class OAuthAuthorizationFlowTests : IClassFixture<RecordingAuthFactory>
{
    private const string Resource = "https://mcp.test/mcp";
    private const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private const string Password = "Passw0rd!123";
    private const string Callback = "https://agent.example.test/callback";

    private readonly RecordingAuthFactory _factory;
    private readonly HttpClient _client;

    public OAuthAuthorizationFlowTests(RecordingAuthFactory factory)
    {
        _factory = factory;
        _client = factory.CreateClient(
            new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
    }

    [Fact]
    public async Task Authorize_consent_token_and_refresh_rotation()
    {
        await _factory.ResetAsync();
        var email = await SeedUserAsync();
        var clientId = await RegisterClientAsync();
        var parameters = AuthorizeParams(clientId);

        var authorize = await _client.GetAsync(
            "/oauth/authorize?" + string.Join('&', parameters.Select(
                pair => $"{pair.Key}={Uri.EscapeDataString(pair.Value)}")));
        Assert.Equal(HttpStatusCode.OK, authorize.StatusCode);
        Assert.Contains("Đăng nhập", await authorize.Content.ReadAsStringAsync());

        var loginForm = new Dictionary<string, string>(parameters)
        {
            ["email"] = email,
            ["password"] = Password,
        };
        var login = await _client.PostAsync("/oauth/authorize/login", new FormUrlEncodedContent(loginForm));
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        var consentHtml = await login.Content.ReadAsStringAsync();
        var tokenMatch = Regex.Match(consentHtml, "name=\"consent_token\" value=\"([^\"]+)\"");
        Assert.True(tokenMatch.Success, consentHtml);

        var deny = await _client.PostAsync(
            "/oauth/authorize/decision",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["consent_token"] = tokenMatch.Groups[1].Value,
                ["decision"] = "deny",
            }));
        Assert.Equal(HttpStatusCode.Found, deny.StatusCode);
        Assert.Contains("error=access_denied", deny.Headers.Location!.ToString());

        // Single-use enforcement: replaying a consumed consent_token must be rejected.
        var replay = await _client.PostAsync(
            "/oauth/authorize/decision",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["consent_token"] = tokenMatch.Groups[1].Value,
                ["decision"] = "allow",
            }));
        Assert.Equal(HttpStatusCode.BadRequest, replay.StatusCode);

        // Obtain a fresh consent_token after deny and approve it.
        var loginAgain = await _client.PostAsync("/oauth/authorize/login", new FormUrlEncodedContent(loginForm));
        Assert.Equal(HttpStatusCode.OK, loginAgain.StatusCode);
        var freshConsentHtml = await loginAgain.Content.ReadAsStringAsync();
        var freshTokenMatch = Regex.Match(freshConsentHtml, "name=\"consent_token\" value=\"([^\"]+)\"");
        Assert.True(freshTokenMatch.Success, freshConsentHtml);

        var decision = await _client.PostAsync(
            "/oauth/authorize/decision",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["consent_token"] = freshTokenMatch.Groups[1].Value,
                ["decision"] = "allow",
            }));
        Assert.Equal(HttpStatusCode.Found, decision.StatusCode);

        var location = decision.Headers.Location!.ToString();
        Assert.Contains("state=state-123", location);
        var codeMatch = Regex.Match(location, "[?&]code=([^&]+)");
        Assert.True(codeMatch.Success, location);
        var code = Uri.UnescapeDataString(codeMatch.Groups[1].Value);

        var wrongVerifier = await _client.PostAsync(
            "/oauth/token",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "authorization_code",
                ["code"] = code,
                ["redirect_uri"] = Callback,
                ["client_id"] = clientId,
                ["code_verifier"] = new string('a', 43),
                ["resource"] = Resource,
            }));
        Assert.Equal(HttpStatusCode.BadRequest, wrongVerifier.StatusCode);

        var token = await ExchangeAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = Callback,
            ["client_id"] = clientId,
            ["code_verifier"] = Verifier,
            ["resource"] = Resource,
        });
        var access = token.GetProperty("access_token").GetString()!;
        var refresh = token.GetProperty("refresh_token").GetString()!;

        var jwt = new JwtSecurityTokenHandler().ReadJwtToken(access);
        Assert.Equal(Resource, jwt.Audiences.Single());
        Assert.Contains(jwt.Claims, claim => claim.Type == "scope" && claim.Value == "profile:read");
        Assert.Contains(jwt.Claims, claim => claim.Value == email);

        var rotated = await ExchangeAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = refresh,
            ["client_id"] = clientId,
        });
        var rotatedRefresh = rotated.GetProperty("refresh_token").GetString()!;
        Assert.NotEqual(refresh, rotatedRefresh);

        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AuthDbContext>();
            var stored = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.SingleAsync(
                db.OAuthRefreshTokens,
                token => token.TokenHash == Auth.Core.OAuth.OAuthTokenHasher.Hash(refresh));
            Assert.True(stored.IsRevoked);
        }

        var reuse = await _client.PostAsync(
            "/oauth/token",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "refresh_token",
                ["refresh_token"] = refresh,
                ["client_id"] = clientId,
            }));
        Assert.Equal(HttpStatusCode.BadRequest, reuse.StatusCode);

    }

    [Fact]
    public async Task Revoke_endpoint_invalidates_a_fresh_refresh_token()
    {
        await _factory.ResetAsync();
        var email = await SeedUserAsync();
        var clientId = await RegisterClientAsync();

        var fresh = Auth.Core.OAuth.OAuthTokenHasher.NewSecret();
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AuthDbContext>();
            var user = db.Users.First(candidate => candidate.Email == email);
            db.OAuthConsents.Add(new OAuthConsent(user.Id, clientId, "profile:read"));
            db.OAuthRefreshTokens.Add(new Auth.Core.Entities.OAuthRefreshToken(
                user.Id,
                clientId,
                Auth.Core.OAuth.OAuthTokenHasher.Hash(fresh),
                "profile:read",
                Resource,
                DateTime.UtcNow.AddDays(1)));
            await db.SaveChangesAsync();
        }

        var revoke = await _client.PostAsync(
            "/oauth/revoke",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["token"] = fresh,
                ["client_id"] = clientId,
            }));
        Assert.Equal(HttpStatusCode.OK, revoke.StatusCode);

        var afterRevoke = await _client.PostAsync(
            "/oauth/token",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "refresh_token",
                ["refresh_token"] = fresh,
                ["client_id"] = clientId,
            }));
        Assert.Equal(HttpStatusCode.BadRequest, afterRevoke.StatusCode);
    }

    [Fact]
    public async Task Parallel_submits_of_one_consent_token_issue_one_code()
    {
        await _factory.ResetAsync();
        var token = await ConsentTokenAsync(_client);

        var responses = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => AllowAsync(_client, token)));

        Assert.Single(responses, r => r.StatusCode == HttpStatusCode.Found);
        Assert.Equal(7, responses.Count(r => r.StatusCode == HttpStatusCode.BadRequest));
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthDbContext>();
        Assert.Equal(1, db.OAuthAuthorizationCodes.Count());
    }

    [Fact]
    public async Task Decision_is_refused_when_the_single_use_store_is_down()
    {
        await _factory.ResetAsync();
        using var factory = _factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(
            services => services.AddSingleton<IConsentJtiStore, UnreachableJtiStore>()));
        var client = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var token = await ConsentTokenAsync(client);

        var response = await AllowAsync(client, token);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal("text/html", response.Content.Headers.ContentType?.MediaType);
        Assert.Null(response.Headers.Location);
    }

    private sealed class UnreachableJtiStore : IConsentJtiStore
    {
        public Task<bool> TryConsumeAsync(string jti, TimeSpan ttl, CancellationToken ct = default) =>
            throw new RedisConnectionException(ConnectionFailureType.UnableToConnect, "Simulated Redis outage");
    }

    private async Task<string> ConsentTokenAsync(HttpClient client)
    {
        var email = await SeedUserAsync();
        var form = new Dictionary<string, string>(AuthorizeParams(await RegisterClientAsync()))
        {
            ["email"] = email,
            ["password"] = Password,
        };
        var login = await client.PostAsync("/oauth/authorize/login", new FormUrlEncodedContent(form));
        var html = await login.Content.ReadAsStringAsync();
        var match = Regex.Match(html, "name=\"consent_token\" value=\"([^\"]+)\"");
        Assert.True(match.Success, html);
        return match.Groups[1].Value;
    }

    private static Task<HttpResponseMessage> AllowAsync(HttpClient client, string consentToken) =>
        client.PostAsync(
            "/oauth/authorize/decision",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["consent_token"] = consentToken,
                ["decision"] = "allow",
            }));

    private async Task<string> SeedUserAsync()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthDbContext>();
        var hasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher>();
        var email = $"oauth-{Guid.NewGuid():N}@example.test";

        var user = new User(email, hasher.Hash(Password), "OAuth User");
        user.VerifyEmail();
        db.Users.Add(user);
        await db.SaveChangesAsync();

        return email;
    }

    private async Task<string> RegisterClientAsync()
    {
        var response = await _client.PostAsJsonAsync("/oauth/register", new
        {
            client_name = "E2E Agent",
            redirect_uris = new[] { Callback },
            scope = "profile:read",
        });
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);

        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        return body.RootElement.GetProperty("client_id").GetString()!;
    }

    private static Dictionary<string, string> AuthorizeParams(string clientId) => new()
    {
        ["response_type"] = "code",
        ["client_id"] = clientId,
        ["redirect_uri"] = Callback,
        ["scope"] = "profile:read",
        ["state"] = "state-123",
        ["code_challenge"] = Challenge(),
        ["code_challenge_method"] = "S256",
        ["resource"] = Resource,
    };

    private static string Challenge()
    {
        var hash = SHA256.HashData(Encoding.ASCII.GetBytes(Verifier));
        return Convert.ToBase64String(hash).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    private async Task<JsonElement> ExchangeAsync(Dictionary<string, string> form)
    {
        var response = await _client.PostAsync("/oauth/token", new FormUrlEncodedContent(form));
        var body = await response.Content.ReadAsStringAsync();
        Assert.True(response.StatusCode == HttpStatusCode.OK, body);
        return JsonDocument.Parse(body).RootElement.Clone();
    }
}
