using System.Text.Json;
using System.Text.Json.Serialization;
using Auth.Api.OAuth;
using Auth.Api.RateLimiting;
using Auth.Core.Entities;
using Auth.Core.Interfaces;
using Auth.Core.OAuth;
using Auth.Infrastructure.Data;
using Auth.Infrastructure.Services;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Primitives;
using StackExchange.Redis;

namespace Auth.Api.Endpoints;

public static class OAuthEndpoints
{
    private const int AuthorizationCodeMinutes = 5;

    public static IEndpointRouteBuilder MapOAuthEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/.well-known/oauth-authorization-server", GetMetadata);

        app.MapGet("/oauth/authorize", Authorize)
            .WithTags("OAuth")
            .WithMetadata(IpRateLimitPolicy.OAuthAuthorize);

        // A password check, so it shares the login budget of /api/auth/login (SEC-06).
        app.MapPost("/oauth/authorize/login", Login)
            .WithTags("OAuth")
            .WithMetadata(IpRateLimitPolicy.Login);

        app.MapPost("/oauth/authorize/decision", Decision)
            .WithTags("OAuth")
            .WithMetadata(IpRateLimitPolicy.OAuthAuthorize);

        app.MapGet(OAuthPageAssets.BasePath + "/{name}", OAuthPageAssets.Get)
            .WithTags("OAuth");

        app.MapPost("/oauth/register", RegisterFromBody)
            .WithTags("OAuth")
            .WithMetadata(IpRateLimitPolicy.OAuthRegister);

        app.MapPost("/oauth/token", OAuthTokenEndpoint.HandleAsync)
            .WithTags("OAuth")
            .WithMetadata(IpRateLimitPolicy.OAuthToken);

        app.MapPost("/oauth/revoke", OAuthTokenEndpoint.RevokeAsync)
            .WithTags("OAuth")
            .WithMetadata(IpRateLimitPolicy.OAuthToken);

        return app;
    }

    private static IResult GetMetadata(OAuthServerSettings settings)
    {
        if (!settings.IsConfigured)
            return Results.Problem(
                "OAuth is not configured on this deployment.",
                statusCode: StatusCodes.Status503ServiceUnavailable);

        return Results.Json(OAuthServerMetadata.Create(settings.IssuerUrl!));
    }

    private static async Task<IResult> Authorize(
        HttpContext context,
        AuthDbContext db,
        OAuthServerSettings settings,
        OAuthPages pages,
        CancellationToken cancellationToken)
    {
        if (!settings.IsConfigured)
            return pages.Error(OAuthErrorView.NotConfigured);

        var request = ReadAuthorizationRequest(context.Request.Query);
        var client = await FindClientAsync(db, request.ClientId, cancellationToken);
        if (client is null)
            return pages.Error(OAuthErrorView.UnknownClient);

        var validation = OAuthAuthorizationRequestValidator.ValidateRequest(
            request, client.ToPolicy(), settings.ResourceUrl!);

        if (validation.RedirectUri is null)
            return pages.Error(OAuthErrorView.RedirectMismatch);

        if (!validation.IsValid)
            return RedirectError(validation.RedirectUri, validation.State, validation.Errors[0]);

        return new OAuthPageResult(pages.Login(request, client.ClientName));
    }

    private static async Task<IResult> Login(
        HttpContext context,
        AuthDbContext db,
        IPasswordHasher hasher,
        OAuthServerSettings settings,
        OAuthConsentTokenService consentTokens,
        OAuthPages pages,
        ILogger<Program> logger,
        CancellationToken cancellationToken)
    {
        if (!settings.IsConfigured)
            return pages.Error(OAuthErrorView.NotConfigured);
        if (!context.Request.HasFormContentType)
            return pages.Error(OAuthErrorView.InvalidRequest);

        var form = await context.Request.ReadFormAsync(cancellationToken);
        var request = ReadAuthorizationRequest(form);
        var client = await FindClientAsync(db, request.ClientId, cancellationToken);
        if (client is null)
            return pages.Error(OAuthErrorView.UnknownClient);

        var structural = OAuthAuthorizationRequestValidator.ValidateRequest(
            request, client.ToPolicy(), settings.ResourceUrl!);
        if (structural.RedirectUri is null)
            return pages.Error(OAuthErrorView.RedirectMismatch);

        var email = form["email"].ToString().Trim().ToLowerInvariant();
        var password = form["password"].ToString();
        var user = await db.Users.FirstOrDefaultAsync(u => u.Email == email, cancellationToken);
        var passwordMatches = hasher.Verify(password, user?.PasswordHash ?? hasher.DummyHash);

        if (user is null || !passwordMatches || !user.IsEmailVerified || !user.IsActive)
        {
            logger.LogWarning(
                "AUDIT OAuthEvent=LoginFailed ClientId={ClientId}",
                client.ClientId);
            return new OAuthPageResult(pages.Login(
                request, client.ClientName, "Kiểm tra lại thông tin đăng nhập hoặc xác minh email của bạn.", email));
        }

        var granted = OAuthAuthorizationRequestValidator.Validate(
            request, client.ToPolicy(), settings.ResourceUrl!, user.Role);

        if (!granted.IsValid)
            return RedirectError(granted.RedirectUri!, granted.State, granted.Errors[0]);

        var consentToken = consentTokens.Create(new OAuthConsentPayload(
            user.Id,
            client.ClientId,
            granted.RedirectUri!,
            granted.Scopes,
            granted.State,
            granted.CodeChallenge!,
            settings.ResourceUrl!,
            DateTimeOffset.UtcNow.ToUnixTimeSeconds()));

        return new OAuthPageResult(pages.Consent(new OAuthConsentView(
            client.ClientName,
            granted.Scopes,
            consentToken,
            user.FullName,
            user.Email,
            granted.RedirectUri!,
            AppendQuery("/oauth/authorize", new Dictionary<string, string?>
            {
                ["response_type"] = request.ResponseType,
                ["client_id"] = request.ClientId,
                ["redirect_uri"] = request.RedirectUri,
                ["scope"] = request.Scope,
                ["state"] = request.State,
                ["code_challenge"] = request.CodeChallenge,
                ["code_challenge_method"] = request.CodeChallengeMethod,
                ["resource"] = request.Resource,
            }))));
    }

    private static async Task<IResult> Decision(
        HttpContext context,
        AuthDbContext db,
        OAuthConsentTokenService consentTokens,
        ITokenRevocationStore revocationStore,
        IConsentJtiStore consentJtis,
        OAuthPages pages,
        ILogger<Program> logger,
        CancellationToken cancellationToken)
    {
        if (!context.Request.HasFormContentType)
            return pages.Error(OAuthErrorView.InvalidRequest);

        var form = await context.Request.ReadFormAsync(cancellationToken);
        var validated = consentTokens.ValidateWithId(form["consent_token"]);

        if (validated is null)
            return pages.Error(OAuthErrorView.Expired);

        var (payload, jti) = validated.Value;
        // Consume jti on first submission (allow or deny) so consent_token cannot be replayed within its 5m lifetime.
        bool firstUse;
        try
        {
            firstUse = await consentJtis.TryConsumeAsync(jti, TimeSpan.FromMinutes(6), cancellationToken);
        }
        // RedisTimeoutException derives from TimeoutException, not from RedisException.
        catch (Exception ex) when (ex is RedisException or RedisTimeoutException)
        {
            // Fail closed: without the single-use check the token could be replayed.
            logger.LogError(ex, "Consent token check failed ClientId={ClientId} UserId={UserId}", payload.ClientId, payload.UserId);
            return pages.Error(OAuthErrorView.Unavailable);
        }

        if (!firstUse)
        {
            logger.LogWarning("AUDIT OAuthEvent=ConsentTokenReplay ClientId={ClientId} UserId={UserId}", payload.ClientId, payload.UserId);
            return pages.Error(OAuthErrorView.Expired);
        }

        if (!string.Equals(form["decision"], "allow", StringComparison.Ordinal))
        {
            db.OAuthAuditLogs.Add(new OAuthAuditLog(
                OAuthAuditEvents.ConsentDenied, payload.ClientId, payload.UserId, string.Join(' ', payload.Scopes)));
            await db.SaveChangesAsync(cancellationToken);
            return RedirectError(payload.RedirectUri, payload.State, OAuthErrorCodes.AccessDenied);
        }

        var user = await db.Users.FirstOrDefaultAsync(u => u.Id == payload.UserId, cancellationToken);
        if (user is null || !user.IsActive || !user.IsEmailVerified
            || await FindClientAsync(db, payload.ClientId, cancellationToken) is null)
            return RedirectError(payload.RedirectUri, payload.State, OAuthErrorCodes.AccessDenied);

        // A password reset or logout-all after the login step voids it.
        if (await OAuthTokenEndpoint.IsVoidedAsync(revocationStore, user.Id, payload.IssuedAt, logger, cancellationToken))
            return RedirectError(payload.RedirectUri, payload.State, OAuthErrorCodes.AccessDenied);

        var ceiling = OAuthScopes.ForRole(user.Role);
        if (payload.Scopes.Count == 0 || payload.Scopes.Any(scope => !ceiling.Contains(scope)))
            return RedirectError(payload.RedirectUri, payload.State, OAuthErrorCodes.AccessDenied);

        string code;
        try
        {
            code = await GrantAsync(db, payload, cancellationToken);
        }
        catch (DbUpdateException ex) when (PersistenceErrors.IsUniqueViolation(ex))
        {
            // A concurrent approval inserted the consent row first; this one updates it.
            db.ChangeTracker.Clear();
            code = await GrantAsync(db, payload, cancellationToken);
        }

        logger.LogInformation(
            "AUDIT OAuthEvent=ConsentGranted ClientId={ClientId} UserId={UserId}",
            payload.ClientId, user.Id);

        return Results.Redirect(AppendQuery(payload.RedirectUri, new Dictionary<string, string?>
        {
            ["code"] = code,
            ["state"] = payload.State,
        }));
    }

    private static async Task<string> GrantAsync(
        AuthDbContext db, OAuthConsentPayload payload, CancellationToken cancellationToken)
    {
        var scopeValue = string.Join(' ', payload.Scopes);
        var consent = await db.OAuthConsents.FirstOrDefaultAsync(
            c => c.UserId == payload.UserId && c.ClientId == payload.ClientId, cancellationToken);
        if (consent is null)
        {
            db.OAuthConsents.Add(new OAuthConsent(payload.UserId, payload.ClientId, scopeValue));
        }
        else
        {
            // Nothing issued before a revocation may come back to life with the new approval.
            if (!consent.IsActive)
                await OAuthGrantRevocation.RevokeAsync(db, payload.UserId, payload.ClientId, cancellationToken);
            consent.Grant(payload.Scopes);
        }

        var code = OAuthTokenHasher.NewSecret();
        db.OAuthAuthorizationCodes.Add(new OAuthAuthorizationCode(
            payload.UserId,
            payload.ClientId,
            OAuthTokenHasher.Hash(code),
            payload.RedirectUri,
            scopeValue,
            payload.Resource,
            payload.CodeChallenge,
            DateTime.UtcNow.AddMinutes(AuthorizationCodeMinutes)));
        db.OAuthAuditLogs.Add(new OAuthAuditLog(
            OAuthAuditEvents.ConsentGranted, payload.ClientId, payload.UserId, scopeValue));

        await db.SaveChangesAsync(cancellationToken);
        return code;
    }

    private static async Task<IResult> RegisterFromBody(
        HttpContext context,
        AuthDbContext db,
        ILogger<Program> logger,
        CancellationToken cancellationToken)
    {
        OAuthClientRegistrationRequest? request;
        try
        {
            request = await context.Request.ReadFromJsonAsync<OAuthClientRegistrationRequest>(cancellationToken);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            return RegistrationError(
                OAuthErrorCodes.InvalidClientMetadata, "The body must be a JSON object of RFC 7591 client metadata.");
        }

        context.Response.Headers.CacheControl = "no-store";
        return await Register(request, db, logger, cancellationToken);
    }

    internal static async Task<IResult> Register(
        OAuthClientRegistrationRequest? request,
        AuthDbContext db,
        ILogger<Program> logger,
        CancellationToken cancellationToken)
    {
        if (!OAuthClientRegistrationValidator.TryValidate(request, out var registration, out var errors))
            return RegistrationError(
                errors.Any(error => error.StartsWith("redirect_uri", StringComparison.Ordinal))
                    ? OAuthErrorCodes.InvalidRedirectUri
                    : OAuthErrorCodes.InvalidClientMetadata,
                string.Join(" ", errors));

        var clientId = Guid.NewGuid().ToString("N");
        string? clientSecret = null;
        string? secretHash = null;

        if (registration.TokenEndpointAuthMethod == OAuthClientRegistrationValidator.ConfidentialClientAuthMethod)
        {
            clientSecret = OAuthTokenHasher.NewSecret();
            secretHash = OAuthTokenHasher.Hash(clientSecret);
        }

        var client = new OAuthClient(
            clientId,
            registration.ClientName,
            registration.RedirectUris,
            registration.GrantTypes,
            registration.Scopes,
            secretHash);

        var scope = string.Join(' ', registration.Scopes);
        db.OAuthClients.Add(client);
        db.OAuthAuditLogs.Add(new OAuthAuditLog(OAuthAuditEvents.ClientRegistered, clientId, scope: scope));
        await db.SaveChangesAsync(cancellationToken);

        logger.LogInformation("Registered OAuth client {ClientId}", clientId);

        return Results.Json(
            new ClientRegistrationResponse(
                clientId,
                clientSecret,
                clientSecret is null ? null : 0,
                DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                registration.ClientName,
                registration.RedirectUris,
                registration.GrantTypes,
                ["code"],
                registration.TokenEndpointAuthMethod,
                scope),
            statusCode: StatusCodes.Status201Created);
    }

    private static IResult RegistrationError(string error, string description) =>
        Results.Json(
            new { error, error_description = description },
            statusCode: StatusCodes.Status400BadRequest);

    private static OAuthAuthorizationRequest ReadAuthorizationRequest(
        IEnumerable<KeyValuePair<string, StringValues>> values)
    {
        var fields = values.ToDictionary(
            pair => pair.Key, pair => pair.Value.ToString(), StringComparer.Ordinal);

        string? Value(string key) =>
            fields.TryGetValue(key, out var value) && !string.IsNullOrWhiteSpace(value) ? value : null;

        return new OAuthAuthorizationRequest(
            Value("response_type"),
            Value("client_id"),
            Value("redirect_uri"),
            Value("scope"),
            Value("state"),
            Value("code_challenge"),
            Value("code_challenge_method"),
            Value("resource"));
    }

    private static async Task<OAuthClient?> FindClientAsync(
        AuthDbContext db, string? clientId, CancellationToken cancellationToken) =>
        string.IsNullOrWhiteSpace(clientId)
            ? null
            : await db.OAuthClients.FirstOrDefaultAsync(
                client => client.ClientId == clientId && client.IsActive, cancellationToken);

    private static IResult RedirectError(string redirectUri, string? state, string error) =>
        Results.Redirect(AppendQuery(redirectUri, new Dictionary<string, string?>
        {
            ["error"] = error,
            ["state"] = state,
        }));

    private static string AppendQuery(string uri, IReadOnlyDictionary<string, string?> values)
    {
        var query = string.Join('&', values
            .Where(pair => !string.IsNullOrEmpty(pair.Value))
            .Select(pair => $"{Uri.EscapeDataString(pair.Key)}={Uri.EscapeDataString(pair.Value!)}"));

        if (query.Length == 0)
            return uri;

        var separator = uri.Contains('?') ? '&' : '?';
        return $"{uri}{separator}{query}";
    }

    private sealed record ClientRegistrationResponse(
        [property: JsonPropertyName("client_id")] string ClientId,
        [property: JsonPropertyName("client_secret"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? ClientSecret,
        [property: JsonPropertyName("client_secret_expires_at"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] long? ClientSecretExpiresAt,
        [property: JsonPropertyName("client_id_issued_at")] long ClientIdIssuedAt,
        [property: JsonPropertyName("client_name")] string ClientName,
        [property: JsonPropertyName("redirect_uris")] IReadOnlyList<string> RedirectUris,
        [property: JsonPropertyName("grant_types")] IReadOnlyList<string> GrantTypes,
        [property: JsonPropertyName("response_types")] IReadOnlyList<string> ResponseTypes,
        [property: JsonPropertyName("token_endpoint_auth_method")] string TokenEndpointAuthMethod,
        [property: JsonPropertyName("scope")] string Scope);
}
