using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text.Json.Serialization;
using Auth.Core.Entities;
using Auth.Core.Interfaces;
using Auth.Core.OAuth;
using Auth.Infrastructure.Data;
using Auth.Infrastructure.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using SharedKernel;

namespace Auth.Api.OAuth;

public static class OAuthTokenEndpoint
{
    private const int AccessTokenMinutes = 15;
    private const int RefreshTokenDays = 30;
    private const int ExchangeTokenSeconds = 60;

    public static async Task<IResult> HandleAsync(
        HttpContext context,
        AuthDbContext db,
        JwtTokenService jwt,
        JwtSigningKeys signingKeys,
        IOptions<JwtOptions> jwtOptions,
        OAuthServerSettings settings,
        McpClientSettings mcpClient,
        ITokenRevocationStore revocationStore,
        ILogger<Program> logger,
        CancellationToken cancellationToken)
    {
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers.Pragma = "no-cache";

        if (!settings.IsConfigured)
            return Results.Problem(
                "OAuth is not configured on this deployment.",
                statusCode: StatusCodes.Status503ServiceUnavailable);

        if (!context.Request.HasFormContentType)
            return Error(OAuthErrorCodes.InvalidRequest, "A form-encoded body is required.");

        var form = await context.Request.ReadFormAsync(cancellationToken);
        var fields = form.ToDictionary(
            pair => pair.Key, pair => (string?)pair.Value.ToString(), StringComparer.Ordinal);
        var request = OAuthTokenRequestParser.From(fields);

        var errors = OAuthTokenRequestValidator.Validate(request);
        if (errors.Count > 0)
            return Error(errors[0]);

        var credentials = OAuthClientAuthentication.Parse(
            context.Request.Headers.Authorization, request.ClientId);
        if (credentials is null)
            return ClientError(context);

        var client = await db.OAuthClients
            .FirstOrDefaultAsync(c => c.ClientId == credentials.ClientId, cancellationToken);
        if (client is null
            || !client.IsActive
            || !OAuthClientAuthentication.Verify(credentials, client.ClientSecretHash))
            return ClientError(context);

        if (!client.GrantTypeList.Contains(request.GrantType!, StringComparer.Ordinal))
            return Error(OAuthErrorCodes.UnauthorizedClient);

        return request.GrantType switch
        {
            OAuthTokenRequestValidator.AuthorizationCodeGrant =>
                await RedeemCodeAsync(request, client, db, jwt, logger, cancellationToken),
            OAuthTokenRequestValidator.RefreshTokenGrant =>
                await RotateRefreshAsync(request, client, db, jwt, logger, cancellationToken),
            OAuthServerMetadata.TokenExchangeGrant when client.ClientId == mcpClient.ClientId =>
                await ExchangeAsync(request, client, db, jwt, signingKeys, jwtOptions.Value, settings, revocationStore, logger, cancellationToken),
            OAuthServerMetadata.TokenExchangeGrant => Error(OAuthErrorCodes.UnauthorizedClient),
            _ => Error(OAuthErrorCodes.UnsupportedGrantType),
        };
    }

    private static async Task<IResult> RedeemCodeAsync(
        OAuthTokenRequest request,
        OAuthClient client,
        AuthDbContext db,
        JwtTokenService jwt,
        ILogger<Program> logger,
        CancellationToken cancellationToken)
    {
        var codeHash = OAuthTokenHasher.Hash(request.Code!);
        var code = await db.OAuthAuthorizationCodes
            .FirstOrDefaultAsync(c => c.CodeHash == codeHash, cancellationToken);

        if (code is null || !code.IsUsable)
            return Error(OAuthErrorCodes.InvalidGrant);

        if (!string.Equals(code.ClientId, client.ClientId, StringComparison.Ordinal)
            || !string.Equals(code.RedirectUri, request.RedirectUri, StringComparison.Ordinal))
            return Error(OAuthErrorCodes.InvalidGrant);

        if (!OAuthResource.Matches(request.Resource, code.Resource))
            return Error(OAuthErrorCodes.InvalidTarget);

        if (!OAuthPkce.Verifies(request.CodeVerifier, code.CodeChallenge))
            return Error(OAuthErrorCodes.InvalidGrant);

        var user = await db.Users.FirstOrDefaultAsync(u => u.Id == code.UserId, cancellationToken);
        if (user is null || !user.IsActive || !user.IsEmailVerified
            || !await HasActiveConsentAsync(db, user.Id, client.ClientId, cancellationToken))
            return Error(OAuthErrorCodes.InvalidGrant);

        var scopes = OAuthScopes.Parse(code.Scope);
        var ceiling = OAuthScopes.ForRole(user.Role);
        if (scopes.Count == 0 || scopes.Any(scope => !ceiling.Contains(scope)))
            return Error(OAuthErrorCodes.InvalidGrant);

        code.Consume();

        string? refreshToken = null;
        Guid? family = null;
        if (client.GrantTypeList.Contains(OAuthTokenRequestValidator.RefreshTokenGrant, StringComparer.Ordinal))
        {
            refreshToken = OAuthTokenHasher.NewSecret();
            var stored = new OAuthRefreshToken(
                user.Id,
                client.ClientId,
                OAuthTokenHasher.Hash(refreshToken),
                code.Scope,
                code.Resource,
                DateTime.UtcNow.AddDays(RefreshTokenDays));
            db.OAuthRefreshTokens.Add(stored);
            family = stored.TokenFamily;
        }

        db.OAuthAuditLogs.Add(new OAuthAuditLog(
            OAuthAuditEvents.TokenIssued, client.ClientId, user.Id, code.Scope, family));

        var accessToken = jwt.GenerateOAuthAccessToken(
            user.Id, user.Email, user.Role, code.Scope, client.ClientId, code.Resource,
            user.CompanyId, user.FullName, TimeSpan.FromMinutes(AccessTokenMinutes));

        try
        {
            await db.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateConcurrencyException)
        {
            return Error(OAuthErrorCodes.InvalidGrant);
        }

        logger.LogInformation(
            "AUDIT OAuthEvent=CodeRedeemed ClientId={ClientId} UserId={UserId}",
            client.ClientId, user.Id);

        return TokenResponse(accessToken, refreshToken, code.Scope, AccessTokenMinutes * 60);
    }

    private static async Task<IResult> RotateRefreshAsync(
        OAuthTokenRequest request,
        OAuthClient client,
        AuthDbContext db,
        JwtTokenService jwt,
        ILogger<Program> logger,
        CancellationToken cancellationToken)
    {
        var tokenHash = OAuthTokenHasher.Hash(request.RefreshToken!);
        var stored = await db.OAuthRefreshTokens
            .FirstOrDefaultAsync(t => t.TokenHash == tokenHash, cancellationToken);

        if (stored is null || !string.Equals(stored.ClientId, client.ClientId, StringComparison.Ordinal))
            return Error(OAuthErrorCodes.InvalidGrant);

        if (request.Resource is not null && !OAuthResource.Matches(request.Resource, stored.Resource))
            return Error(OAuthErrorCodes.InvalidTarget);

        if (stored.IsRevoked)
        {
            await RevokeFamilyAsync(db, stored, cancellationToken);
            logger.LogWarning(
                "AUDIT OAuthEvent=RefreshReuseDetected ClientId={ClientId} Family={Family}",
                client.ClientId, stored.TokenFamily);
            return Error(OAuthErrorCodes.InvalidGrant);
        }

        if (stored.IsExpired)
            return Error(OAuthErrorCodes.InvalidGrant);

        var user = await db.Users.FirstOrDefaultAsync(u => u.Id == stored.UserId, cancellationToken);
        if (user is null || !user.IsActive || !user.IsEmailVerified
            || !await HasActiveConsentAsync(db, user.Id, client.ClientId, cancellationToken))
            return Error(OAuthErrorCodes.InvalidGrant);

        var allowed = OAuthScopes.Parse(stored.Scope).Where(OAuthScopes.ForRole(user.Role).Contains).ToArray();
        if (allowed.Length == 0)
            return Error(OAuthErrorCodes.InvalidGrant);

        var scopeValue = NarrowScopes(request.Scope, allowed);
        if (scopeValue is null)
            return Error(OAuthErrorCodes.InvalidScope);

        stored.Revoke();

        var refreshToken = OAuthTokenHasher.NewSecret();
        db.OAuthRefreshTokens.Add(new OAuthRefreshToken(
            user.Id,
            client.ClientId,
            OAuthTokenHasher.Hash(refreshToken),
            stored.Scope,
            stored.Resource,
            DateTime.UtcNow.AddDays(RefreshTokenDays),
            stored.TokenFamily));
        db.OAuthAuditLogs.Add(new OAuthAuditLog(
            OAuthAuditEvents.TokenRefreshed, client.ClientId, user.Id, scopeValue, stored.TokenFamily));

        var accessToken = jwt.GenerateOAuthAccessToken(
            user.Id, user.Email, user.Role, scopeValue, client.ClientId, stored.Resource,
            user.CompanyId, user.FullName, TimeSpan.FromMinutes(AccessTokenMinutes));

        try
        {
            await db.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateConcurrencyException)
        {
            db.ChangeTracker.Clear();
            await RevokeFamilyAsync(db, stored, cancellationToken);
            logger.LogWarning(
                "AUDIT OAuthEvent=RefreshConcurrencyConflict ClientId={ClientId} Family={Family}",
                client.ClientId, stored.TokenFamily);
            return Error(OAuthErrorCodes.InvalidGrant);
        }

        return TokenResponse(accessToken, refreshToken, scopeValue, AccessTokenMinutes * 60);
    }

    private static async Task<IResult> ExchangeAsync(
        OAuthTokenRequest request,
        OAuthClient client,
        AuthDbContext db,
        JwtTokenService jwt,
        JwtSigningKeys signingKeys,
        JwtOptions jwtOptions,
        OAuthServerSettings settings,
        ITokenRevocationStore revocationStore,
        ILogger<Program> logger,
        CancellationToken cancellationToken)
    {
        if (request.RequestedTokenType is not null && request.RequestedTokenType != OAuthServerMetadata.AccessTokenType)
            return Error(OAuthErrorCodes.InvalidRequest);

        // The only target is the platform REST audience.
        if (request.Resource is not null || !string.Equals(request.Audience, jwtOptions.Audience, StringComparison.Ordinal))
            return Error(OAuthErrorCodes.InvalidTarget);

        var (subject, subjectExpiresAt) = ValidateSubjectToken(request.SubjectToken!, signingKeys, jwtOptions, settings);
        if (subject is null)
            return Error(OAuthErrorCodes.InvalidGrant);

        var role = subject.FindFirstValue(ClaimTypes.Role);
        var appClientId = subject.FindFirstValue("client_id");
        if (!Guid.TryParse(subject.FindFirstValue(ClaimTypes.NameIdentifier), out var userId)
            || string.IsNullOrWhiteSpace(role)
            || string.IsNullOrWhiteSpace(appClientId))
            return Error(OAuthErrorCodes.InvalidGrant);

        _ = long.TryParse(subject.FindFirstValue(JwtRegisteredClaimNames.Iat), out var issuedAt);
        if (await IsVoidedAsync(revocationStore, userId, issuedAt, logger, cancellationToken))
            return Error(OAuthErrorCodes.InvalidGrant);

        var user = await db.Users.FirstOrDefaultAsync(u => u.Id == userId, cancellationToken);
        if (user is null || !user.IsActive || !user.IsEmailVerified || user.Role != role
            || !await HasActiveConsentAsync(db, userId, appClientId, cancellationToken)
            || !await db.OAuthClients.AnyAsync(c => c.ClientId == appClientId && c.IsActive, cancellationToken))
            return Error(OAuthErrorCodes.InvalidGrant);

        var allowed = OAuthScopes.Parse(subject.FindFirstValue("scope"))
            .Where(OAuthScopes.ForRole(role).Contains)
            .ToArray();
        var scopeValue = allowed.Length == 0 ? null : NarrowScopes(request.Scope, allowed);
        if (scopeValue is null)
            return Error(OAuthErrorCodes.InvalidScope);

        var remaining = (int)(subjectExpiresAt - DateTime.UtcNow).TotalSeconds;
        var lifetimeSeconds = Math.Clamp(remaining, 1, ExchangeTokenSeconds);

        var accessToken = jwt.GenerateOAuthAccessToken(
            user.Id, user.Email, role, scopeValue, client.ClientId, jwtOptions.Audience,
            user.CompanyId, user.FullName, TimeSpan.FromSeconds(lifetimeSeconds));

        db.OAuthAuditLogs.Add(new OAuthAuditLog(OAuthAuditEvents.TokenExchanged, appClientId, userId, scopeValue));
        await db.SaveChangesAsync(cancellationToken);

        logger.LogInformation(
            "AUDIT OAuthEvent=TokenExchanged ClientId={ClientId} UserId={UserId}",
            appClientId, userId);

        return Results.Json(new
        {
            access_token = accessToken,
            issued_token_type = OAuthServerMetadata.AccessTokenType,
            token_type = "Bearer",
            expires_in = lifetimeSeconds,
            scope = scopeValue,
        });
    }

    private static (ClaimsPrincipal? Principal, DateTime ExpiresAt) ValidateSubjectToken(
        string token,
        JwtSigningKeys signingKeys,
        JwtOptions jwtOptions,
        OAuthServerSettings settings)
    {
        try
        {
            var principal = new JwtSecurityTokenHandler().ValidateToken(
                token,
                new TokenValidationParameters
                {
                    ValidateIssuer = true,
                    ValidIssuer = jwtOptions.Issuer,
                    ValidateAudience = true,
                    ValidAudience = settings.ResourceUrl,
                    ValidateLifetime = true,
                    ValidateIssuerSigningKey = true,
                    IssuerSigningKeys = signingKeys.VerificationKeys,
                    ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
                    ClockSkew = TimeSpan.Zero,
                },
                out var validated);
            return (principal, validated.ValidTo);
        }
        catch (Exception ex) when (ex is SecurityTokenException or ArgumentException)
        {
            return (null, default);
        }
    }

    /// <summary>
    /// True when a logout-all, password reset or deactivation happened since <paramref name="issuedAt"/>.
    /// A store outage fails open, as for access tokens.
    /// </summary>
    internal static async Task<bool> IsVoidedAsync(
        ITokenRevocationStore store,
        Guid userId,
        long issuedAt,
        ILogger logger,
        CancellationToken cancellationToken)
    {
        try
        {
            var revokedAfter = await store.GetRevokedAfterAsync(userId, cancellationToken);
            return revokedAfter is not null && issuedAt <= revokedAfter.Value.ToUnixTimeSeconds();
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "Token revocation check failed for user {UserId}", userId);
            return false;
        }
    }

    /// <summary>Null when the request names an unknown scope or none of the allowed ones.</summary>
    private static string? NarrowScopes(string? requestedScope, IReadOnlyList<string> allowed)
    {
        var requested = OAuthScopes.Parse(requestedScope);
        if (requested.Count == 0)
            return string.Join(' ', allowed);

        if (requested.Any(scope => !OAuthScopes.IsKnown(scope)))
            return null;

        var narrowed = allowed.Where(requested.Contains).ToArray();
        return narrowed.Length == 0 ? null : string.Join(' ', narrowed);
    }

    private static Task<bool> HasActiveConsentAsync(
        AuthDbContext db, Guid userId, string clientId, CancellationToken cancellationToken) =>
        db.OAuthConsents.AnyAsync(
            c => c.UserId == userId && c.ClientId == clientId && c.RevokedAt == null, cancellationToken);

    private static async Task RevokeFamilyAsync(
        AuthDbContext db, OAuthRefreshToken reused, CancellationToken cancellationToken)
    {
        var active = await db.OAuthRefreshTokens
            .Where(t => t.TokenFamily == reused.TokenFamily && !t.IsRevoked)
            .ToListAsync(cancellationToken);

        foreach (var token in active)
            token.Revoke();

        db.OAuthAuditLogs.Add(new OAuthAuditLog(
            OAuthAuditEvents.RefreshReuseDetected, reused.ClientId, reused.UserId, reused.Scope, reused.TokenFamily));
        await db.SaveChangesAsync(cancellationToken);
    }

    private static IResult TokenResponse(string accessToken, string? refreshToken, string scope, int expiresIn) =>
        Results.Json(new TokenEndpointResponse(accessToken, "Bearer", expiresIn, refreshToken, scope));

    private static IResult ClientError(HttpContext context)
    {
        if (context.Request.Headers.Authorization.Count > 0)
            context.Response.Headers.WWWAuthenticate = "Basic realm=\"oauth-token\"";

        return Error(OAuthErrorCodes.InvalidClient);
    }

    public static async Task<IResult> RevokeAsync(
        HttpContext context,
        AuthDbContext db,
        ILogger<Program> logger,
        CancellationToken cancellationToken)
    {
        context.Response.Headers.CacheControl = "no-store";

        if (!context.Request.HasFormContentType)
            return Error(OAuthErrorCodes.InvalidRequest, "A form-encoded body is required.");

        var form = await context.Request.ReadFormAsync(cancellationToken);
        var token = form["token"].ToString();
        var bodyClientId = form["client_id"].ToString();

        if (string.IsNullOrWhiteSpace(token))
            return Error(OAuthErrorCodes.InvalidRequest);

        var credentials = OAuthClientAuthentication.Parse(
            context.Request.Headers.Authorization, bodyClientId);
        if (credentials is null)
            return Error(OAuthErrorCodes.InvalidClient, "Client authentication is required.");

        var client = await db.OAuthClients.FirstOrDefaultAsync(
            candidate => candidate.ClientId == credentials.ClientId, cancellationToken);
        if (client is null
            || !client.IsActive
            || !OAuthClientAuthentication.Verify(credentials, client.ClientSecretHash))
            return Error(OAuthErrorCodes.InvalidClient, "Unknown client.");

        var tokenHash = OAuthTokenHasher.Hash(token);
        var stored = await db.OAuthRefreshTokens.FirstOrDefaultAsync(
            candidate => candidate.TokenHash == tokenHash && candidate.ClientId == client.ClientId,
            cancellationToken);

        if (stored is not null)
        {
            var family = stored.TokenFamily;
            var familyTokens = await db.OAuthRefreshTokens
                .Where(candidate => candidate.TokenFamily == family && !candidate.IsRevoked)
                .ToListAsync(cancellationToken);

            foreach (var familyToken in familyTokens)
                familyToken.Revoke();

            db.OAuthAuditLogs.Add(new OAuthAuditLog(
                OAuthAuditEvents.TokenRevoked, client.ClientId, stored.UserId, stored.Scope, family));
            await db.SaveChangesAsync(cancellationToken);
            logger.LogInformation(
                "AUDIT OAuthEvent=TokenRevoked ClientId={ClientId} Family={Family}",
                client.ClientId, family);
        }

        return Results.Ok();
    }

    private static IResult Error(string error) =>
        Results.Json(
            new { error },
            statusCode: error == OAuthErrorCodes.InvalidClient
                ? StatusCodes.Status401Unauthorized
                : StatusCodes.Status400BadRequest);

    private static IResult Error(string error, string description) =>
        Results.Json(
            new { error, error_description = description },
            statusCode: StatusCodes.Status400BadRequest);

    private sealed record TokenEndpointResponse(
        [property: JsonPropertyName("access_token")] string AccessToken,
        [property: JsonPropertyName("token_type")] string TokenType,
        [property: JsonPropertyName("expires_in")] int ExpiresIn,
        [property: JsonPropertyName("refresh_token"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? RefreshToken,
        [property: JsonPropertyName("scope")] string Scope);
}
