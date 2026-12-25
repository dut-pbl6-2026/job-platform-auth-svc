using Auth.Core.Entities;
using Auth.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace Auth.Infrastructure.Services;

/// <summary>
/// Ends what a user's OAuth grants can still do: live refresh tokens are revoked and unredeemed authorization
/// codes are consumed. Changes are tracked only; the caller saves them with its own change.
/// </summary>
public static class OAuthGrantRevocation
{
    public static async Task<int> RevokeAsync(
        AuthDbContext db, Guid userId, string? clientId = null, CancellationToken ct = default)
    {
        var tokens = await db.OAuthRefreshTokens
            .Where(t => t.UserId == userId && !t.IsRevoked && (clientId == null || t.ClientId == clientId))
            .ToListAsync(ct);
        foreach (var token in tokens)
            token.Revoke();

        foreach (var family in tokens.DistinctBy(t => t.TokenFamily))
            db.OAuthAuditLogs.Add(new OAuthAuditLog(
                OAuthAuditEvents.TokenRevoked, family.ClientId, userId, family.Scope, family.TokenFamily));

        var codes = await db.OAuthAuthorizationCodes
            .Where(c => c.UserId == userId && c.ConsumedAt == null && (clientId == null || c.ClientId == clientId))
            .ToListAsync(ct);
        foreach (var code in codes)
            code.Consume();

        return tokens.Count;
    }
}
