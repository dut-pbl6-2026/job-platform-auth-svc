using System.Security.Claims;
using Auth.Core.Entities;
using Auth.Core.OAuth;
using Auth.Infrastructure.Data;
using Auth.Infrastructure.Services;
using Microsoft.EntityFrameworkCore;

namespace Auth.Api.Endpoints;

/// <summary>The signed-in user's connected apps: the OAuth clients they have approved.</summary>
public static class ConnectedAppEndpoints
{
    public const string FirstPartyPolicy = "FirstPartyOnly";

    public static IEndpointRouteBuilder MapConnectedAppEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/auth/oauth/consents")
            .WithTags("Connected apps")
            .RequireAuthorization(FirstPartyPolicy);

        group.MapGet("/", ListAsync)
            .WithName("ListConnectedApps")
            .Produces<ConnectedAppsResponse>(200)
            .Produces(401)
            .Produces(403);

        group.MapDelete("/{clientId}", RevokeAsync)
            .WithName("RevokeConnectedApp")
            .Produces(204)
            .Produces(401)
            .Produces(403)
            .ProducesProblem(404);

        return app;
    }

    private static async Task<IResult> ListAsync(
        ClaimsPrincipal principal, AuthDbContext db, CancellationToken ct)
    {
        if (!TryGetUserId(principal, out var userId))
            return Results.Unauthorized();

        var rows = await (
                from consent in db.OAuthConsents.AsNoTracking()
                join client in db.OAuthClients.AsNoTracking() on consent.ClientId equals client.ClientId
                where consent.UserId == userId && consent.RevokedAt == null
                orderby consent.GrantedAt descending
                select new { consent.ClientId, client.ClientName, consent.Scopes, consent.GrantedAt })
            .ToListAsync(ct);

        return Results.Ok(new ConnectedAppsResponse(rows
            .Select(row => new ConnectedApp(row.ClientId, row.ClientName, OAuthScopes.Parse(row.Scopes), row.GrantedAt))
            .ToList()));
    }

    private static async Task<IResult> RevokeAsync(
        string clientId,
        ClaimsPrincipal principal,
        AuthDbContext db,
        ILogger<Program> logger,
        CancellationToken ct)
    {
        if (!TryGetUserId(principal, out var userId))
            return Results.Unauthorized();

        bool revoked;
        try
        {
            revoked = await TryRevokeAsync(db, userId, clientId, ct);
        }
        catch (DbUpdateConcurrencyException)
        {
            // The app rotated or redeemed at the same moment; the retry sees its new rows.
            db.ChangeTracker.Clear();
            revoked = await TryRevokeAsync(db, userId, clientId, ct);
        }

        if (!revoked)
            return Results.Problem(statusCode: StatusCodes.Status404NotFound, detail: "Connected app not found");

        logger.LogInformation("AUDIT OAuthEvent=ConsentRevoked ClientId={ClientId} UserId={UserId}", clientId, userId);
        return Results.NoContent();
    }

    private static async Task<bool> TryRevokeAsync(AuthDbContext db, Guid userId, string clientId, CancellationToken ct)
    {
        var consent = await db.OAuthConsents.FirstOrDefaultAsync(
            c => c.UserId == userId && c.ClientId == clientId && c.RevokedAt == null, ct);
        if (consent is null)
            return false;

        consent.Revoke();
        await OAuthGrantRevocation.RevokeAsync(db, userId, clientId, ct);
        db.OAuthAuditLogs.Add(new OAuthAuditLog(OAuthAuditEvents.ConsentRevoked, clientId, userId, consent.Scopes));
        await db.SaveChangesAsync(ct);
        return true;
    }

    private static bool TryGetUserId(ClaimsPrincipal principal, out Guid userId) =>
        Guid.TryParse(
            principal.FindFirstValue(ClaimTypes.NameIdentifier) ?? principal.FindFirstValue("sub"), out userId);
}

public sealed record ConnectedAppsResponse(IReadOnlyList<ConnectedApp> Items);

public sealed record ConnectedApp(string ClientId, string ClientName, IReadOnlyList<string> Scopes, DateTime GrantedAt);
