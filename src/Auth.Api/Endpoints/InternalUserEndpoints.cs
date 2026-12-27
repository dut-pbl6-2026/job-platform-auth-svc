using Auth.Api.Security;
using Auth.Core.Contracts;
using Auth.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace Auth.Api.Endpoints;

/// <summary>
/// Service-to-service lookups. Not routed through the gateway (gateway only forwards
/// <c>/api/auth/*</c> and <c>/api/admin/*</c>); callers must present the internal service token.
/// </summary>
public static class InternalUserEndpoints
{
    public static IEndpointRouteBuilder MapInternalUserEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/api/internal/users/{id:guid}/email", async (
            Guid id,
            HttpContext ctx,
            AuthDbContext db,
            IConfiguration config,
            ILoggerFactory loggerFactory,
            CancellationToken ct) =>
        {
            // Token is checked before the lookup, so unauthenticated callers learn nothing about ids.
            var denied = InternalServiceAuth.Authorize(
                ctx, config, InternalServiceAuth.NotifCallerTokenKey, loggerFactory.CreateLogger("InternalUserEndpoints"));
            if (denied is not null)
                return denied;

            var user = await db.Users.AsNoTracking()
                .Where(u => u.Id == id)
                .Select(u => new InternalUserEmailResponse(u.Id, u.Email))
                .FirstOrDefaultAsync(ct);

            return user is null ? Results.NotFound() : Results.Ok(user);
        })
        .WithTags("Internal")
        .WithName("InternalGetUserEmail")
        .ExcludeFromDescription();

        // Called by job-svc only, when an admin or support approves a join request (AUTH-01-12, AUTH-01-14).
        // Idempotent for the same Company; a different Company is refused.
        app.MapPost("/api/internal/users/{id:guid}/link-company", async (
            Guid id,
            LinkCompanyRequest body,
            HttpContext ctx,
            AuthDbContext db,
            IConfiguration config,
            ILoggerFactory loggerFactory,
            CancellationToken ct) =>
        {
            var logger = loggerFactory.CreateLogger("InternalUserEndpoints");
            var denied = InternalServiceAuth.Authorize(ctx, config, InternalServiceAuth.JobCallerTokenKey, logger);
            if (denied is not null)
                return denied;

            if (body.CompanyId == Guid.Empty)
                return Results.ValidationProblem(new Dictionary<string, string[]> { ["CompanyId"] = ["CompanyId is required"] });

            // One conditional update: it applies only while the account has no Company and is not a platform Admin,
            // so two approvals cannot both win and an Admin cannot be demoted to Recruiter.
            var linked = await db.Users
                .Where(u => u.Id == id && u.CompanyId == null && u.Role != "Admin")
                .ExecuteUpdateAsync(s => s
                    .SetProperty(u => u.CompanyId, body.CompanyId)
                    .SetProperty(u => u.Role, "Recruiter")
                    .SetProperty(u => u.UpdatedAt, DateTime.UtcNow), ct);
            if (linked == 1)
            {
                logger.LogInformation("AUDIT AuthEvent=CompanyLinked UserId={UserId} CompanyId={CompanyId}", id, body.CompanyId);
                return Results.NoContent();
            }

            var user = await db.Users.AsNoTracking()
                .Where(u => u.Id == id)
                .Select(u => new { u.CompanyId, u.Role })
                .FirstOrDefaultAsync(ct);
            if (user is null)
                return Results.NotFound();
            if (string.Equals(user.Role, "Admin", StringComparison.OrdinalIgnoreCase))
            {
                logger.LogWarning("AUDIT AuthEvent=CompanyLinkRefusedAdmin UserId={UserId} CompanyId={CompanyId}", id, body.CompanyId);
                return Results.Problem(
                    statusCode: 409,
                    title: "Admin account cannot be linked to a company",
                    detail: "Platform Admin accounts cannot be linked or demoted to Recruiter.");
            }
            if (user.CompanyId == body.CompanyId)
                return Results.NoContent();

            logger.LogWarning("AUDIT AuthEvent=CompanyLinkRefused UserId={UserId} CompanyId={CompanyId}", id, body.CompanyId);
            return Results.Problem(
                statusCode: 409,
                title: "Account already has a company",
                detail: CompanySignUpErrors.AccountAlreadyHasCompanyMessage,
                extensions: new Dictionary<string, object?> { ["errorCode"] = CompanySignUpErrors.AccountAlreadyHasCompanyCode });
        })
        .WithTags("Internal")
        .WithName("InternalLinkCompany")
        .ExcludeFromDescription();

        // Called by app-svc only, to offer a Company's recruiters for hiring teams, assignments and tasks.
        app.MapGet("/api/internal/companies/{companyId:guid}/members", async (
            Guid companyId,
            HttpContext ctx,
            AuthDbContext db,
            IConfiguration config,
            ILoggerFactory loggerFactory,
            CancellationToken ct) =>
        {
            var denied = InternalServiceAuth.Authorize(
                ctx, config, InternalServiceAuth.AppCallerTokenKey, loggerFactory.CreateLogger("InternalUserEndpoints"));
            if (denied is not null)
                return denied;

            var members = await db.Users.AsNoTracking()
                .Where(u => u.CompanyId == companyId && u.Role == "Recruiter" && u.IsActive && u.EmailVerifiedAt != null)
                .OrderBy(u => u.FullName).ThenBy(u => u.Id)
                .Select(u => new InternalCompanyMember(u.Id, u.FullName, u.Email))
                .ToListAsync(ct);

            return Results.Ok(new InternalCompanyMembersResponse(members));
        })
        .WithTags("Internal")
        .WithName("InternalGetCompanyMembers")
        .ExcludeFromDescription();

        return app;
    }
}

/// <summary>Response of the internal user-email lookup.</summary>
public sealed record InternalUserEmailResponse(Guid UserId, string Email);

/// <summary>Response of the internal company-members lookup.</summary>
public sealed record InternalCompanyMembersResponse(IReadOnlyList<InternalCompanyMember> Items);

public sealed record InternalCompanyMember(Guid UserId, string FullName, string Email);

/// <summary>Body of the job-svc call that links an approved join request's user to its Company.</summary>
public sealed record LinkCompanyRequest(Guid CompanyId);
