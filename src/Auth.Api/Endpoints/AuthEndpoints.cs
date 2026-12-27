using System.Security.Claims;
using Microsoft.Extensions.Caching.Distributed;
using Auth.Api.Filters;
using Auth.Core.Contracts;
using Auth.Api.RateLimiting;
using Auth.Api.Security;
using Auth.Core.Interfaces;
using Auth.Core.Security;
using Microsoft.AspNetCore.Http.HttpResults;

namespace Auth.Api.Endpoints;

/// <summary>
/// Auth endpoints — request validation via generic <see cref="ValidationFilter{T}"/>
/// endpoint filter (DataAnnotations on DTOs + <c>NonWhitespace</c> for blank strings).
/// </summary>
public static class AuthEndpoints
{
    public static IEndpointRouteBuilder MapAuthEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/auth").WithTags("Auth");

        group.MapPost("/register", async (
            RegisterRequest req,
            IAuthService svc,
            CancellationToken ct) =>
        {
            if (req.CompanyId.HasValue && req.CompanyId.Value == Guid.Empty)
                return Results.ValidationProblem(new Dictionary<string, string[]> { ["CompanyId"] = ["Invalid companyId"] });

            var result = await svc.RegisterAsync(req, ct);
            if (!result.IsSuccess)
            {
                if (result.Error is not null && result.Error.Contains("Password"))
                    return Results.ValidationProblem(new Dictionary<string, string[]> { ["Password"] = [result.Error] });
                if (result.Error == "Invalid role")
                    return Results.ValidationProblem(new Dictionary<string, string[]> { ["Role"] = [result.Error] });
                if (result.Error == InviteCodeErrors.Invalid)
                    return Results.Problem(
                        statusCode: 422,
                        title: "Invalid invite code",
                        detail: result.Error,
                        extensions: new Dictionary<string, object?> { ["errorCode"] = InviteCodeErrors.ErrorCode });
                if (result.Error == InviteCodeErrors.Unavailable)
                    return Results.Problem(statusCode: 503, title: "Service unavailable", detail: result.Error);
                if (result.Error == InviteCodeErrors.Missing)
                    return Results.ValidationProblem(new Dictionary<string, string[]> { ["InviteCode"] = [result.Error] });
                return Results.BadRequest(new Microsoft.AspNetCore.Mvc.ProblemDetails { Status = 400, Detail = result.Error });
            }

            // Same 202 whether or not the email is already registered (no account enumeration).
            return Results.Accepted(value: new RegisterResponse("Check your email to verify your account."));
        })
        .WithName("Register")
        .WithSummary("Register new user; the account stays pending until the emailed link is verified")
        .AddEndpointFilter<ValidationFilter<RegisterRequest>>()
        .WithMetadata(IpRateLimitPolicy.Register)
        .Produces<RegisterResponse>(202)
        .ProducesValidationProblem();

        group.MapPost("/register-company", async (
            RegisterCompanyRequest req,
            ICompanySignUpService svc,
            CancellationToken ct) =>
        {
            var status = await svc.RegisterAsync(req, ct);
            return status switch
            {
                CompanySignUpStatus.WorkEmailRequired => Results.Problem(
                    statusCode: 422,
                    title: "Work email required",
                    detail: CompanySignUpErrors.WorkEmailRequiredMessage,
                    extensions: new Dictionary<string, object?> { ["errorCode"] = CompanySignUpErrors.WorkEmailRequiredCode }),
                CompanySignUpStatus.WeakPassword => Results.ValidationProblem(
                    new Dictionary<string, string[]> { ["Password"] = ["Password must be " + PasswordPolicy.Description] }),
                CompanySignUpStatus.Unavailable => Results.Problem(
                    statusCode: 503,
                    title: "Service unavailable",
                    detail: CompanySignUpErrors.ServiceUnavailableMessage),
                // The same 202 and body for every outcome (AUTH-01-10, backlog A13).
                _ => Results.Accepted(value: new RegisterResponse(CompanySignUpMessages.SignUpAccepted)),
            };
        })
        .WithName("RegisterCompany")
        .WithSummary("Company self-serve sign-up with a work email; the same 202 for every outcome (5/IP/h)")
        .AddEndpointFilter<ValidationFilter<RegisterCompanyRequest>>()
        .WithMetadata(IpRateLimitPolicy.CompanySignUp)
        .Produces<RegisterResponse>(202)
        .ProducesProblem(422)
        .ProducesProblem(503)
        .ProducesValidationProblem();

        group.MapPost("/verify-email", async (
            VerifyEmailRequest req,
            IAuthService svc,
            ICompanySignUpService companySignUps,
            CancellationToken ct) =>
        {
            // The token belongs to a company sign-up (AUTH-01-10, AUTH-01-11) or, failing that, to a personal account.
            var company = await companySignUps.VerifyAsync(req.Token, ct);
            switch (company)
            {
                case CompanyVerifyOutcome.Processed:
                    return Results.Ok(new { message = CompanySignUpMessages.VerificationProcessed });
                case CompanyVerifyOutcome.Invalid:
                    return VerificationTokenInvalid();
                case CompanyVerifyOutcome.Unavailable:
                    return Results.Problem(
                        statusCode: 503,
                        title: "Service unavailable",
                        detail: CompanySignUpErrors.ServiceUnavailableMessage);
            }

            var result = await svc.VerifyEmailAsync(req.Token, ct);
            if (!result.IsSuccess)
                return VerificationTokenInvalid();

            return Results.Ok(new { message = "Email verified. You can now log in." });
        })
        .WithName("VerifyEmail")
        .WithSummary("Complete a company sign-up or activate a personal account with the emailed one-time link (24h)")
        .AddEndpointFilter<ValidationFilter<VerifyEmailRequest>>()
        .WithMetadata(IpRateLimitPolicy.Verify)
        .Produces(200)
        .ProducesProblem(422)
        .ProducesProblem(503)
        .ProducesValidationProblem();

        group.MapPost("/resend-verification", async (
            ResendVerificationRequest req,
            IAuthService svc,
            CancellationToken ct) =>
        {
            await svc.ResendVerificationAsync(req, ct);
            // Same 202 for unknown, verified and unverified emails: verification state is never revealed.
            return Results.Accepted(value: new ResendVerificationResponse("If this email is awaiting verification, a new link was sent."));
        })
        .WithName("ResendVerification")
        .WithSummary("Queue a new verification link for an unverified account (anti-enumeration, 24h TTL, 5/IP/h)")
        .AddEndpointFilter<ValidationFilter<ResendVerificationRequest>>()
        .WithMetadata(IpRateLimitPolicy.ResendVerification)
        .Produces<ResendVerificationResponse>(202)
        .ProducesValidationProblem();

        group.MapPost("/login", async (
            LoginRequest req,
            HttpContext http,
            IAuthService svc,
            CancellationToken ct) =>
        {
            var result = await svc.LoginAsync(req, ct);
            if (!result.IsSuccess)
            {
                if (result.Error == "Invalid credentials")
                    return Results.Unauthorized();
                if (result.Error == "Account inactive")
                    return Results.Problem(statusCode: 403, detail: "Account inactive");
                return Results.BadRequest(new Microsoft.AspNetCore.Mvc.ProblemDetails { Status = 400, Detail = result.Error });
            }

            return Results.Ok(AuthCookies.Issue(http, result.Value!));
        })
        .WithName("Login")
        .WithSummary("Login and issue JWT")
        .AddEndpointFilter<ValidationFilter<LoginRequest>>()
        .WithMetadata(IpRateLimitPolicy.Login)
        .Produces<AuthResponse>(200)
        .Produces(401)
        .ProducesProblem(403);

        group.MapPost("/refresh", async (
            RefreshRequest? req,
            HttpContext http,
            IAuthService svc,
            CancellationToken ct) =>
        {
            var cookieMode = AuthCookies.IsRequested(http.Request);
            // A body token wins: that is how a web session kept in localStorage moves into the cookies.
            var token = req?.RefreshToken ?? AuthCookies.ReadRefresh(http.Request);
            if (token is null)
            {
                return cookieMode
                    ? Results.Unauthorized()
                    : Results.ValidationProblem(new Dictionary<string, string[]> { ["RefreshToken"] = ["RefreshToken is required"] });
            }

            var result = await svc.RefreshAsync(token, ct);
            if (!result.IsSuccess)
            {
                if (cookieMode)
                    AuthCookies.Clear(http.Response);
                if (result.Error == "Refresh token revoked" || result.Error == "Invalid refresh token")
                    return Results.Unauthorized();
                if (result.Error == "Refresh token expired")
                    return Results.Problem(statusCode: 401, detail: "Refresh token expired");
                if (result.Error == "User not found")
                    return Results.Problem(statusCode: 404, detail: "User not found");
                return Results.BadRequest(new Microsoft.AspNetCore.Mvc.ProblemDetails { Status = 400, Detail = result.Error });
            }

            return Results.Ok(AuthCookies.Issue(http, result.Value!));
        })
        .WithName("Refresh")
        .WithSummary("Rotate refresh token (family-scoped reuse detection)")
        .AddEndpointFilter<ValidationFilter<RefreshRequest>>()
        .WithMetadata(IpRateLimitPolicy.Refresh)
        .Produces<AuthResponse>(200)
        .Produces(401);

        group.MapPost("/logout", async (
            ClaimsPrincipal user,
            LogoutRequest? req,
            HttpContext http,
            IAuthService svc,
            Microsoft.Extensions.Caching.Distributed.IDistributedCache cache,
            ILogger<Program> logger,
            CancellationToken ct) =>
        {
            var sub = user.FindFirstValue(ClaimTypes.NameIdentifier) ?? user.FindFirstValue("sub");
            if (sub == null || !Guid.TryParse(sub, out var userId))
                return Results.Unauthorized();

            var token = req?.RefreshToken ?? AuthCookies.ReadRefresh(http.Request);
            if (AuthCookies.IsRequested(http.Request))
                AuthCookies.Clear(http.Response);
            var result = await svc.LogoutAsync(userId, token, ct);
            if (!result.IsSuccess)
                return Results.BadRequest(new Microsoft.AspNetCore.Mvc.ProblemDetails { Status = 400, Detail = result.Error });

            // Revoke the current access token by jti so single-session logout takes effect immediately
            // without terminating the user's other active devices.
            var jti = user.FindFirstValue(System.IdentityModel.Tokens.Jwt.JwtRegisteredClaimNames.Jti);
            if (!string.IsNullOrWhiteSpace(jti))
            {
                var expRaw = user.FindFirstValue(System.IdentityModel.Tokens.Jwt.JwtRegisteredClaimNames.Exp);
                var ttl = TimeSpan.FromMinutes(65);
                if (long.TryParse(expRaw, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var expSeconds))
                {
                    var remaining = DateTimeOffset.FromUnixTimeSeconds(expSeconds) - DateTimeOffset.UtcNow;
                    ttl = remaining > TimeSpan.Zero ? remaining.Add(TimeSpan.FromMinutes(1)) : TimeSpan.FromMinutes(1);
                }

                try
                {
                    await cache.SetStringAsync(
                        $"job-platform:auth:revoked-jti:{jti}",
                        "1",
                        new Microsoft.Extensions.Caching.Distributed.DistributedCacheEntryOptions
                        {
                            AbsoluteExpirationRelativeToNow = ttl,
                        },
                        ct);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    // The refresh token is already revoked. Failing here would also drop the cookie-clear
                    // headers, so the logout succeeds and the access token lasts until it expires.
                    logger.LogWarning(ex, "Access token revocation failed at logout for user {UserId}", userId);
                }
            }

            return Results.NoContent();
        })
        .RequireAuthorization()
        .WithName("Logout")
        .WithSummary("Revoke refresh token(s)")
        .AddEndpointFilter<ValidationFilter<LogoutRequest>>()
        .Produces(204)
        .Produces(401);

        group.MapGet("/me", async (
            ClaimsPrincipal user,
            IAuthService svc,
            CancellationToken ct) =>
        {
            var sub = user.FindFirstValue(ClaimTypes.NameIdentifier) ?? user.FindFirstValue("sub");
            if (sub == null || !Guid.TryParse(sub, out var userId))
                return Results.Unauthorized();

            var result = await svc.GetMeAsync(userId, ct);
            if (!result.IsSuccess)
                return Results.Problem(statusCode: 404, detail: result.Error);

            return Results.Ok(result.Value!);
        })
        .RequireAuthorization()
        .WithName("Me")
        .WithSummary("Get current user")
        .Produces<UserMeDto>(200)
        .Produces(401)
        .ProducesProblem(404);

        group.MapPost("/forgot-password", async (
            ForgotPasswordRequest req,
            IAuthService svc,
            CancellationToken ct) =>
        {
            await svc.ForgotPasswordAsync(req, ct);
            // Always 200 anti-enumeration per SRS AUTH-01-07
            return Results.Ok(new { message = "If email exists, reset link sent" });
        })
        .WithName("ForgotPassword")
        .WithSummary("Request password reset (anti-enumeration, 15m TTL, 5/IP/h)")
        .AddEndpointFilter<ValidationFilter<ForgotPasswordRequest>>()
        .WithMetadata(IpRateLimitPolicy.Forgot)
        .Produces(200)
        .ProducesValidationProblem();

        group.MapPost("/reset-password", async (
            ResetPasswordRequest req,
            IAuthService svc,
            CancellationToken ct) =>
        {
            var result = await svc.ResetPasswordAsync(req, ct);
            if (!result.IsSuccess)
            {
                if (result.Error == "Invalid or expired token")
                    return Results.Problem(statusCode: 401, detail: result.Error);
                if (result.Error is not null && result.Error.Contains("Password"))
                    return Results.ValidationProblem(new Dictionary<string, string[]> { ["NewPassword"] = [result.Error] });
                return Results.BadRequest(new Microsoft.AspNetCore.Mvc.ProblemDetails { Status = 400, Detail = result.Error });
            }

            return Results.Ok(new { message = "Password reset successful. Please login." });
        })
        .WithName("ResetPassword")
        .WithSummary("Reset password (single-use 15m, revokes all refresh tokens)")
        .AddEndpointFilter<ValidationFilter<ResetPasswordRequest>>()
        .WithMetadata(IpRateLimitPolicy.Reset)
        .Produces(200)
        .Produces(401)
        .ProducesValidationProblem();

        return app;
    }

    /// <summary>422 for every bad, expired or used verification token (AUTH-01-11). One body for all of them.</summary>
    private static IResult VerificationTokenInvalid() => Results.Problem(
        statusCode: 422,
        title: "Invalid verification token",
        detail: CompanySignUpErrors.VerificationTokenInvalidMessage,
        extensions: new Dictionary<string, object?> { ["errorCode"] = CompanySignUpErrors.VerificationTokenInvalidCode });
}
