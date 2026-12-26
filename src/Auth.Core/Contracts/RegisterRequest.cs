using System.ComponentModel.DataAnnotations;
using System.Text.Json.Serialization;

namespace Auth.Core.Contracts;

// NOTE: validation attributes use explicit `property:` targeting. Attributes on
// record positional parameters are NOT reliably copied to the synthesized
// property, and Validator.TryValidateObject only reads property attributes —
// without `property:` the whole DataAnnotations layer is silently skipped.

public record RegisterRequest(
    [property: Required, NonWhitespace(ErrorMessage = "Email is required"), EmailAddress, MaxLength(256)] string Email,
    [property: Required, NonWhitespace(ErrorMessage = "Password is required"), MinLength(8), MaxLength(128)] string Password,
    [property: Required, NonWhitespace(ErrorMessage = "FullName is required"), MaxLength(128)] string FullName,
    [property: MaxLength(32)] string? Role = "User",
    Guid? CompanyId = null,
    [property: MaxLength(64)] string? InviteCode = null
);

// Deliberately carries no user id: registration must not reveal whether the email is taken.
public record RegisterResponse(string Message);

public record LoginRequest(
    [property: Required, NonWhitespace(ErrorMessage = "Email is required"), EmailAddress] string Email,
    [property: Required, NonWhitespace(ErrorMessage = "Password is required")] string Password,
    bool RememberMe = false
);

public record UserDto(Guid Id, string Email, string FullName, string Role, Guid? CompanyId);

/// <summary>
/// <c>AccessToken</c> and <c>RefreshToken</c> are null when the web client asked for them as HttpOnly cookies
/// (<c>X-Auth-Transport: cookie</c>).
/// </summary>
public record AuthResponse(string? AccessToken, string? RefreshToken, UserDto User)
{
    /// <summary>When the refresh token expires (UTC); sets the cookie's lifetime. Never serialized.</summary>
    [JsonIgnore]
    public DateTime RefreshTokenExpiresAtUtc { get; init; }
}

public record RefreshRequest([property: Required, NonWhitespace(ErrorMessage = "RefreshToken is required")] string RefreshToken);

public record LogoutRequest(string? RefreshToken = null);

public record UserMeDto(Guid Id, string Email, string FullName, string Role, Guid? CompanyId, bool IsActive);

public record ForgotPasswordRequest([property: Required, NonWhitespace(ErrorMessage = "Email is required"), EmailAddress, MaxLength(256)] string Email);

public record ResendVerificationRequest([property: Required, NonWhitespace(ErrorMessage = "Email is required"), EmailAddress, MaxLength(256)] string Email);

// Same body for every email: the response must not reveal whether an account exists or is verified.
public record ResendVerificationResponse(string Message);

public record VerifyEmailRequest([property: Required, NonWhitespace(ErrorMessage = "Token is required")] string Token);

public record ResetPasswordRequest(
    [property: Required, NonWhitespace(ErrorMessage = "Token is required")] string Token,
    [property: Required, NonWhitespace(ErrorMessage = "NewPassword is required"), MinLength(8), MaxLength(128)] string NewPassword);
