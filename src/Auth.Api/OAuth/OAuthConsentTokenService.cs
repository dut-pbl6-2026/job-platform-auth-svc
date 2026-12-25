using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text.Json;
using Auth.Infrastructure.Services;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using SharedKernel;

namespace Auth.Api.OAuth;

public sealed record OAuthConsentPayload(
    Guid UserId,
    string ClientId,
    string RedirectUri,
    IReadOnlyList<string> Scopes,
    string? State,
    string CodeChallenge,
    string Resource,
    long IssuedAt = 0);

public sealed class OAuthConsentTokenService(JwtSigningKeys keys, IOptions<JwtOptions> options)
{
    public const string Audience = "oauth-consent";
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    public string Create(OAuthConsentPayload payload)
    {
        var token = new JwtSecurityToken(
            issuer: options.Value.Issuer,
            audience: Audience,
            claims:
            [
                new Claim("payload", JsonSerializer.Serialize(payload)),
                new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),
            ],
            expires: DateTime.UtcNow.Add(Lifetime),
            signingCredentials: new SigningCredentials(keys.Signing, SecurityAlgorithms.RsaSha256));

        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    public OAuthConsentPayload? Validate(string? token)
    {
        if (string.IsNullOrWhiteSpace(token))
            return null;

        try
        {
            var principal = new JwtSecurityTokenHandler().ValidateToken(
                token,
                new TokenValidationParameters
                {
                    ValidateIssuer = true,
                    ValidIssuer = options.Value.Issuer,
                    ValidateAudience = true,
                    ValidAudience = Audience,
                    ValidateLifetime = true,
                    ValidateIssuerSigningKey = true,
                    IssuerSigningKeys = keys.VerificationKeys,
                    ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
                    ClockSkew = TimeSpan.Zero,
                },
                out _);

            var json = principal.FindFirstValue("payload");
            return json is null ? null : JsonSerializer.Deserialize<OAuthConsentPayload>(json);
        }
        catch (Exception ex) when (ex is SecurityTokenException or ArgumentException or JsonException)
        {
            return null;
        }
    }
}
