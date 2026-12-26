using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using SharedKernel;

namespace Auth.Infrastructure.Services;

public class JwtTokenService
{
    private readonly JwtOptions _opt;
    private readonly JwtSigningKeys _keys;

    public JwtTokenService(IOptions<JwtOptions> opt, JwtSigningKeys keys)
    {
        _opt = opt.Value;
        _keys = keys;
    }

    public string GenerateAccessToken(Guid userId, string email, string role, Guid? companyId = null, string? fullName = null) =>
        Create(userId, email, role, companyId, fullName, scope: null, clientId: null, _opt.Audience, lifetime: null);

    public string GenerateOAuthAccessToken(
        Guid userId,
        string email,
        string role,
        string scope,
        string clientId,
        string audience,
        Guid? companyId = null,
        string? fullName = null,
        TimeSpan? lifetime = null) =>
        Create(userId, email, role, companyId, fullName, scope, clientId, audience, lifetime);

    private string Create(
        Guid userId,
        string email,
        string role,
        Guid? companyId,
        string? fullName,
        string? scope,
        string? clientId,
        string audience,
        TimeSpan? lifetime)
    {
        var creds = new SigningCredentials(_keys.Signing, SecurityAlgorithms.RsaSha256);
        var claimsList = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, userId.ToString()),
            new(ClaimTypes.NameIdentifier, userId.ToString()),
            new(ClaimTypes.Email, email),
            new(ClaimTypes.Role, role),
            new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),
            new(JwtRegisteredClaimNames.Iat, EpochTime.GetIntDate(DateTime.UtcNow).ToString(), ClaimValueTypes.Integer64)
        };
        if (companyId.HasValue)
            claimsList.Add(new Claim("company_id", companyId.Value.ToString()));
        // Display name for downstream services (email greeting, interview organiser). Not an email address.
        if (!string.IsNullOrWhiteSpace(fullName))
            claimsList.Add(new Claim("full_name", fullName));
        if (!string.IsNullOrWhiteSpace(scope))
            claimsList.Add(new Claim("scope", scope));
        if (!string.IsNullOrWhiteSpace(clientId))
            claimsList.Add(new Claim("client_id", clientId));
        var claims = claimsList.ToArray();
        var token = new JwtSecurityToken(
            issuer: _opt.Issuer,
            audience: audience,
            claims: claims,
            expires: lifetime is null
                ? DateTime.UtcNow.AddMinutes(_opt.ExpiresMinutes)
                : DateTime.UtcNow.Add(lifetime.Value),
            signingCredentials: creds);
        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    public string GenerateRefreshToken()
    {
        var bytes = RandomNumberGenerator.GetBytes(64);
        return Convert.ToBase64String(bytes);
    }

    public string HashToken(string token)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(token));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }
}
