using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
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
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);
    private readonly byte[] _encryptionKey = DeriveEncryptionKey(keys);

    private static byte[] DeriveEncryptionKey(JwtSigningKeys keys)
    {
        var privateParams = keys.Signing.Rsa!.ExportParameters(includePrivateParameters: true);
        return HKDF.DeriveKey(HashAlgorithmName.SHA256, privateParams.D!, 32, info: "oauth-consent-v1"u8.ToArray());
    }

    private string EncryptPayload(OAuthConsentPayload payload)
    {
        var plaintext = JsonSerializer.SerializeToUtf8Bytes(payload);
        var buffer = new byte[NonceSize + TagSize + plaintext.Length];
        var nonce = buffer.AsSpan(0, NonceSize);
        var tag = buffer.AsSpan(NonceSize, TagSize);
        var ciphertext = buffer.AsSpan(NonceSize + TagSize);

        RandomNumberGenerator.Fill(nonce);
        using var aes = new AesGcm(_encryptionKey, TagSize);
        aes.Encrypt(nonce, plaintext, ciphertext, tag);
        return Convert.ToBase64String(buffer);
    }

    private OAuthConsentPayload? DecryptPayload(string encoded)
    {
        var buffer = Convert.FromBase64String(encoded);
        if (buffer.Length < NonceSize + TagSize)
            return null;

        var nonce = buffer.AsSpan(0, NonceSize);
        var tag = buffer.AsSpan(NonceSize, TagSize);
        var ciphertext = buffer.AsSpan(NonceSize + TagSize);
        var plaintext = new byte[ciphertext.Length];

        using var aes = new AesGcm(_encryptionKey, TagSize);
        aes.Decrypt(nonce, ciphertext, tag, plaintext);
        return JsonSerializer.Deserialize<OAuthConsentPayload>(plaintext);
    }

    public string Create(OAuthConsentPayload payload)
    {
        var token = new JwtSecurityToken(
            issuer: options.Value.Issuer,
            audience: Audience,
            claims:
            [
                new Claim("enc", EncryptPayload(payload)),
                new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),
            ],
            expires: DateTime.UtcNow.Add(Lifetime),
            signingCredentials: new SigningCredentials(keys.Signing, SecurityAlgorithms.RsaSha256));

        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    public OAuthConsentPayload? Validate(string? token) =>
        ValidateWithId(token)?.Payload;

    public (OAuthConsentPayload Payload, string Jti)? ValidateWithId(string? token)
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

            var enc = principal.FindFirstValue("enc");
            var jti = principal.FindFirstValue(JwtRegisteredClaimNames.Jti);
            if (enc is null || string.IsNullOrWhiteSpace(jti))
                return null;

            var payload = DecryptPayload(enc);
            return payload is null ? null : (payload, jti);
        }
        catch (Exception ex) when (ex is SecurityTokenException or ArgumentException or JsonException or CryptographicException or FormatException)
        {
            return null;
        }
    }
}
