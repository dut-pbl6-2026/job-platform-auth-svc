using SharedKernel;

namespace Auth.Core.Entities;

public class OAuthRefreshToken : Entity
{
    public Guid UserId { get; private set; }
    public string ClientId { get; private set; } = "";
    public string TokenHash { get; private set; } = "";
    public Guid TokenFamily { get; private set; }
    public string Scope { get; private set; } = "";
    public string Resource { get; private set; } = "";
    public DateTime ExpiresAt { get; private set; }
    public bool IsRevoked { get; private set; }
    public DateTime? RevokedAt { get; private set; }
    public Guid ConcurrencyStamp { get; private set; } = Guid.NewGuid();

    private OAuthRefreshToken() { }

    public OAuthRefreshToken(
        Guid userId,
        string clientId,
        string tokenHash,
        string scope,
        string resource,
        DateTime expiresAt,
        Guid? tokenFamily = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(clientId);
        ArgumentException.ThrowIfNullOrWhiteSpace(tokenHash);

        if (expiresAt <= DateTime.UtcNow)
            throw new ArgumentOutOfRangeException(nameof(expiresAt), "Expiry must be in the future.");

        UserId = userId;
        ClientId = clientId;
        TokenHash = tokenHash;
        TokenFamily = tokenFamily ?? Guid.NewGuid();
        Scope = scope;
        Resource = resource;
        ExpiresAt = expiresAt;
    }

    public bool IsExpired => DateTime.UtcNow >= ExpiresAt;
    public bool IsActive => !IsRevoked && !IsExpired;

    public void Revoke()
    {
        IsRevoked = true;
        RevokedAt = DateTime.UtcNow;
        ConcurrencyStamp = Guid.NewGuid();
        Touch();
    }
}
