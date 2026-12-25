using SharedKernel;

namespace Auth.Core.Entities;

public class OAuthAuthorizationCode : Entity
{
    public Guid UserId { get; private set; }
    public string ClientId { get; private set; } = "";
    public string CodeHash { get; private set; } = "";
    public string RedirectUri { get; private set; } = "";
    public string Scope { get; private set; } = "";
    public string Resource { get; private set; } = "";
    public string CodeChallenge { get; private set; } = "";
    public DateTime ExpiresAt { get; private set; }
    public DateTime? ConsumedAt { get; private set; }

    private OAuthAuthorizationCode() { }

    public OAuthAuthorizationCode(
        Guid userId,
        string clientId,
        string codeHash,
        string redirectUri,
        string scope,
        string resource,
        string codeChallenge,
        DateTime expiresAt)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(clientId);
        ArgumentException.ThrowIfNullOrWhiteSpace(codeHash);
        ArgumentException.ThrowIfNullOrWhiteSpace(redirectUri);
        ArgumentException.ThrowIfNullOrWhiteSpace(codeChallenge);

        if (expiresAt <= DateTime.UtcNow)
            throw new ArgumentOutOfRangeException(nameof(expiresAt), "Expiry must be in the future.");

        UserId = userId;
        ClientId = clientId;
        CodeHash = codeHash;
        RedirectUri = redirectUri;
        Scope = scope;
        Resource = resource;
        CodeChallenge = codeChallenge;
        ExpiresAt = expiresAt;
    }

    public bool IsExpired => DateTime.UtcNow >= ExpiresAt;
    public bool IsConsumed => ConsumedAt is not null;
    public bool IsUsable => !IsExpired && !IsConsumed;

    public void Consume()
    {
        ConsumedAt = DateTime.UtcNow;
        Touch();
    }
}
