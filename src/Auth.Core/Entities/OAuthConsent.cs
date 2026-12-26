using Auth.Core.OAuth;
using SharedKernel;

namespace Auth.Core.Entities;

public class OAuthConsent : Entity
{
    public Guid UserId { get; private set; }
    public string ClientId { get; private set; } = "";
    public string Scopes { get; private set; } = "";
    public DateTime GrantedAt { get; private set; }
    public DateTime? RevokedAt { get; private set; }

    private OAuthConsent() { }

    public OAuthConsent(Guid userId, string clientId, string scopes)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(clientId);

        UserId = userId;
        ClientId = clientId;
        Scopes = scopes;
        GrantedAt = DateTime.UtcNow;
    }

    public bool IsActive => RevokedAt is null;

    /// <summary>
    /// Records a new approval. While the consent is active the scopes accumulate, because tokens from earlier
    /// approvals stay valid; after a revocation only the new ones count.
    /// </summary>
    public void Grant(IEnumerable<string> scopes)
    {
        var current = IsActive ? OAuthScopes.Parse(Scopes) : [];
        Scopes = string.Join(' ', current.Union(scopes, StringComparer.Ordinal));
        GrantedAt = DateTime.UtcNow;
        RevokedAt = null;
        Touch();
    }

    public void Revoke()
    {
        RevokedAt = DateTime.UtcNow;
        Touch();
    }
}
