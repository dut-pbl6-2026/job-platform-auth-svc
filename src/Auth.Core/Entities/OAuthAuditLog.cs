using SharedKernel;

namespace Auth.Core.Entities;

public static class OAuthAuditEvents
{
    public const string ClientRegistered = "client.registered";
    public const string ConsentGranted = "consent.granted";
    public const string ConsentDenied = "consent.denied";
    public const string ConsentRevoked = "consent.revoked";
    public const string TokenIssued = "token.issued";
    public const string TokenRefreshed = "token.refreshed";
    public const string RefreshReuseDetected = "token.reuse_detected";
    public const string TokenRevoked = "token.revoked";
    public const string TokenExchanged = "token.exchanged";
}

/// <summary>Append-only record of an OAuth event. Holds identifiers and scopes, never a token, code or secret.</summary>
public class OAuthAuditLog : Entity
{
    public string Event { get; private set; } = "";
    public string ClientId { get; private set; } = "";
    public Guid? UserId { get; private set; }
    public string? Scope { get; private set; }
    public Guid? TokenFamily { get; private set; }

    private OAuthAuditLog() { }

    public OAuthAuditLog(
        string @event,
        string clientId,
        Guid? userId = null,
        string? scope = null,
        Guid? tokenFamily = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(@event);
        ArgumentException.ThrowIfNullOrWhiteSpace(clientId);

        Event = @event;
        ClientId = clientId;
        UserId = userId;
        Scope = scope;
        TokenFamily = tokenFamily;
    }
}
