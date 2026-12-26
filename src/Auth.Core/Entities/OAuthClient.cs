using System.Text.Json;
using Auth.Core.OAuth;
using SharedKernel;

namespace Auth.Core.Entities;

public class OAuthClient : Entity
{
    public string ClientId { get; private set; } = "";
    public string? ClientSecretHash { get; private set; }
    public string ClientName { get; private set; } = "";
    public string RedirectUris { get; private set; } = "[]";
    public string GrantTypes { get; private set; } = "[]";
    public string Scopes { get; private set; } = "[]";
    public bool IsActive { get; private set; } = true;

    private OAuthClient() { }

    public OAuthClient(
        string clientId,
        string clientName,
        IEnumerable<string> redirectUris,
        IEnumerable<string> grantTypes,
        IEnumerable<string> scopes,
        string? clientSecretHash = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(clientId);
        ClientId = clientId;
        Apply(clientName, redirectUris, grantTypes, scopes, clientSecretHash);
    }

    public IReadOnlyList<string> RedirectUriList => Deserialize(RedirectUris);
    public IReadOnlyList<string> GrantTypeList => Deserialize(GrantTypes);
    public IReadOnlyList<string> ScopeList => Deserialize(Scopes);

    public OAuthClientPolicy ToPolicy() => new(ClientId, RedirectUriList, ScopeList, GrantTypeList);

    /// <summary>Makes a pre-registered client match its configuration again. Returns false when it already does.</summary>
    public bool Reconfigure(
        string clientName,
        IEnumerable<string> grantTypes,
        IEnumerable<string> scopes,
        string clientSecretHash)
    {
        var before = (ClientName, GrantTypes, Scopes, ClientSecretHash, IsActive);
        Apply(clientName, RedirectUriList, grantTypes, scopes, clientSecretHash);
        IsActive = true;
        if (before == (ClientName, GrantTypes, Scopes, ClientSecretHash, IsActive))
            return false;

        Touch();
        return true;
    }

    private void Apply(
        string clientName,
        IEnumerable<string> redirectUris,
        IEnumerable<string> grantTypes,
        IEnumerable<string> scopes,
        string? clientSecretHash)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(clientName);

        var grants = grantTypes.Distinct(StringComparer.Ordinal).ToArray();
        if (grants.Length == 0)
            throw new ArgumentException("At least one grant type is required.", nameof(grantTypes));

        // Only the authorization-code grant redirects, so a machine client may have no redirect URI.
        var redirects = redirectUris.ToArray();
        if (redirects.Any(uri => !OAuthRedirectUri.IsValid(uri))
            || (redirects.Length == 0 && grants.Contains(OAuthTokenRequestValidator.AuthorizationCodeGrant)))
            throw new ArgumentException("Redirect URIs must be absolute https (or loopback http) URIs.", nameof(redirectUris));

        var requestedScopes = scopes.Distinct(StringComparer.Ordinal).ToArray();
        if (requestedScopes.Any(scope => !OAuthScopes.IsKnown(scope)))
            throw new ArgumentException("Unknown scope.", nameof(scopes));

        ClientName = clientName.Trim();
        RedirectUris = JsonSerializer.Serialize(redirects);
        GrantTypes = JsonSerializer.Serialize(grants);
        Scopes = JsonSerializer.Serialize(requestedScopes);
        ClientSecretHash = clientSecretHash;
    }

    public void Deactivate()
    {
        IsActive = false;
        Touch();
    }

    private static IReadOnlyList<string> Deserialize(string json) =>
        JsonSerializer.Deserialize<string[]>(json) ?? [];
}
