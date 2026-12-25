using System.Security.Cryptography;
using System.Text;

namespace Auth.Core.OAuth;

/// <summary>
/// The pre-registered confidential client of the MCP server (MCP_CLIENT_ID, MCP_CLIENT_SECRET), the only
/// client allowed to exchange tokens (MCP-AUTH-07).
/// </summary>
public sealed class McpClientSettings
{
    public const string ClientIdKey = "MCP_CLIENT_ID";
    public const string ClientSecretKey = "MCP_CLIENT_SECRET";
    public const string ClientName = "Vialo MCP server";
    public const int MinSecretLength = 32;
    private const int MaxClientIdLength = 128;

    private McpClientSettings(string? clientId, string? clientSecret)
    {
        ClientId = clientId;
        SecretHash = clientSecret is null ? null : OAuthTokenHasher.Hash(clientSecret);
    }

    public string? ClientId { get; }

    public string? SecretHash { get; }

    public bool IsConfigured => ClientId is not null;

    public static McpClientSettings Create(string? clientId, string? clientSecret)
    {
        if (string.IsNullOrWhiteSpace(clientId) && string.IsNullOrWhiteSpace(clientSecret))
            return new McpClientSettings(null, null);

        if (string.IsNullOrWhiteSpace(clientId) || string.IsNullOrWhiteSpace(clientSecret))
            throw new InvalidOperationException($"{ClientIdKey} and {ClientSecretKey} must be set together.");

        if (clientId.Length > MaxClientIdLength || clientId.Contains(':'))
            throw new InvalidOperationException($"{ClientIdKey} must be at most {MaxClientIdLength} characters and contain no ':'.");

        if (clientSecret.Length < MinSecretLength)
            throw new InvalidOperationException($"{ClientSecretKey} must be at least {MinSecretLength} characters.");

        return new McpClientSettings(clientId, clientSecret);
    }

    /// <summary>True when the header carries this client's Basic credentials.</summary>
    public bool Authenticates(string? authorizationHeader)
    {
        if (!IsConfigured)
            return false;

        var credentials = OAuthClientAuthentication.Parse(authorizationHeader, bodyClientId: null);
        return credentials?.ClientSecret is not null
            && CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(credentials.ClientId), Encoding.UTF8.GetBytes(ClientId!))
            && OAuthTokenHasher.Matches(credentials.ClientSecret, SecretHash!);
    }
}
