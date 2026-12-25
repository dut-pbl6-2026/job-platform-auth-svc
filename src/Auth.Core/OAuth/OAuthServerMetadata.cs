namespace Auth.Core.OAuth;

public static class OAuthServerMetadata
{
    public const string TokenExchangeGrant = "urn:ietf:params:oauth:grant-type:token-exchange";
    public const string AccessTokenType = "urn:ietf:params:oauth:token-type:access_token";

    public static IReadOnlyDictionary<string, object> Create(string issuer)
    {
        var root = issuer.TrimEnd('/');

        return new Dictionary<string, object>
        {
            ["issuer"] = root,
            ["authorization_endpoint"] = $"{root}/oauth/authorize",
            ["token_endpoint"] = $"{root}/oauth/token",
            ["registration_endpoint"] = $"{root}/oauth/register",
            ["revocation_endpoint"] = $"{root}/oauth/revoke",
            ["response_types_supported"] = new[] { "code" },
            ["grant_types_supported"] = new[] { "authorization_code", "refresh_token", TokenExchangeGrant },
            ["code_challenge_methods_supported"] = new[] { OAuthAuthorizationRequestValidator.S256 },
            ["token_endpoint_auth_methods_supported"] = new[]
            {
                OAuthClientRegistrationValidator.PublicClientAuthMethod,
                OAuthClientRegistrationValidator.ConfidentialClientAuthMethod,
            },
            ["scopes_supported"] = OAuthScopes.All,
            ["subject_token_types_supported"] = new[] { AccessTokenType },
        };
    }
}
