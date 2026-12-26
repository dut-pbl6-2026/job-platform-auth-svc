using System.Text.Json.Serialization;

namespace Auth.Core.OAuth;

/// <summary>RFC 7591 client metadata. Unknown members are ignored.</summary>
public sealed record OAuthClientRegistrationRequest
{
    [JsonPropertyName("client_name")]
    public string? ClientName { get; init; }

    [JsonPropertyName("redirect_uris")]
    public IReadOnlyList<string>? RedirectUris { get; init; }

    [JsonPropertyName("grant_types")]
    public IReadOnlyList<string>? GrantTypes { get; init; }

    [JsonPropertyName("response_types")]
    public IReadOnlyList<string>? ResponseTypes { get; init; }

    [JsonPropertyName("token_endpoint_auth_method")]
    public string? TokenEndpointAuthMethod { get; init; }

    [JsonPropertyName("scope")]
    public string? Scope { get; init; }
}

public sealed record OAuthClientRegistration(
    string ClientName,
    IReadOnlyList<string> RedirectUris,
    IReadOnlyList<string> GrantTypes,
    string TokenEndpointAuthMethod,
    IReadOnlyList<string> Scopes);

public static class OAuthClientRegistrationValidator
{
    public const int MaxClientNameLength = 100;
    public const int MaxRedirectUris = 10;
    public const int MaxRedirectUriLength = 2048;
    public const string PublicClientAuthMethod = "none";
    public const string ConfidentialClientAuthMethod = "client_secret_basic";

    private static readonly string[] AllowedGrantTypes = ["authorization_code", "refresh_token"];
    private static readonly string[] AllowedAuthMethods = [PublicClientAuthMethod, ConfidentialClientAuthMethod];

    public static bool TryValidate(
        OAuthClientRegistrationRequest? request,
        out OAuthClientRegistration registration,
        out IReadOnlyList<string> errors)
    {
        var problems = new List<string>();
        registration = null!;

        var name = request?.ClientName?.Trim();
        if (string.IsNullOrEmpty(name))
            problems.Add("client_name is required.");
        else if (name.Length > MaxClientNameLength)
            problems.Add($"client_name must not exceed {MaxClientNameLength} characters.");

        var redirectUris = request?.RedirectUris ?? [];
        if (redirectUris.Count == 0)
            problems.Add("redirect_uris must contain at least one URI.");
        else if (redirectUris.Count > MaxRedirectUris)
            problems.Add($"redirect_uris must not contain more than {MaxRedirectUris} URIs.");

        foreach (var uri in redirectUris)
            if (uri?.Length > MaxRedirectUriLength)
                problems.Add($"redirect_uri must not exceed {MaxRedirectUriLength} characters.");
            else if (!OAuthRedirectUri.IsValid(uri))
                problems.Add($"redirect_uri '{uri}' must be an absolute https (or loopback http) URI without fragment or userinfo.");

        if (redirectUris.Distinct(StringComparer.Ordinal).Count() != redirectUris.Count)
            problems.Add("redirect_uris must not contain duplicates.");

        var grantTypes = (request?.GrantTypes ?? AllowedGrantTypes).Distinct(StringComparer.Ordinal).ToArray();
        if (grantTypes.Length == 0)
            problems.Add("grant_types must contain at least one grant type.");
        foreach (var grantType in grantTypes)
            if (!AllowedGrantTypes.Contains(grantType, StringComparer.Ordinal))
                problems.Add($"grant_type '{grantType}' is not supported.");

        var responseTypes = request?.ResponseTypes;
        if (responseTypes is not null && responseTypes.Any(type => type != "code"))
            problems.Add("only the 'code' response type is supported.");

        var authMethod = request?.TokenEndpointAuthMethod ?? PublicClientAuthMethod;
        if (!AllowedAuthMethods.Contains(authMethod, StringComparer.Ordinal))
            problems.Add($"token_endpoint_auth_method '{authMethod}' is not supported.");

        var requestedScopes = OAuthScopes.Parse(request?.Scope).Distinct(StringComparer.Ordinal).ToArray();
        foreach (var scope in requestedScopes)
            if (!OAuthScopes.IsKnown(scope))
                problems.Add($"scope '{scope}' is not supported.");
        var scopes = requestedScopes.Length == 0 ? OAuthScopes.All : requestedScopes;

        if (problems.Count > 0)
        {
            errors = problems;
            return false;
        }

        registration = new OAuthClientRegistration(
            name!,
            redirectUris,
            grantTypes,
            authMethod,
            scopes);
        errors = [];
        return true;
    }
}
