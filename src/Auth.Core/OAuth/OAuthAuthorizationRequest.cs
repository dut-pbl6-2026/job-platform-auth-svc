namespace Auth.Core.OAuth;

public sealed record OAuthAuthorizationRequest(
    string? ResponseType,
    string? ClientId,
    string? RedirectUri,
    string? Scope,
    string? State,
    string? CodeChallenge,
    string? CodeChallengeMethod,
    string? Resource);

public sealed record OAuthClientPolicy(
    string ClientId,
    IReadOnlyList<string> RedirectUris,
    IReadOnlyList<string> Scopes,
    IReadOnlyList<string> GrantTypes);

public sealed record OAuthAuthorizationValidation(
    bool IsValid,
    string? RedirectUri,
    IReadOnlyList<string> Scopes,
    string? State,
    string? CodeChallenge,
    string? Resource,
    IReadOnlyList<string> Errors);

public static class OAuthAuthorizationRequestValidator
{
    public const string S256 = "S256";

    public static OAuthAuthorizationValidation Validate(
        OAuthAuthorizationRequest request,
        OAuthClientPolicy client,
        string configuredResource,
        string? userRole) =>
        ValidateCore(request, client, configuredResource, userRole, requireRole: true);

    public static OAuthAuthorizationValidation ValidateRequest(
        OAuthAuthorizationRequest request,
        OAuthClientPolicy client,
        string configuredResource) =>
        ValidateCore(request, client, configuredResource, userRole: null, requireRole: false);

    private static OAuthAuthorizationValidation ValidateCore(
        OAuthAuthorizationRequest request,
        OAuthClientPolicy client,
        string configuredResource,
        string? userRole,
        bool requireRole)
    {
        var errors = new List<string>();

        if (request.ResponseType != "code")
            errors.Add(OAuthErrorCodes.UnsupportedResponseType);

        if (!string.Equals(request.ClientId, client.ClientId, StringComparison.Ordinal)
            || !client.GrantTypes.Contains(OAuthTokenRequestValidator.AuthorizationCodeGrant, StringComparer.Ordinal))
            errors.Add(OAuthErrorCodes.UnauthorizedClient);

        var redirectUri = client.RedirectUris.Any(registered => OAuthRedirectUri.Matches(registered, request.RedirectUri))
            ? request.RedirectUri
            : null;
        if (redirectUri is null)
            errors.Add(OAuthErrorCodes.InvalidRequest);

        if (request.CodeChallengeMethod != S256 || !OAuthPkce.IsValidChallenge(request.CodeChallenge))
            errors.Add(OAuthErrorCodes.InvalidRequest);

        if (!OAuthResource.Matches(request.Resource, configuredResource))
            errors.Add(OAuthErrorCodes.InvalidTarget);

        // Only unknown scopes are an error. Known scopes the client or the user's role cannot have are
        // dropped, so asking for everything in scopes_supported works for both roles.
        var requested = OAuthScopes.Parse(request.Scope).Distinct(StringComparer.Ordinal).ToArray();
        if (requested.Any(scope => !OAuthScopes.IsKnown(scope)))
            errors.Add(OAuthErrorCodes.InvalidScope);

        IReadOnlyList<string> scopes = requested.Length == 0
            ? client.Scopes
            : requested.Where(scope => client.Scopes.Contains(scope, StringComparer.Ordinal)).ToArray();

        if (requireRole)
        {
            var ceiling = OAuthScopes.ForRole(userRole);
            scopes = scopes.Where(ceiling.Contains).ToArray();
            if (scopes.Count == 0)
                errors.Add(OAuthErrorCodes.AccessDenied);
        }

        return new OAuthAuthorizationValidation(
            errors.Count == 0,
            redirectUri,
            scopes,
            request.State,
            request.CodeChallenge,
            request.Resource,
            errors.Distinct(StringComparer.Ordinal).ToArray());
    }
}
