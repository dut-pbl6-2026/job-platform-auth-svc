namespace Auth.Core.OAuth;

public sealed record OAuthTokenRequest(
    string? GrantType,
    string? Code,
    string? RedirectUri,
    string? ClientId,
    string? CodeVerifier,
    string? RefreshToken,
    string? Scope,
    string? Resource,
    string? SubjectToken,
    string? SubjectTokenType,
    string? RequestedTokenType,
    string? Audience);

public static class OAuthTokenRequestParser
{
    public static OAuthTokenRequest From(IReadOnlyDictionary<string, string?> form) => new(
        Value(form, "grant_type"),
        Value(form, "code"),
        Value(form, "redirect_uri"),
        Value(form, "client_id"),
        Value(form, "code_verifier"),
        Value(form, "refresh_token"),
        Value(form, "scope"),
        Value(form, "resource"),
        Value(form, "subject_token"),
        Value(form, "subject_token_type"),
        Value(form, "requested_token_type"),
        Value(form, "audience"));

    private static string? Value(IReadOnlyDictionary<string, string?> form, string key) =>
        form.TryGetValue(key, out var value) && !string.IsNullOrWhiteSpace(value) ? value : null;
}

public static class OAuthTokenRequestValidator
{
    public const string AuthorizationCodeGrant = "authorization_code";
    public const string RefreshTokenGrant = "refresh_token";

    public static IReadOnlyList<string> Validate(OAuthTokenRequest request)
    {
        var errors = new List<string>();

        switch (request.GrantType)
        {
            case AuthorizationCodeGrant:
                Required(errors, request.Code, request.RedirectUri, request.ClientId, request.CodeVerifier, request.Resource);
                if (!OAuthPkce.IsValidVerifier(request.CodeVerifier))
                    errors.Add(OAuthErrorCodes.InvalidRequest);
                if (!OAuthResource.IsValid(request.Resource))
                    errors.Add(OAuthErrorCodes.InvalidTarget);
                break;

            case RefreshTokenGrant:
                Required(errors, request.RefreshToken, request.ClientId);
                if (request.Resource is not null && !OAuthResource.IsValid(request.Resource))
                    errors.Add(OAuthErrorCodes.InvalidTarget);
                break;

            case OAuthServerMetadata.TokenExchangeGrant:
                Required(errors, request.SubjectToken, request.SubjectTokenType);
                if (request.SubjectTokenType is not null
                    && request.SubjectTokenType != OAuthServerMetadata.AccessTokenType)
                    errors.Add(OAuthErrorCodes.InvalidRequest);
                if (request.Resource is not null && !OAuthResource.IsValid(request.Resource))
                    errors.Add(OAuthErrorCodes.InvalidTarget);
                break;

            case null:
                errors.Add(OAuthErrorCodes.InvalidRequest);
                break;

            default:
                errors.Add(OAuthErrorCodes.UnsupportedGrantType);
                break;
        }

        return errors.Distinct(StringComparer.Ordinal).ToArray();
    }

    private static void Required(List<string> errors, params string?[] values)
    {
        if (values.Any(string.IsNullOrWhiteSpace))
            errors.Add(OAuthErrorCodes.InvalidRequest);
    }
}
