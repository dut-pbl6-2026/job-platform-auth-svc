namespace Auth.Core.OAuth;

public sealed record OAuthServerSettings(string? IssuerUrl, string? ResourceUrl)
{
    public bool IsConfigured =>
        Uri.TryCreate(IssuerUrl, UriKind.Absolute, out _)
        && Uri.TryCreate(ResourceUrl, UriKind.Absolute, out _);
}
