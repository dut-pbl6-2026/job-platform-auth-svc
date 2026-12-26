namespace Auth.Api.OAuth;

/// <summary>An HTML page of the authorization server: never cached, never framed, same-origin assets only.</summary>
public sealed class OAuthPageResult(string html, int statusCode = StatusCodes.Status200OK) : IResult
{
    // No form-action: the consent decision redirects to the client's own redirect_uri.
    public const string ContentSecurityPolicy =
        "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'";

    public Task ExecuteAsync(HttpContext context)
    {
        context.Response.StatusCode = statusCode;
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers.ContentSecurityPolicy = ContentSecurityPolicy;
        context.Response.ContentType = "text/html; charset=utf-8";
        return context.Response.WriteAsync(html, context.RequestAborted);
    }
}
