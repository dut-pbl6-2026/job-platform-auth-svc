using System.Collections.Frozen;
using System.Security.Cryptography;

namespace Auth.Api.OAuth;

/// <summary>
/// Stylesheet, fonts and brand images of the OAuth pages, embedded in the assembly and served from this origin so
/// the pages load nothing from third parties.
/// </summary>
public static class OAuthPageAssets
{
    public const string BasePath = "/oauth/assets";
    private const string ResourcePrefix = "oauth/";

    private static readonly FrozenDictionary<string, byte[]> Files = Load();

    /// <summary>Changes with any asset, so a cached copy is never used for newer markup.</summary>
    public static string Version { get; } = Convert.ToHexStringLower(SHA256.HashData(
        [.. Files.OrderBy(file => file.Key, StringComparer.Ordinal).SelectMany(file => file.Value)]))[..12];

    public static IReadOnlyCollection<string> Names => Files.Keys;

    public static string Url(string name) => $"{BasePath}/{name}?v={Version}";

    public static IResult Get(string name, HttpContext context)
    {
        if (!Files.TryGetValue(name, out var content))
            return Results.NotFound();

        context.Response.Headers.CacheControl = "public, max-age=31536000, immutable";
        return Results.Bytes(content, ContentType(name));
    }

    private static string ContentType(string name) => Path.GetExtension(name) switch
    {
        ".css" => "text/css; charset=utf-8",
        ".woff2" => "font/woff2",
        ".svg" => "image/svg+xml",
        _ => "text/plain; charset=utf-8",
    };

    private static FrozenDictionary<string, byte[]> Load()
    {
        var assembly = typeof(OAuthPageAssets).Assembly;
        return assembly.GetManifestResourceNames()
            .Where(resource => resource.StartsWith(ResourcePrefix, StringComparison.Ordinal))
            .ToFrozenDictionary(
                resource => resource[ResourcePrefix.Length..],
                resource =>
                {
                    using var stream = assembly.GetManifestResourceStream(resource)!;
                    using var buffer = new MemoryStream();
                    stream.CopyTo(buffer);
                    return buffer.ToArray();
                },
                StringComparer.Ordinal);
    }
}
