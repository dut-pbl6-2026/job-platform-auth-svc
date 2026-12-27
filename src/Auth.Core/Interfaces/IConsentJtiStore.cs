namespace Auth.Core.Interfaces;

/// <summary>
/// Single-use guard for OAuth consent tokens. Production implementations must keep state outside the
/// process (Redis), so a token is spent once across all replicas.
/// </summary>
public interface IConsentJtiStore
{
    /// <summary>
    /// Atomically marks <paramref name="jti"/> as used for <paramref name="ttl"/>. Returns true only to the
    /// one caller that marked it. Throws when the store is unreachable; callers must then refuse the token.
    /// </summary>
    Task<bool> TryConsumeAsync(string jti, TimeSpan ttl, CancellationToken ct = default);
}
