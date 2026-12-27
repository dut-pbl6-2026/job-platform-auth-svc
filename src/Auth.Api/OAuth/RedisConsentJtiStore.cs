using Auth.Core.Interfaces;
using StackExchange.Redis;

namespace Auth.Api.OAuth;

/// <summary>Consumes a jti with one <c>SET NX</c>, which Redis runs atomically.</summary>
public sealed class RedisConsentJtiStore(IConnectionMultiplexer redis) : IConsentJtiStore
{
    public Task<bool> TryConsumeAsync(string jti, TimeSpan ttl, CancellationToken ct = default) =>
        redis.GetDatabase()
            .StringSetAsync($"job-platform:oauth:consent-jti:{jti}", "1", ttl, When.NotExists)
            .WaitAsync(ct);
}
