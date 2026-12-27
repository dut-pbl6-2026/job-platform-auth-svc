using System.Collections.Concurrent;
using Auth.Core.Interfaces;

namespace Auth.Api.OAuth;

/// <summary>Per-process store for Development and tests. Production always requires Redis.</summary>
public sealed class LocalConsentJtiStore(TimeProvider time) : IConsentJtiStore
{
    private readonly ConcurrentDictionary<string, DateTimeOffset> _used = new();

    public Task<bool> TryConsumeAsync(string jti, TimeSpan ttl, CancellationToken ct = default)
    {
        var now = time.GetUtcNow();
        foreach (var entry in _used)
        {
            if (entry.Value <= now)
                _used.TryRemove(entry);
        }

        return Task.FromResult(_used.TryAdd(jti, now.Add(ttl)));
    }
}
