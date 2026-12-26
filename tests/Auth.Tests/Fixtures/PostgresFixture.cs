using Auth.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace Auth.Tests.Fixtures;

/// <summary>
/// Shared PostgreSQL for integration tests (a local server when TEST_POSTGRES is set,
/// otherwise a Testcontainer). One database per test run; each test truncates all user
/// tables beforehand (see <see cref="ResetAsync"/>) so tests stay isolated without paying
/// per-test database creation cost.
/// </summary>
public sealed class PostgresFixture : IAsyncLifetime
{
    private PostgresTestServer? _server;

    public string ConnectionString => _server!.ConnectionString;

    public async Task InitializeAsync()
    {
        // Generous timeout: CI image pulls on ubuntu-latest can stall.
        using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        _server = await PostgresTestServer.StartAsync(cts.Token);

        var options = new DbContextOptionsBuilder<AuthDbContext>()
            .UseNpgsql(ConnectionString)
            .Options;
        await using var db = new AuthDbContext(options);
        await db.Database.MigrateAsync(cts.Token);
    }

    public async Task DisposeAsync()
    {
        if (_server is not null)
            await _server.DisposeAsync();
    }

    public AuthDbContext CreateDbContext()
    {
        var options = new DbContextOptionsBuilder<AuthDbContext>()
            .UseNpgsql(ConnectionString)
            .Options;
        return new AuthDbContext(options);
    }

    /// <summary>
    /// Truncates every user table in schema public (except __EFMigrationsHistory)
    /// so each test starts from a clean relational state. Dynamic lookup keeps
    /// the fixture correct when new entities are added later.
    /// </summary>
    public async Task ResetAsync()
    {
        await using var conn = new NpgsqlConnection(ConnectionString);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand("""
            DO $$
            DECLARE r RECORD;
            BEGIN
              FOR r IN (SELECT tablename FROM pg_tables WHERE schemaname = 'public' AND tablename != '__EFMigrationsHistory') LOOP
                EXECUTE 'TRUNCATE TABLE "' || r.tablename || '" RESTART IDENTITY CASCADE;';
              END LOOP;
            END $$;
            """, conn);
        await cmd.ExecuteNonQueryAsync();
    }
}
