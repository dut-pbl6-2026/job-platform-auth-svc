using Npgsql;
using Testcontainers.PostgreSql;

namespace Auth.Tests.Fixtures;

/// <summary>
/// PostgreSQL for integration tests. When TEST_POSTGRES is set
/// (for example <c>Host=localhost;Port=5432;Username=postgres;Password=postgres</c>)
/// a throwaway database is created on that local server; otherwise a Testcontainer
/// is started. Both paths expose one connection string per fixture instance.
/// </summary>
public sealed class PostgresTestServer : IAsyncDisposable
{
    private readonly PostgreSqlContainer? _container;

    private PostgresTestServer(string connectionString, PostgreSqlContainer? container = null)
    {
        ConnectionString = connectionString;
        _container = container;
    }

    public string ConnectionString { get; }

    public static async Task<PostgresTestServer> StartAsync(CancellationToken cancellationToken = default)
    {
        var local = Environment.GetEnvironmentVariable("TEST_POSTGRES");
        if (!string.IsNullOrWhiteSpace(local))
        {
            var database = $"auth_test_{Guid.NewGuid():N}";
            var maintenance = new NpgsqlConnectionStringBuilder(local) { Database = "postgres" };

            await using (var connection = new NpgsqlConnection(maintenance.ToString()))
            {
                await connection.OpenAsync(cancellationToken);
                await using var command = new NpgsqlCommand($"CREATE DATABASE \"{database}\"", connection);
                await command.ExecuteNonQueryAsync(cancellationToken);
            }

            var target = new NpgsqlConnectionStringBuilder(local) { Database = database };
            return new PostgresTestServer(target.ToString());
        }

        var container = new PostgreSqlBuilder("postgres:16-alpine").Build();
        await container.StartAsync(cancellationToken);
        return new PostgresTestServer(container.GetConnectionString(), container);
    }

    public async ValueTask DisposeAsync()
    {
        if (_container is not null)
        {
            await _container.DisposeAsync();
            return;
        }

        var target = new NpgsqlConnectionStringBuilder(ConnectionString);
        var database = target.Database;
        target.Database = "postgres";

        await using var connection = new NpgsqlConnection(target.ToString());
        await connection.OpenAsync();
        await using var command = new NpgsqlCommand(
            $"DROP DATABASE IF EXISTS \"{database}\" WITH (FORCE)", connection);
        await command.ExecuteNonQueryAsync();
    }
}
