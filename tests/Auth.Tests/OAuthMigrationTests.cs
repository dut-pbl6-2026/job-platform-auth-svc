using Auth.Infrastructure.Data;
using Auth.Tests.Fixtures;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Auth.Tests;

public class OAuthMigrationTests
{
    [Fact]
    public async Task OAuth_migrations_roll_back_and_apply_again()
    {
        await using var server = await PostgresTestServer.StartAsync();
        await using var db = new AuthDbContext(
            new DbContextOptionsBuilder<AuthDbContext>().UseNpgsql(server.ConnectionString).Options);
        var migrator = db.GetService<IMigrator>();
        await migrator.MigrateAsync();

        await migrator.MigrateAsync("AddPendingCompanySignups");
        Assert.Equal(2, (await db.Database.GetPendingMigrationsAsync()).Count());

        await migrator.MigrateAsync();
        Assert.Empty(await db.Database.GetPendingMigrationsAsync());
        Assert.Equal(0, await db.OAuthAuditLogs.CountAsync());
    }
}
