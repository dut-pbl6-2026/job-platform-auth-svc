using Auth.Core.Entities;
using Auth.Core.OAuth;
using Auth.Infrastructure.Services;
using Auth.Tests.Fixtures;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;

namespace Auth.Tests;

public sealed class McpClientSeederTests(OAuthHost host) : IClassFixture<OAuthHost>, IAsyncLifetime
{
    public Task InitializeAsync() => host.ResetAsync();

    public Task DisposeAsync() => Task.CompletedTask;

    private McpClientSeeder Seeder(McpClientSettings settings, IServiceScopeFactory? scopes = null) => new(
        scopes ?? host.Factory.Services.GetRequiredService<IServiceScopeFactory>(),
        settings,
        NullLogger<McpClientSeeder>.Instance);

    private Task<OAuthClient> ClientAsync() => host.DbAsync(db => db.OAuthClients.SingleAsync());

    [Fact]
    public async Task Seeds_one_confidential_exchange_only_client_however_often_it_runs()
    {
        await host.Factory.Services.GetRequiredService<McpClientSeeder>().SeedAsync();

        var client = await ClientAsync();
        Assert.Equal(RecordingAuthFactory.McpClientId, client.ClientId);
        Assert.Equal([OAuthServerMetadata.TokenExchangeGrant], client.GrantTypeList);
        Assert.Empty(client.RedirectUriList);
        Assert.Equal(OAuthTokenHasher.Hash(RecordingAuthFactory.McpClientSecret), client.ClientSecretHash);
        Assert.Equal(1, await host.DbAsync(db => db.OAuthAuditLogs.CountAsync()));
    }

    [Fact]
    public async Task A_rotated_secret_replaces_the_old_one_and_reactivates_the_client()
    {
        await host.DbAsync(db => db.OAuthClients.ExecuteUpdateAsync(s => s.SetProperty(c => c.IsActive, false)));
        var rotated = new string('r', 40);

        await Seeder(McpClientSettings.Create(RecordingAuthFactory.McpClientId, rotated)).SeedAsync();

        var client = await ClientAsync();
        Assert.True(client.IsActive);
        Assert.Equal(OAuthTokenHasher.Hash(rotated), client.ClientSecretHash);
    }

    [Fact]
    public async Task Does_nothing_without_configuration()
    {
        await host.DbAsync(db => db.OAuthClients.ExecuteDeleteAsync());

        await Seeder(McpClientSettings.Create(null, null)).SeedAsync();

        Assert.Equal(0, await host.DbAsync(db => db.OAuthClients.CountAsync()));
    }

    [Fact]
    public async Task The_startup_service_retries_until_the_database_answers()
    {
        await host.DbAsync(db => db.OAuthClients.ExecuteDeleteAsync());
        var scopes = new FailingOnceScopeFactory(host.Factory.Services.GetRequiredService<IServiceScopeFactory>());
        var seeder = Seeder(
            McpClientSettings.Create(RecordingAuthFactory.McpClientId, RecordingAuthFactory.McpClientSecret), scopes);
        using var service = new McpClientSeedService(
            seeder, NullLogger<McpClientSeedService>.Instance, TimeSpan.FromMilliseconds(10));

        await service.StartAsync(CancellationToken.None);
        await service.ExecuteTask!.WaitAsync(TimeSpan.FromSeconds(30));

        Assert.Equal(2, scopes.Calls);
        Assert.Equal(RecordingAuthFactory.McpClientId, (await ClientAsync()).ClientId);
    }

    private sealed class FailingOnceScopeFactory(IServiceScopeFactory inner) : IServiceScopeFactory
    {
        public int Calls { get; private set; }

        public IServiceScope CreateScope() =>
            ++Calls == 1 ? throw new InvalidOperationException("database not ready") : inner.CreateScope();
    }
}
