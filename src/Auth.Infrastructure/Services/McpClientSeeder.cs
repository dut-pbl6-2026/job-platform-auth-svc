using Auth.Core.Entities;
using Auth.Core.OAuth;
using Auth.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Auth.Infrastructure.Services;

/// <summary>
/// Pre-registers the MCP server's confidential client (MCP-AUTH-03) and keeps it equal to the configuration,
/// so a rotated secret takes effect on restart.
/// </summary>
public sealed class McpClientSeeder(
    IServiceScopeFactory scopeFactory,
    McpClientSettings settings,
    ILogger<McpClientSeeder> logger)
{
    public async Task SeedAsync(CancellationToken ct = default)
    {
        if (!settings.IsConfigured)
            return;

        using var scope = scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthDbContext>();
        var client = await db.OAuthClients.FirstOrDefaultAsync(c => c.ClientId == settings.ClientId, ct);
        string[] grantTypes = [OAuthServerMetadata.TokenExchangeGrant];

        if (client is null)
        {
            db.OAuthClients.Add(new OAuthClient(
                settings.ClientId!, McpClientSettings.ClientName, [], grantTypes, OAuthScopes.All, settings.SecretHash));
            db.OAuthAuditLogs.Add(new OAuthAuditLog(OAuthAuditEvents.ClientRegistered, settings.ClientId!));
        }
        else if (!client.Reconfigure(McpClientSettings.ClientName, grantTypes, OAuthScopes.All, settings.SecretHash!))
        {
            return;
        }

        await db.SaveChangesAsync(ct);
        logger.LogInformation("Seeded pre-registered OAuth client {ClientId}", settings.ClientId);
    }
}

/// <summary>Seeds at startup, retrying until the database is migrated and reachable.</summary>
public sealed class McpClientSeedService(
    McpClientSeeder seeder, ILogger<McpClientSeedService> logger, TimeSpan? retryDelay = null) : BackgroundService
{
    private readonly TimeSpan _retryDelay = retryDelay ?? TimeSpan.FromSeconds(10);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await seeder.SeedAsync(stoppingToken);
                return;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "Seeding the pre-registered OAuth client failed; retrying");
                await Task.Delay(_retryDelay, stoppingToken);
            }
        }
    }
}
