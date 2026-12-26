using System.Net;
using Auth.Core.Entities;
using Auth.Tests.Fixtures;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;

namespace Auth.Tests;

public sealed class InternalCompanyMembersTests(OAuthHost host) : IClassFixture<OAuthHost>, IAsyncLifetime
{
    private static string Path(Guid companyId) => $"/api/internal/companies/{companyId}/members";

    public Task InitializeAsync() => host.ResetAsync();

    public Task DisposeAsync() => Task.CompletedTask;

    [Fact]
    public async Task Lists_the_active_recruiters_of_that_company_only()
    {
        var company = Guid.NewGuid();
        var second = await host.SeedUserAsync("Recruiter", company, "Binh Tran");
        var first = await host.SeedUserAsync("Recruiter", company, "An Nguyen");
        var inactive = await host.SeedUserAsync("Recruiter", company, "Inactive");
        await host.DbAsync(db => db.Users.Where(u => u.Id == inactive.Id)
            .ExecuteUpdateAsync(s => s.SetProperty(u => u.IsActive, false)));
        var unverified = await host.SeedUserAsync("Recruiter", company, "Unverified");
        await host.DbAsync(db => db.Users.Where(u => u.Id == unverified.Id)
            .ExecuteUpdateAsync(s => s.SetProperty(u => u.EmailVerifiedAt, (DateTime?)null)));
        await host.SeedUserAsync("User", company, "Candidate");
        await host.SeedUserAsync("Recruiter", Guid.NewGuid(), "Elsewhere");

        var body = await OAuthHost.ReadAsync(
            await host.SendAsync(HttpMethod.Get, Path(company), RecordingAuthFactory.AppCallerInternalToken),
            HttpStatusCode.OK);

        var items = body.GetProperty("items").EnumerateArray().ToArray();
        Assert.Equal([first.Id, second.Id], items.Select(i => i.GetProperty("userId").GetGuid()));
        Assert.Equal("An Nguyen", items[0].GetProperty("fullName").GetString());
        Assert.Equal(first.Email, items[0].GetProperty("email").GetString());
        Assert.Equal(3, items[0].EnumerateObject().Count());
    }

    [Fact]
    public async Task Unknown_company_has_no_members()
    {
        var body = await OAuthHost.ReadAsync(
            await host.SendAsync(HttpMethod.Get, Path(Guid.NewGuid()), RecordingAuthFactory.AppCallerInternalToken),
            HttpStatusCode.OK);

        Assert.Equal(0, body.GetProperty("items").GetArrayLength());
    }

    [Theory]
    [InlineData(null)]
    [InlineData(RecordingAuthFactory.NotifInternalToken)]
    [InlineData(RecordingAuthFactory.JobCallerInternalToken)]
    [InlineData(RecordingAuthFactory.LegacySharedToken)]
    public async Task Rejects_everyone_but_app_svc(string? token)
    {
        var response = await host.SendAsync(HttpMethod.Get, Path(Guid.NewGuid()), token);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Stays_closed_when_no_token_is_configured()
    {
        await using var unconfigured = host.Factory.WithWebHostBuilder(
            builder => builder.UseSetting("AUTH_INTERNAL_TOKEN_FOR_APP", ""));
        using var client = unconfigured.CreateClient();
        client.DefaultRequestHeaders.Add("Authorization", $"Bearer {RecordingAuthFactory.AppCallerInternalToken}");

        var response = await client.GetAsync(Path(Guid.NewGuid()));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }
}
