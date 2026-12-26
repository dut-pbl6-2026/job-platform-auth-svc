using Auth.Core.Security;
using Xunit;

namespace Auth.Tests;

public class WorkEmailPolicyTests
{
    // Same list as job-svc's WorkEmailDomain; both services must block the same providers.
    public static TheoryData<string> FreeProviders => new()
    {
        "gmail.com", "googlemail.com", "gmail.com.vn",
        "yahoo.com", "yahoo.com.vn", "ymail.com", "rocketmail.com",
        "outlook.com", "outlook.com.vn", "hotmail.com", "hotmail.com.vn", "live.com", "msn.com",
        "icloud.com", "me.com", "mac.com",
        "aol.com", "proton.me", "protonmail.com", "pm.me",
        "gmx.com", "gmx.net", "mail.com", "zoho.com", "zohomail.com", "yandex.com", "yandex.ru",
        "mail.ru", "qq.com", "163.com", "126.com", "tutanota.com", "tuta.io", "fastmail.com",
    };

    [Theory]
    [MemberData(nameof(FreeProviders))]
    public void Free_provider_is_not_a_work_email(string domain)
    {
        var policy = new WorkEmailPolicy();

        Assert.False(policy.IsWorkEmail($"someone@{domain}"));
    }

    [Fact]
    public void Matching_ignores_case()
    {
        Assert.True(new WorkEmailPolicy().IsBlockedDomain("Yahoo.COM.vn"));
    }

    [Fact]
    public void Company_domain_is_a_work_email()
    {
        Assert.True(new WorkEmailPolicy().IsWorkEmail("hr@acme.example"));
    }

    [Fact]
    public void Configured_domains_are_added_to_the_built_in_list()
    {
        var policy = new WorkEmailPolicy(["freemail.example"]);

        Assert.False(policy.IsWorkEmail("a@freemail.example"));
        Assert.False(policy.IsWorkEmail("a@gmail.com"));
    }
}
