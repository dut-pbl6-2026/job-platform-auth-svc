namespace Auth.Core.Security;

/// <summary>
/// Free public email providers that cannot be used for company sign-up (AUTH-01-11). The built-in list
/// is always applied; FREE_EMAIL_DOMAINS can add more, never remove one.
/// Keep this list identical to job-svc's <c>WorkEmailDomain.DefaultBlocklist</c>
/// (job-platform-job-svc/src/Job.Core/Companies/WorkEmailDomain.cs): a domain missing on one side lets
/// a company be created or matched on a shared mailbox provider.
/// </summary>
public sealed class WorkEmailPolicy
{
    public static readonly IReadOnlyList<string> DefaultFreeEmailDomains =
    [
        "gmail.com", "googlemail.com", "gmail.com.vn",
        "yahoo.com", "yahoo.com.vn", "ymail.com", "rocketmail.com",
        "outlook.com", "outlook.com.vn", "hotmail.com", "hotmail.com.vn", "live.com", "msn.com",
        "icloud.com", "me.com", "mac.com",
        "aol.com", "proton.me", "protonmail.com", "pm.me",
        "gmx.com", "gmx.net", "mail.com", "zoho.com", "zohomail.com", "yandex.com", "yandex.ru",
        "mail.ru", "qq.com", "163.com", "126.com", "tutanota.com", "tuta.io", "fastmail.com",
    ];

    private readonly HashSet<string> _blocked;

    public WorkEmailPolicy(IEnumerable<string>? additionalDomains = null)
    {
        _blocked = new HashSet<string>(DefaultFreeEmailDomains, StringComparer.OrdinalIgnoreCase);
        if (additionalDomains is null)
            return;
        foreach (var domain in additionalDomains)
        {
            var trimmed = domain.Trim();
            if (trimmed.Length > 0)
                _blocked.Add(trimmed);
        }
    }

    /// <summary>The part after the last '@' of an address that has already been trimmed and lowercased.</summary>
    public static string DomainOf(string normalizedEmail) => normalizedEmail[(normalizedEmail.LastIndexOf('@') + 1)..];

    public bool IsBlockedDomain(string domain) => _blocked.Contains(domain);

    public bool IsWorkEmail(string normalizedEmail) => !IsBlockedDomain(DomainOf(normalizedEmail));
}
