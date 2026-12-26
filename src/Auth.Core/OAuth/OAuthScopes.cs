using System.Collections.Frozen;

namespace Auth.Core.OAuth;

public static class OAuthScopes
{
    public const string ProfileRead = "profile:read";
    public const string ProfileWrite = "profile:write";
    public const string CvRead = "cv:read";
    public const string CvWrite = "cv:write";
    public const string CvGenerate = "cv:generate";
    public const string JobsRead = "jobs:read";
    public const string JobsWrite = "jobs:write";
    public const string CandidateApplicationsRead = "applications:candidate:read";
    public const string CandidateApplicationsWrite = "applications:candidate:write";
    public const string RecruiterApplicationsRead = "applications:recruiter:read";
    public const string RecruiterApplicationsWrite = "applications:recruiter:write";
    public const string CollaborationRead = "collaboration:read";
    public const string CollaborationWrite = "collaboration:write";
    public const string InterviewsRead = "interviews:read";
    public const string InterviewsWrite = "interviews:write";
    public const string EmailRead = "email:read";
    public const string EmailSend = "email:send";
    public const string FilesRead = "files:read";
    public const string NotificationsRead = "notifications:read";

    public const string CandidateRole = "User";
    public const string RecruiterRole = "Recruiter";
    public const string AdminRole = "Admin";

    public static readonly IReadOnlyList<string> All =
    [
        ProfileRead,
        ProfileWrite,
        CvRead,
        CvWrite,
        CvGenerate,
        JobsRead,
        JobsWrite,
        CandidateApplicationsRead,
        CandidateApplicationsWrite,
        RecruiterApplicationsRead,
        RecruiterApplicationsWrite,
        CollaborationRead,
        CollaborationWrite,
        InterviewsRead,
        InterviewsWrite,
        EmailRead,
        EmailSend,
        FilesRead,
        NotificationsRead,
    ];

    private static readonly FrozenSet<string> Known = All.ToFrozenSet(StringComparer.Ordinal);

    private static readonly FrozenSet<string> Candidate = new[]
    {
        ProfileRead, ProfileWrite, CvRead, CvWrite, CvGenerate, JobsRead,
        CandidateApplicationsRead, CandidateApplicationsWrite, InterviewsRead, EmailRead, EmailSend,
        FilesRead, NotificationsRead,
    }.ToFrozenSet(StringComparer.Ordinal);

    private static readonly FrozenSet<string> Recruiter = new[]
    {
        ProfileRead, ProfileWrite, JobsRead, JobsWrite, RecruiterApplicationsRead,
        RecruiterApplicationsWrite, CollaborationRead, CollaborationWrite, InterviewsRead,
        InterviewsWrite, EmailRead, EmailSend, FilesRead, NotificationsRead,
    }.ToFrozenSet(StringComparer.Ordinal);

    private static readonly FrozenSet<string> None = Array.Empty<string>().ToFrozenSet(StringComparer.Ordinal);

    public static bool IsKnown(string? scope) => scope is not null && Known.Contains(scope);

    public static IReadOnlySet<string> ForRole(string? role) => role switch
    {
        CandidateRole => Candidate,
        RecruiterRole => Recruiter,
        _ => None,
    };

    public static IReadOnlyList<string> Parse(string? spaceDelimited) =>
        string.IsNullOrWhiteSpace(spaceDelimited)
            ? []
            : spaceDelimited.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
}
