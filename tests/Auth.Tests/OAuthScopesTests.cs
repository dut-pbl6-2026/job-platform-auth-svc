using Auth.Core.OAuth;
using Xunit;

namespace Auth.Tests;

public class OAuthScopesTests
{
    [Fact]
    public void Admin_HasNoMcpScopes()
    {
        Assert.Empty(OAuthScopes.ForRole(OAuthScopes.AdminRole));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("Employer")]
    public void UnknownRole_HasNoMcpScopes(string? role)
    {
        Assert.Empty(OAuthScopes.ForRole(role));
    }

    [Fact]
    public void Candidate_HasCandidateScopesOnly()
    {
        var scopes = OAuthScopes.ForRole(OAuthScopes.CandidateRole);

        Assert.Contains(OAuthScopes.CvGenerate, scopes);
        Assert.Contains(OAuthScopes.CandidateApplicationsWrite, scopes);
        Assert.Contains(OAuthScopes.InterviewsRead, scopes);
        Assert.DoesNotContain(OAuthScopes.InterviewsWrite, scopes);
        Assert.DoesNotContain(OAuthScopes.CollaborationWrite, scopes);
        Assert.DoesNotContain(OAuthScopes.RecruiterApplicationsRead, scopes);
    }

    [Fact]
    public void Recruiter_HasRecruiterScopesOnly()
    {
        var scopes = OAuthScopes.ForRole(OAuthScopes.RecruiterRole);

        Assert.Contains(OAuthScopes.CollaborationWrite, scopes);
        Assert.Contains(OAuthScopes.InterviewsWrite, scopes);
        Assert.DoesNotContain(OAuthScopes.CvGenerate, scopes);
        Assert.DoesNotContain(OAuthScopes.CandidateApplicationsWrite, scopes);
    }

    [Fact]
    public void EveryRoleScope_IsKnown()
    {
        foreach (var role in new[] { OAuthScopes.CandidateRole, OAuthScopes.RecruiterRole })
            Assert.All(OAuthScopes.ForRole(role), scope => Assert.True(OAuthScopes.IsKnown(scope)));
    }

    [Fact]
    public void Parse_SplitsAndDropsEmptyEntries()
    {
        Assert.Equal(["profile:read", "cv:generate"], OAuthScopes.Parse(" profile:read  cv:generate "));
        Assert.Empty(OAuthScopes.Parse(null));
        Assert.Empty(OAuthScopes.Parse("   "));
    }
}
