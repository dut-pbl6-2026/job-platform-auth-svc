using Auth.Core.Entities;
using Auth.Infrastructure.Services;
using MimeKit;

namespace Auth.Tests;

public class EmailBrandingTests
{
    public static IEnumerable<object[]> Kinds => Enum.GetValues<EmailKind>().Select(kind => new object[] { kind });

    [Theory]
    [MemberData(nameof(Kinds))]
    public void Every_email_is_sent_as_Vialo(EmailKind kind)
    {
        var message = EmailOutboxMessage.Create(kind, "user@example.test", DateTime.UtcNow, "https://vialo.test/x");

        var mime = SmtpEmailSender.Compose(message, "Job Platform <no-reply@example.test>");

        var sender = Assert.IsType<MailboxAddress>(Assert.Single(mime.From));
        Assert.Equal("Vialo", sender.Name);
        Assert.Equal("no-reply@example.test", sender.Address);
        Assert.EndsWith("— Vialo", mime.Subject);
        foreach (var text in new[] { mime.Subject, mime.HtmlBody, mime.TextBody })
            Assert.DoesNotMatch("(?i)job[- ]?platform|the platform|platform support", text);
    }

    [Fact]
    public void Configured_sender_name_overrides_the_default_display_name()
    {
        var message = EmailOutboxMessage.Create(EmailKind.EmailVerification, "user@example.test", DateTime.UtcNow, "https://vialo.test/x");

        var mime = SmtpEmailSender.Compose(message, "no-reply@example.test", "Vialo Tuyển dụng");

        var sender = Assert.IsType<MailboxAddress>(Assert.Single(mime.From));
        Assert.Equal("Vialo Tuyển dụng", sender.Name);
        Assert.Equal("no-reply@example.test", sender.Address);
    }
}
