using System.Globalization;
using System.Net;
using Auth.Core.OAuth;

namespace Auth.Api.OAuth;

public sealed record OAuthConsentView(
    string ClientName,
    IReadOnlyList<string> Scopes,
    string ConsentToken,
    string UserName,
    string UserEmail,
    string RedirectUri,
    string SwitchAccountUrl);

public sealed record OAuthErrorView(string Title, string Message, int StatusCode = StatusCodes.Status400BadRequest)
{
    public static readonly OAuthErrorView UnknownClient = new(
        "Không nhận ra ứng dụng", "Ứng dụng này không hợp lệ hoặc đã ngừng hoạt động.");

    public static readonly OAuthErrorView RedirectMismatch = new(
        "Không thể tiếp tục", "Địa chỉ chuyển về (redirect_uri) không khớp với ứng dụng đã đăng ký.");

    public static readonly OAuthErrorView Expired = new(
        "Phiên kết nối đã hết hạn", "Để an toàn, yêu cầu cấp quyền chỉ có hiệu lực trong 5\u00a0phút.");

    public static readonly OAuthErrorView InvalidRequest = new(
        "Yêu cầu không hợp lệ", "Trang này chỉ mở được từ biểu mẫu kết nối ứng dụng.");

    public static readonly OAuthErrorView NotConfigured = new(
        "Tính năng chưa sẵn sàng",
        "Kết nối ứng dụng AI chưa được bật trên máy chủ này.",
        StatusCodes.Status503ServiceUnavailable);

    public static readonly OAuthErrorView Unavailable = new(
        "Tạm thời không thể kết nối",
        "Hệ thống đang gặp sự cố nên chưa thể cấp quyền. Vui lòng thử lại sau ít phút.",
        StatusCodes.Status503ServiceUnavailable);

    public static OAuthErrorView TooManyAttempts(long retryAfterSeconds)
    {
        var minutes = Math.Max(1, (retryAfterSeconds + 59) / 60);
        return new(
            "Bạn đã thử quá nhiều lần",
            $"Vui lòng đợi khoảng {minutes}\u00a0phút rồi thử lại.",
            StatusCodes.Status429TooManyRequests);
    }
}

/// <summary>
/// Server-rendered sign-in, consent and error pages. They run no script and follow the web app's design;
/// every value from a request or a client registration is HTML-encoded.
/// </summary>
public sealed class OAuthPages(string webUrl)
{
    private sealed record Permission(string Scope, string Label, string? Tag = null);

    private const string Changes = "Thay đổi";

    private static readonly (string Title, Permission[] Permissions)[] Groups =
    [
        ("Hồ sơ và CV",
        [
            new(OAuthScopes.ProfileRead, "Xem hồ sơ cá nhân của bạn"),
            new(OAuthScopes.ProfileWrite, "Chỉnh sửa hồ sơ cá nhân của bạn", Changes),
            new(OAuthScopes.CvRead, "Xem CV của bạn"),
            new(OAuthScopes.CvWrite, "Chỉnh sửa CV của bạn", Changes),
            new(OAuthScopes.CvGenerate, "Tạo và xuất CV (PDF, JSON, Markdown)", Changes),
            new(OAuthScopes.FilesRead, "Tải tệp (CV, tài liệu đính kèm)"),
        ]),
        ("Việc làm và ứng tuyển",
        [
            new(OAuthScopes.JobsRead, "Xem tin tuyển dụng"),
            new(OAuthScopes.JobsWrite, "Đăng và quản lý tin tuyển dụng", Changes),
            new(OAuthScopes.CandidateApplicationsRead, "Xem đơn ứng tuyển của bạn"),
            new(OAuthScopes.CandidateApplicationsWrite, "Ứng tuyển và rút đơn", Changes),
            new(OAuthScopes.RecruiterApplicationsRead, "Xem đơn ứng tuyển của công ty"),
            new(OAuthScopes.RecruiterApplicationsWrite, "Xử lý đơn ứng tuyển", Changes),
        ]),
        ("Phỏng vấn",
        [
            new(OAuthScopes.InterviewsRead, "Xem lịch phỏng vấn"),
            new(OAuthScopes.InterviewsWrite, "Quản lý lịch phỏng vấn", Changes),
        ]),
        ("Cộng tác tuyển dụng",
        [
            new(OAuthScopes.CollaborationRead, "Xem dữ liệu cộng tác tuyển dụng"),
            new(OAuthScopes.CollaborationWrite, "Cập nhật dữ liệu cộng tác tuyển dụng", Changes),
        ]),
        ("Email và thông báo",
        [
            new(OAuthScopes.EmailRead, "Đọc email ứng tuyển"),
            new(OAuthScopes.EmailSend, "Gửi email ứng tuyển", "Gửi thay bạn"),
            new(OAuthScopes.NotificationsRead, "Xem thông báo"),
        ]),
    ];

    private readonly string _webUrl = webUrl.TrimEnd('/');

    public string Login(
        OAuthAuthorizationRequest request, string clientName, string? error = null, string? email = null)
    {
        var alert = error is null
            ? ""
            : $"""<div class="alert" role="alert" id="login-error">{Icon(Alert)}<span>{Html(error)}</span></div>""";
        var invalid = error is null ? "" : " aria-invalid=\"true\" aria-describedby=\"login-error\"";

        return Layout("Đăng nhập", $"""
            <main class="card card--split">
              <section class="main" aria-labelledby="title">
                {Brand()}
                <h1 class="title" id="title">Đăng nhập</h1>
                <p class="lead">Để kết nối <strong>{Html(clientName)}</strong> với tài khoản Vialo của bạn.</p>
                {alert}
                <form class="form" method="post" action="/oauth/authorize/login">
                  {Hidden("response_type", request.ResponseType)}
                  {Hidden("client_id", request.ClientId)}
                  {Hidden("redirect_uri", request.RedirectUri)}
                  {Hidden("scope", request.Scope)}
                  {Hidden("state", request.State)}
                  {Hidden("code_challenge", request.CodeChallenge)}
                  {Hidden("code_challenge_method", request.CodeChallengeMethod)}
                  {Hidden("resource", request.Resource)}
                  <div class="field">
                    <label for="email">Email</label>
                    <input class="input" id="email" name="email" type="email" inputmode="email" autocomplete="email" value="{Html(email)}"{invalid} required>
                  </div>
                  <div class="field">
                    <label for="password">Mật khẩu</label>
                    <input class="input" id="password" name="password" type="password" autocomplete="current-password"{invalid} required>
                  </div>
                  <div class="row"><a class="textlink" href="{Html(_webUrl)}/forgot-password">Quên mật khẩu?</a></div>
                  <button type="submit" class="button button--primary">Đăng nhập</button>
                </form>
                <p class="assurance">{Icon(Lock)}<span>{Html(clientName)} không nhìn thấy mật khẩu của bạn.</span></p>
                <p class="footer">Chưa có tài khoản? <a href="{Html(_webUrl)}/register">Tạo tài khoản</a></p>
              </section>
              <aside class="aside" aria-hidden="true">
                <div class="aside-inner">
                  <span class="eyebrow">Kết nối ứng dụng AI</span>
                  <p class="slogan">Trợ lý AI,<br><em>trong tầm kiểm soát.</em></p>
                  <p class="aside-lead">Ứng dụng chỉ làm được những việc bạn cho phép, trong đúng quyền của tài khoản. Bạn thu hồi được bất cứ lúc nào.</p>
                  <div class="board">
                    <p class="board-head">Các bước kết nối</p>
                    <ol>
                      <li class="is-current"><span class="dot"></span>Đăng nhập tài khoản của bạn</li>
                      <li><span class="dot"></span>Xem các quyền được yêu cầu</li>
                      <li><span class="dot"></span>Cho phép hoặc từ chối</li>
                    </ol>
                  </div>
                </div>
              </aside>
            </main>
            """);
    }

    public string Consent(OAuthConsentView view)
    {
        var granted = view.Scopes.ToHashSet(StringComparer.Ordinal);
        // A granted scope must never be hidden, so one without a label is shown by its name.
        var unlabelled = view.Scopes
            .Where(scope => !Groups.Any(group => group.Permissions.Any(p => p.Scope == scope)))
            .Select(scope => new Permission(scope, scope))
            .ToArray();
        var groups = string.Concat(Groups
            .Append((Title: "Quyền khác", Permissions: unlabelled))
            .Select(group => (group.Title, Items: group.Permissions.Where(p => granted.Contains(p.Scope)).ToList()))
            .Where(group => group.Items.Count > 0)
            .Select((group, index) => $"""
                <section class="group" aria-labelledby="group-{index}">
                  <h2 id="group-{index}">{Html(group.Title)}</h2>
                  <ul>{string.Concat(group.Items.Select(Row))}</ul>
                </section>
                """));

        return Layout("Cho phép truy cập", $"""
            <main class="card card--narrow">
              <div class="main">
                {Brand()}
                <div class="consent-head">
                  <div class="handshake" aria-hidden="true">
                    <span class="app-avatar">{Html(Initial(view.ClientName))}</span>
                    <span class="link-line">{Icon(Arrows)}</span>
                    <img src="{OAuthPageAssets.Url("vialo-icon.svg")}" width="56" height="56" alt="">
                  </div>
                  <h1 class="heading">{Html(view.ClientName)} muốn truy&nbsp;cập tài&nbsp;khoản của&nbsp;bạn</h1>
                </div>
                <div class="account">
                  <p class="account-text">
                    <span>Đang đăng nhập bằng</span>
                    <strong>{Html(view.UserName)}</strong>
                    <small>{Html(view.UserEmail).Replace("@", "<wbr>@")}</small>
                  </p>
                  <a class="textlink" href="{Html(view.SwitchAccountUrl)}">Đổi tài khoản</a>
                </div>
                <p class="intro">Ứng dụng này sẽ có thể:</p>
                {groups}
                <div class="note">
                  <p>Bạn có thể thu hồi quyền truy cập bất cứ lúc nào trong Cài đặt → Ứng dụng đã kết nối.</p>
                  <p>Tên ứng dụng do ứng dụng tự khai báo. Chỉ cho phép nếu chính bạn vừa bắt đầu kết nối. Sau khi chọn, bạn được chuyển về <strong>{Html(Destination(view.RedirectUri))}</strong>.</p>
                </div>
                <form class="actions" method="post" action="/oauth/authorize/decision">
                  {Hidden("consent_token", view.ConsentToken)}
                  <button type="submit" name="decision" value="allow" class="button button--primary">Cho phép</button>
                  <button type="submit" name="decision" value="deny" class="button button--secondary">Từ chối</button>
                </form>
              </div>
            </main>
            """);
    }

    public OAuthPageResult Error(OAuthErrorView error) => new(Layout(error.Title, $"""
        <main class="card card--narrow card--state">
          <div class="main">
            {Brand()}
            <div class="state">
              <span class="state-icon">{Icon(Alert, 28)}</span>
              <h1 class="heading">{Html(error.Title)}</h1>
              <p class="lead" role="alert">{Html(error.Message)}</p>
              <p class="state-hint">Hãy đóng trang này rồi kết nối lại từ ứng dụng AI của bạn.</p>
            </div>
          </div>
        </main>
        """), error.StatusCode);

    private static string Row(Permission permission)
    {
        var tag = permission.Tag is null ? "" : $"""<span class="tag">{Html(permission.Tag)}</span>""";
        return $"""<li>{Icon(Check)}<span class="perm">{Html(permission.Label)}</span>{tag}</li>""";
    }

    private string Brand() => $"""
        <a class="brand" href="{Html(_webUrl)}/"><picture>
          <source srcset="{OAuthPageAssets.Url("vialo-logo-on-dark.svg")}" media="(prefers-color-scheme: dark)">
          <img src="{OAuthPageAssets.Url("vialo-logo.svg")}" width="107" height="34" alt="Vialo">
        </picture></a>
        """;

    private static string Initial(string name)
    {
        var elements = StringInfo.GetTextElementEnumerator(name.Trim());
        return elements.MoveNext() ? elements.GetTextElement().ToUpperInvariant() : "?";
    }

    private static string Destination(string redirectUri)
    {
        if (!Uri.TryCreate(redirectUri, UriKind.Absolute, out var uri))
            return redirectUri;

        return uri.IsLoopback ? "ứng dụng trên thiết bị này" : uri.Authority;
    }

    private const string Check = """<path d="M5 12.5l4.5 4.5L19 7.5"/>""";
    private const string Alert = """<path d="M12 3.5l9 16H3z"/><path d="M12 10v4.2M12 17.2v.1"/>""";
    private const string Lock = """<rect x="5" y="10.5" width="14" height="10" rx="1.5"/><path d="M8 10.5V8a4 4 0 0 1 8 0v2.5"/>""";
    private const string Arrows = """<path d="M5 9h13M15 5.5L18.5 9 15 12.5M19 15H6M9 11.5L5.5 15 9 18.5"/>""";

    private static string Icon(string paths, int size = 16) =>
        $"""<svg width="{size}" height="{size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{paths}</svg>""";

    private static string Hidden(string name, string? value) =>
        $"""<input type="hidden" name="{Html(name)}" value="{Html(value)}">""";

    private static string Html(string? value) => WebUtility.HtmlEncode(value ?? "");

    private static string Layout(string title, string body) => $"""
        <!DOCTYPE html>
        <html lang="vi">
        <head>
          <meta charset="utf-8">
          <meta name="viewport" content="width=device-width, initial-scale=1">
          <meta name="referrer" content="no-referrer">
          <title>{Html(title)} · Vialo</title>
          <link rel="icon" href="{OAuthPageAssets.Url("vialo-favicon.svg")}" type="image/svg+xml">
          <link rel="stylesheet" href="{OAuthPageAssets.Url("oauth.css")}">
        </head>
        <body>
        {body}
        </body>
        </html>
        """;
}
