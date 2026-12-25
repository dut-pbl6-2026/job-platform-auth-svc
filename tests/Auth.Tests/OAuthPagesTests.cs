using System.Net;
using System.Text.RegularExpressions;
using Auth.Api.OAuth;
using Auth.Core.OAuth;
using Auth.Tests.Fixtures;
using Microsoft.AspNetCore.Hosting;

namespace Auth.Tests;

/// <summary>The sign-in, consent and error pages a person sees while connecting an agent.</summary>
public sealed class OAuthPagesTests(OAuthHost host) : IClassFixture<OAuthHost>, IAsyncLifetime
{
    public Task InitializeAsync() => host.ResetAsync();

    public Task DisposeAsync() => Task.CompletedTask;

    private Task<HttpResponseMessage> AuthorizeAsync(string clientId, Action<Dictionary<string, string>>? change = null)
    {
        var parameters = OAuthHost.AuthorizeParameters(clientId, "profile:read");
        change?.Invoke(parameters);
        return host.Client.GetAsync("/oauth/authorize?" + string.Join('&', parameters.Select(
            pair => $"{pair.Key}={Uri.EscapeDataString(pair.Value)}")));
    }

    private static async Task<string> PageAsync(HttpResponseMessage response, HttpStatusCode status)
    {
        var html = await response.Content.ReadAsStringAsync();
        Assert.True(response.StatusCode == status, $"{response.StatusCode}: {html}");
        Assert.Equal("text/html; charset=utf-8", response.Content.Headers.ContentType!.ToString());
        Assert.True(response.Headers.CacheControl!.NoStore);
        Assert.Equal(
            OAuthPageResult.ContentSecurityPolicy,
            Assert.Single(response.Headers.GetValues("Content-Security-Policy")));
        Assert.Contains("<html lang=\"vi\">", html);
        Assert.DoesNotContain("<script", html);
        Assert.DoesNotContain("style=", html);
        Assert.Contains("· Vialo</title>", WebUtility.HtmlDecode(html));
        Assert.Contains("alt=\"Vialo\"", html);
        Assert.DoesNotMatch("(?i)job ?platform", html);
        Assert.All(
            Regex.Matches(html, "(?:src|srcset|href)=\"(/oauth/assets/[^\"]+)\""),
            match => Assert.Contains($"?v={OAuthPageAssets.Version}", match.Groups[1].Value));
        return WebUtility.HtmlDecode(html);
    }

    [Fact]
    public async Task Sign_in_names_the_app_and_links_back_to_the_web_app()
    {
        var clientId = await host.RegisterClientAsync(name: "Trợ lý CV");

        var page = await PageAsync(await AuthorizeAsync(clientId), HttpStatusCode.OK);

        Assert.Contains("Trợ lý CV", page);
        Assert.Matches("href=\"[^\"]+/forgot-password\"", page);
        Assert.Matches("href=\"[^\"]+/register\"", page);
        Assert.DoesNotContain("aria-invalid", page);
    }

    [Fact]
    public async Task A_failed_sign_in_keeps_the_email_and_marks_the_fields()
    {
        var user = await host.SeedUserAsync();
        var clientId = await host.RegisterClientAsync();
        var form = OAuthHost.AuthorizeParameters(clientId, "profile:read");
        form["email"] = user.Email;
        form["password"] = "Wrong-Passw0rd";

        var response = await host.Client.PostAsync("/oauth/authorize/login", new FormUrlEncodedContent(form));

        var page = await PageAsync(response, HttpStatusCode.OK);
        Assert.Contains("role=\"alert\"", page);
        Assert.Contains($"value=\"{user.Email}\"", page);
        Assert.Contains("aria-invalid=\"true\"", page);
        Assert.DoesNotContain("Wrong-Passw0rd", page);
    }

    [Fact]
    public async Task Consent_shows_the_account_the_destination_and_a_way_to_switch()
    {
        var user = await host.SeedUserAsync(fullName: "Nguyễn Thị Minh Khai");
        var clientId = await host.RegisterClientAsync(name: "<img src=x onerror=alert(1)>");

        var response = await host.SignInAsync(clientId, user, "profile:read email:send");
        var raw = await response.Content.ReadAsStringAsync();
        var page = await PageAsync(response, HttpStatusCode.OK);

        Assert.DoesNotContain("<img src=x", raw);
        Assert.Contains("Nguyễn Thị Minh Khai", page);
        Assert.Contains(user.Email, page.Replace("<wbr>", ""));
        Assert.Contains("<strong>agent.example.test</strong>", page);
        Assert.Contains("Gửi thay bạn", page);
        Assert.Contains("value=\"allow\" class=\"button button--primary\"", page);
        Assert.Contains("value=\"deny\" class=\"button button--secondary\"", page);

        var switchUrl = Regex.Match(page, "href=\"(/oauth/authorize\\?[^\"]+)\"").Groups[1].Value;
        await PageAsync(await host.Client.GetAsync(switchUrl), HttpStatusCode.OK);
    }

    [Fact]
    public void Every_scope_has_a_plain_language_row_and_an_unknown_one_is_still_shown()
    {
        var pages = new OAuthPages("https://jobs.test");

        var page = pages.Consent(new OAuthConsentView(
            "Agent", [.. OAuthScopes.All, "future:scope"], "token", "A", "a@b.test",
            "http://127.0.0.1:5555/cb", "/oauth/authorize"));

        Assert.Equal(OAuthScopes.All.Count + 1, Regex.Matches(page, "class=\"perm\"").Count);
        Assert.All(OAuthScopes.All, scope => Assert.DoesNotContain(scope, page));
        Assert.Contains("future:scope", page);
    }

    [Theory]
    [InlineData("client_id", "nope")]
    [InlineData("redirect_uri", "https://elsewhere.test/cb")]
    public async Task A_request_that_cannot_be_redirected_gets_an_error_page(string parameter, string value)
    {
        var clientId = await host.RegisterClientAsync();

        var response = await AuthorizeAsync(clientId, p => p[parameter] = value);

        Assert.Contains("state-hint", await PageAsync(response, HttpStatusCode.BadRequest));
    }

    [Fact]
    public async Task An_expired_approval_says_so()
    {
        var page = await PageAsync(await host.DecideAsync("expired"), HttpStatusCode.BadRequest);

        Assert.Contains("Phiên kết nối đã hết hạn", page);
    }

    [Theory]
    [InlineData("/oauth/authorize/login")]
    [InlineData("/oauth/authorize/decision")]
    public async Task A_body_that_is_not_a_form_gets_an_error_page(string path)
    {
        var response = await host.Client.PostAsync(path, new StringContent("{}"));

        Assert.Contains("Yêu cầu không hợp lệ", await PageAsync(response, HttpStatusCode.BadRequest));
    }

    [Fact]
    public async Task Too_many_sign_ins_get_a_page_with_the_wait()
    {
        var user = await host.SeedUserAsync();
        var clientId = await host.RegisterClientAsync();
        for (var attempt = 0; attempt < 10; attempt++)
            await host.SignInAsync(clientId, user, "profile:read");

        var response = await host.SignInAsync(clientId, user, "profile:read");

        var page = await PageAsync(response, HttpStatusCode.TooManyRequests);
        Assert.Matches("đợi khoảng \\d+\u00a0phút", page);
        Assert.NotNull(response.Headers.RetryAfter);
    }

    [Fact]
    public async Task An_unconfigured_server_says_so()
    {
        await using var unconfigured = host.Factory.WithWebHostBuilder(
            builder => builder.UseSetting("MCP_RESOURCE_URL", ""));
        using var client = unconfigured.CreateClient();

        var page = await PageAsync(
            await client.GetAsync("/oauth/authorize"), HttpStatusCode.ServiceUnavailable);

        Assert.Contains("Tính năng chưa sẵn sàng", page);
    }

    [Theory]
    [InlineData("oauth.css", "text/css")]
    [InlineData("vialo-favicon.svg", "image/svg+xml")]
    [InlineData("vialo-icon.svg", "image/svg+xml")]
    [InlineData("vialo-logo.svg", "image/svg+xml")]
    [InlineData("vialo-logo-on-dark.svg", "image/svg+xml")]
    [InlineData("be-vietnam-pro-400-vietnamese.woff2", "font/woff2")]
    [InlineData("OFL.txt", "text/plain")]
    public async Task Assets_are_served_from_this_origin_and_cached(string name, string contentType)
    {
        var response = await host.Client.GetAsync($"{OAuthPageAssets.BasePath}/{name}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(contentType, response.Content.Headers.ContentType!.MediaType);
        Assert.Equal(TimeSpan.FromDays(365), response.Headers.CacheControl!.MaxAge);
    }

    [Fact]
    public async Task The_stylesheet_only_refers_to_embedded_files()
    {
        var css = await host.Client.GetStringAsync($"{OAuthPageAssets.BasePath}/oauth.css");

        var references = Regex.Matches(css, "url\\(\"?([^\")]+)\"?\\)").Select(m => m.Groups[1].Value).ToArray();
        Assert.Equal(12, references.Length);
        Assert.All(references, reference => Assert.Contains(reference, OAuthPageAssets.Names));
        Assert.Equal(HttpStatusCode.NotFound,
            (await host.Client.GetAsync($"{OAuthPageAssets.BasePath}/missing.css")).StatusCode);
    }
}
