using System.Net;
using WindowsServerMcp.Host;

namespace WindowsServerMcp.IntegrationTests;

public sealed class AdminSignInTests : IClassFixture<PairingFactory>
{
    private static readonly DateTimeOffset Now = new(2026, 11, 22, 14, 0, 0, TimeSpan.Zero);

    private readonly PairingFactory _factory;

    public AdminSignInTests(PairingFactory factory) => _factory = factory;

    private static string Unix(DateTimeOffset at) => at.ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture);

    [Theory]
    [InlineData(0, true)]      // just logged in
    [InlineData(-299, true)]   // inside the 5-minute window
    [InlineData(-301, false)]  // a remembered session, not a fresh login
    [InlineData(60, true)]     // small clock skew
    [InlineData(600, false)]   // in the future: reject
    public void Fresh_sign_in_window(int offsetSeconds, bool expected) =>
        Assert.Equal(expected, AdminAuthentication.IsFreshSignIn(Unix(Now.AddSeconds(offsetSeconds)), Now, AdminAuthentication.FreshSignInWindow));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("yesterday")]
    [InlineData("-5")]
    public void Missing_or_garbled_auth_time_is_never_fresh(string? authTime) =>
        Assert.False(AdminAuthentication.IsFreshSignIn(authTime, Now, AdminAuthentication.FreshSignInWindow));

    [Fact]
    public async Task A_failed_callback_lands_on_the_error_page_instead_of_throwing()
    {
        using var http = _factory.CreateHttpClient(remoteIp: "203.0.113.70");
        using var response = await http.GetAsync("/signin-oidc?error=access_denied&state=not-a-real-state", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith("/signin-error?error=", response.Headers.Location!.OriginalString, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Error_page_explains_known_codes_and_never_echoes_free_text()
    {
        var ct = TestContext.Current.CancellationToken;
        using var http = _factory.CreateHttpClient(remoteIp: "203.0.113.71");

        var stale = await http.GetStringAsync("/signin-error?error=stale_login", ct);
        Assert.Contains("fresh sign-in", stale, StringComparison.Ordinal);

        var hostile = await http.GetStringAsync("/signin-error?error=%3Cscript%3Ealert(1)%3C%2Fscript%3E", ct);
        Assert.DoesNotContain("<script>alert", hostile, StringComparison.Ordinal);
        Assert.Contains("signin_failed", hostile, StringComparison.Ordinal);
    }
}
