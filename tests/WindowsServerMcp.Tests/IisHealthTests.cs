using WindowsServerMcp.Core.Health;
using WindowsServerMcp.Tools.Iis;
using WindowsServerMcp.Tools.Windows.Certificates;

namespace WindowsServerMcp.Tests;

public sealed class IisHealthTests
{
    private const int ExpiryWarningDays = 21;

    [Fact]
    public void A_site_switched_off_on_purpose_is_not_checked_for_certificates()
    {
        var site = Site("Savage", "Stopped", autoStart: false, Https(Certificate(daysLeft: -100)), HttpsWithNote("Certificate not found in store."));

        Assert.Empty(IisHealthContributor.SiteIssues(site, ExpiryWarningDays));
    }

    [Fact]
    public void A_stopped_site_set_to_start_automatically_still_has_its_certificates_checked()
    {
        var site = Site("Shop", "Stopped", autoStart: true, Https(Certificate(daysLeft: -1)));

        var issues = IisHealthContributor.SiteIssues(site, ExpiryWarningDays).ToList();

        Assert.Collection(issues,
            i => Assert.Equal((HealthSeverity.Warning, "Site 'Shop' is Stopped (it is set to start automatically)."), (i.Severity, i.Message)),
            i => { Assert.Equal(HealthSeverity.Critical, i.Severity); Assert.Contains("EXPIRED", i.Message); });
    }

    [Fact]
    public void A_running_site_not_set_to_start_automatically_still_has_its_certificates_checked()
    {
        var site = Site("Manual", "Started", autoStart: false, Https(Certificate(daysLeft: -5)), Https(Certificate(daysLeft: 3)));

        var issues = IisHealthContributor.SiteIssues(site, ExpiryWarningDays).ToList();

        Assert.Collection(issues,
            i => { Assert.Equal(HealthSeverity.Critical, i.Severity); Assert.Contains("EXPIRED", i.Message); },
            i => { Assert.Equal(HealthSeverity.Warning, i.Severity); Assert.Contains("expires in 3 day(s)", i.Message); });
    }

    [Fact]
    public void A_running_site_with_healthy_certificates_has_no_issues()
    {
        var site = Site("Healthy", "Started", autoStart: true, Https(Certificate(daysLeft: 60)));

        Assert.Empty(IisHealthContributor.SiteIssues(site, ExpiryWarningDays));
    }

    private static IisSiteSummary Site(string name, string state, bool autoStart, params IisBindingInfo[] bindings) =>
        new(1, name, state, autoStart, @"C:\inetpub\wwwroot\" + name, name, bindings, 1, false);

    private static IisBindingInfo Https(CertificateInfo certificate) =>
        new("https", "*:443:example.test", "example.test", 443, "*", "Sni", certificate, null);

    private static IisBindingInfo HttpsWithNote(string note) =>
        new("https", "*:443:other.test", "other.test", 443, "*", "Sni", null, note);

    private static CertificateInfo Certificate(int daysLeft)
    {
        var notAfter = DateTimeOffset.Now.AddDays(daysLeft);
        return new CertificateInfo("AB12", "CN=example.test", "CN=Test CA", null, ["example.test"], notAfter.AddDays(-90), notAfter, daysLeft, true, "WebHosting");
    }
}
