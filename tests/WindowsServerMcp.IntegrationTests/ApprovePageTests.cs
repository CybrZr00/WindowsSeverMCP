using System.Globalization;
using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.Mvc.Routing;
using Microsoft.AspNetCore.Mvc.ViewFeatures;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Logging.Abstractions;
using WindowsServerMcp.Core.Approvals;
using WindowsServerMcp.Core.Audit;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Policy;
using WindowsServerMcp.Core.Storage;
using WindowsServerMcp.Host;
using WindowsServerMcp.Host.Pages;
using WindowsServerMcp.Tests;

namespace WindowsServerMcp.IntegrationTests;

/// <summary>The approval page's decision rules, exercised on the page model directly.</summary>
public sealed class ApprovePageTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("smcp-approve-").FullName;
    private readonly ManualTime _time = new(new DateTimeOffset(2026, 11, 22, 14, 0, 0, TimeSpan.Zero));
    private readonly ApprovalStore _store;
    private readonly ServerMcpOptions _options = TestOptions.Create();

    public ApprovePageTests() => _store = new ApprovalStore(new ServerMcpDatabase(Path.Combine(_directory, "db.sqlite")));

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        Directory.Delete(_directory, recursive: true);
    }

    private string Pending(string ownerSubject = "owner-sub")
    {
        var id = Guid.NewGuid().ToString("N");
        _store.Add(new ApprovalRecord(id, "ABCD-EFGH", "dev-1", "laptop", ownerSubject, "Mark", "10.0.0.5", "fs_write", RiskTier.Write, "hash", "path=x",
            "Replace x", "Change x", "--- a\n+++ b", null, _time.Now, _time.Now.AddMinutes(10), ApprovalStatus.Pending,
            null, null, null, null, null, null, false));
        return id;
    }

    private ApproveModel Model(string subject = "owner-sub", string[]? amr = null, TimeSpan? signedInAgo = null)
    {
        var claims = new List<Claim>
        {
            new("sub", subject),
            new("name", "Mark"),
            new("role", "ServerMcpAdmin"),
            new(AdminClaims.AuthTime, (_time.Now - (signedInAgo ?? TimeSpan.FromMinutes(1))).ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture)),
        };
        claims.AddRange((amr ?? ["pwd", "mfa"]).Select(m => new Claim(AdminClaims.Amr, m)));
        var http = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity(claims, "test", "name", "role")) };

        return new ApproveModel(_store, new StaticOptionsMonitor<ServerMcpOptions>(_options), new SecurityEventLog(NullLoggerFactory.Instance), _time)
        {
            PageContext = new PageContext(new ActionContext(http, new RouteData(), new PageActionDescriptor())),
            TempData = new TempDataDictionary(http, new NoTempData()),
            Url = new FakeUrlHelper(),
        };
    }

    [Fact]
    public void The_owner_with_a_fresh_2fa_sign_in_approves()
    {
        var id = Pending();
        Model().OnPostApprove(id);

        var record = _store.Get(id)!;
        Assert.Equal(ApprovalStatus.Approved, record.Status);
        Assert.Equal("pwd,mfa", record.DecidedAmr);
        Assert.Equal(_time.Now.AddMinutes(10), record.ExpiresUtc); // ApprovedMinutes window
    }

    [Fact]
    public void A_sign_in_without_2fa_cannot_approve_but_can_deny()
    {
        var id = Pending();
        var model = Model(amr: ["pwd"]);
        model.OnPostApprove(id);
        Assert.Equal(ApprovalStatus.Pending, _store.Get(id)!.Status);
        Assert.Contains("two-factor", model.Message, StringComparison.Ordinal);

        Model(amr: ["pwd"]).OnPostDeny(id);
        Assert.Equal(ApprovalStatus.Denied, _store.Get(id)!.Status);
    }

    [Fact]
    public void Mfa_requirement_can_be_switched_off()
    {
        _options.Approvals.RequireMfa = false;
        var id = Pending();
        Model(amr: []).OnPostApprove(id);

        Assert.Equal(ApprovalStatus.Approved, _store.Get(id)!.Status);
    }

    [Fact]
    public void Someone_else_cannot_decide_a_device_owners_request()
    {
        var id = Pending();
        Model(subject: "intruder").OnPostApprove(id);
        Model(subject: "intruder").OnPostDeny(id);

        Assert.Equal(ApprovalStatus.Pending, _store.Get(id)!.Status);
    }

    [Fact]
    public void Development_key_requests_can_be_decided_by_any_administrator()
    {
        var id = Pending(ownerSubject: WindowsServerMcp.Core.Security.DevKeyValidator.DevSubject);
        Model(subject: "any-admin").OnPostApprove(id);

        Assert.Equal(ApprovalStatus.Approved, _store.Get(id)!.Status);
    }

    [Fact]
    public void A_stale_sign_in_is_sent_back_to_the_sts()
    {
        var id = Pending();
        var result = Model(signedInAgo: TimeSpan.FromMinutes(20)).OnPostApprove(id);

        var challenge = Assert.IsType<ChallengeResult>(result);
        Assert.Equal([AdminAuthentication.OidcScheme], challenge.AuthenticationSchemes);
        Assert.Equal(ApprovalStatus.Pending, _store.Get(id)!.Status);
    }

    [Fact]
    public void An_expired_request_cannot_be_approved()
    {
        var id = Pending();
        _time.Advance(TimeSpan.FromMinutes(11));
        var model = Model();
        model.OnPostApprove(id);

        Assert.Equal(ApprovalStatus.Pending, _store.Get(id)!.Status); // stored status unchanged...
        Assert.Equal(ApprovalStatus.Expired, _store.Get(id)!.EffectiveStatus(_time.Now)); // ...but effectively expired
        Assert.Contains("expired", model.Message, StringComparison.Ordinal);
    }

    private sealed class NoTempData : ITempDataProvider
    {
        public IDictionary<string, object> LoadTempData(HttpContext context) => new Dictionary<string, object>();

        public void SaveTempData(HttpContext context, IDictionary<string, object> values)
        {
        }
    }

    private sealed class FakeUrlHelper : IUrlHelper
    {
        public ActionContext ActionContext { get; } = new(new DefaultHttpContext(), new RouteData(), new ActionDescriptor());

        public string? Action(UrlActionContext actionContext) => "/";

        public string? Content(string? contentPath) => contentPath;

        public bool IsLocalUrl(string? url) => true;

        public string? Link(string? routeName, object? values) => "/";

        public string? RouteUrl(UrlRouteContext routeContext) => "/approve/x";
    }
}
