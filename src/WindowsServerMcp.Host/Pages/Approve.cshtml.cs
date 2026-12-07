using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Options;
using WindowsServerMcp.Core;
using WindowsServerMcp.Core.Approvals;
using WindowsServerMcp.Core.Audit;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Storage;

namespace WindowsServerMcp.Host.Pages;

/// <summary>
/// The human half of an approval. Rules, re-checked on every POST:
/// a fresh STS login (within Approvals:FreshSignInMinutes), the device owner's own account
/// (development-key requests may be decided by any administrator), and, unless switched off,
/// a sign-in the STS reports as multi-factor (amr contains "mfa"). Deny never needs 2FA.
/// </summary>
[Authorize(Policy = McpPolicies.Admin)]
public sealed class ApproveModel(
    ApprovalStore approvals,
    IOptionsMonitor<ServerMcpOptions> options,
    SecurityEventLog securityLog,
    TimeProvider time) : PageModel
{
    public ApprovalRecord? Approval { get; private set; }

    public ApprovalStatus Status { get; private set; }

    public bool CanDecide { get; private set; }

    public bool CanApprove { get; private set; }

    public string? Problem { get; private set; }

    public IReadOnlyList<string> SignInMethods { get; private set; } = [];

    [TempData]
    public string? Message { get; set; }

    public IActionResult OnGet(string id)
    {
        if (!IsFresh())
        {
            return Reauthenticate(id);
        }

        return Load(id) ? Page() : NotFound();
    }

    public IActionResult OnPostApprove(string id) => Decide(id, ApprovalStatus.Approved);

    public IActionResult OnPostDeny(string id) => Decide(id, ApprovalStatus.Denied);

    private IActionResult Decide(string id, ApprovalStatus decision)
    {
        if (!IsFresh())
        {
            return Reauthenticate(id);
        }

        if (!Load(id))
        {
            return NotFound();
        }

        var allowed = decision == ApprovalStatus.Approved ? CanApprove : CanDecide;
        if (!allowed)
        {
            Message = Problem ?? "This request can no longer be decided.";
            return RedirectToPage(new { id });
        }

        var now = time.GetUtcNow();
        var subject = User.FindFirst("sub")?.Value ?? string.Empty;
        var name = User.Identity?.Name ?? subject;
        var amr = string.Join(",", SignInMethods);
        var expiry = decision == ApprovalStatus.Approved
            ? now.AddMinutes(Math.Clamp(options.CurrentValue.Approvals.ApprovedMinutes, 1, 120))
            : Approval!.ExpiresUtc;

        if (approvals.TryDecide(id, decision, now, subject, name, amr, expiry))
        {
            var verb = decision == ApprovalStatus.Approved ? "approved" : "denied";
            securityLog.Write(decision == ApprovalStatus.Approved ? SecurityEventLog.ActionApproved : SecurityEventLog.ActionDenied,
                $"{name} {verb} {Approval!.Tier} action {Approval.Code} ({Approval.Tool}: {Approval.Title}) requested by device '{Approval.DeviceName}' from {Approval.ClientIp}; sign-in amr={amr}.",
                warning: decision == ApprovalStatus.Approved);
            Message = decision == ApprovalStatus.Approved
                ? $"Approved. The agent can now run it once, until {expiry.ToLocalTime():t}."
                : "Denied. The agent has been told not to retry.";
        }
        else
        {
            Message = "Someone already decided this request, or it expired.";
        }

        return RedirectToPage(new { id });
    }

    private bool Load(string id)
    {
        Approval = approvals.Get(id);
        if (Approval is null)
        {
            return false;
        }

        var now = time.GetUtcNow();
        Status = Approval.EffectiveStatus(now);
        SignInMethods = AdminAuthentication.AuthenticationMethods(User);

        var subject = User.FindFirst("sub")?.Value;
        var isOwner = Approval.IsDevelopmentKey || string.Equals(subject, Approval.OwnerSubject, StringComparison.Ordinal);
        var hasMfa = !options.CurrentValue.Approvals.RequireMfa || SignInMethods.Contains("mfa", StringComparer.OrdinalIgnoreCase);

        CanDecide = Status == ApprovalStatus.Pending && isOwner;
        CanApprove = CanDecide && hasMfa;

        var notices = new List<string>();
        if (Status == ApprovalStatus.Expired)
        {
            notices.Add($"This request expired at {Approval.ExpiresUtc.ToLocalTime():t} without being used. Ask the agent to make the same call again for a new link.");
        }
        else if (Status == ApprovalStatus.Pending && !isOwner)
        {
            notices.Add($"Only {Approval.OwnerName}, who paired '{Approval.DeviceName}', can decide this request.");
        }

        if (!hasMfa)
        {
            // Shown whatever the status, so the next attempt does not fail the same way.
            notices.Add($"Your STS sign-in did not use two-factor authentication (it reported: {(SignInMethods.Count == 0 ? "nothing" : string.Join(", ", SignInMethods))}). " +
                        "Approving needs a 2FA sign-in. If the STS did not ask for a code, it remembers this browser for 2FA: open the link in a private " +
                        "window, or make the STS forget this browser. If it did ask and still reports no mfa, the STS is not putting mfa in its amr claim." +
                        (Status == ApprovalStatus.Pending ? " You can still deny." : string.Empty));
        }

        Problem = notices.Count == 0 ? null : string.Join(" ", notices);
        return true;
    }

    private bool IsFresh()
    {
        var signedIn = AdminAuthentication.SignedInAt(User);
        var window = TimeSpan.FromMinutes(Math.Clamp(options.CurrentValue.Approvals.FreshSignInMinutes, 1, 60));
        return signedIn is { } at && at >= time.GetUtcNow() - window;
    }

    private ChallengeResult Reauthenticate(string id) =>
        Challenge(new AuthenticationProperties { RedirectUri = Url.Page("/Approve", new { id }) }, AdminAuthentication.OidcScheme);
}
