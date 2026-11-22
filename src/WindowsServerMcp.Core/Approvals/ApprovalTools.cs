using System.ComponentModel;
using ModelContextProtocol;
using ModelContextProtocol.Server;
using WindowsServerMcp.Core.Pairing;
using WindowsServerMcp.Core.Policy;
using WindowsServerMcp.Core.Storage;

namespace WindowsServerMcp.Core.Approvals;

public sealed record ApprovalWaitResult(
    string ApprovalId,
    string Code,
    string Tool,
    ApprovalStatus Status,
    string? DecidedBy,
    DateTimeOffset? DecidedAt,
    DateTimeOffset ExpiresAt,
    string Message);

[McpServerToolType]
public sealed class ApprovalTools(ApprovalStore approvals, ApprovalService service, RequestContextUser user, TimeProvider time)
{
    [McpServerTool(Name = "approval_wait", Title = "Wait for an approval", ReadOnly = true, Idempotent = true, OpenWorld = false)]
    [Description("Waits (up to about 50 s) for the user to approve or deny a request that a Write or Destructive tool returned. When it reports approved, call that tool again with exactly the same arguments and it runs once. If it is still pending, call approval_wait again.")]
    [RiskTier(RiskTier.Read)]
    public async Task<ApprovalWaitResult> Wait(
        [Description("The approvalId from the tool's 'NOT RUN YET' answer.")] string approvalId,
        [Description("Seconds to wait for a decision (1-50, default 45).")] int timeoutSeconds = 45,
        CancellationToken cancellationToken = default)
    {
        var record = approvals.Get(approvalId) ?? throw new McpException($"No approval request '{approvalId}'.");
        if (record.DeviceId != user.DeviceId)
        {
            throw new McpException("That approval request belongs to another device.");
        }

        var deadline = time.GetUtcNow().AddSeconds(Math.Clamp(timeoutSeconds, 1, 50));
        while (record.EffectiveStatus(time.GetUtcNow()) == ApprovalStatus.Pending && time.GetUtcNow() < deadline)
        {
            await Task.Delay(TimeSpan.FromSeconds(1), time, cancellationToken);
            record = approvals.Get(approvalId)!;
        }

        var status = record.EffectiveStatus(time.GetUtcNow());
        var message = status switch
        {
            ApprovalStatus.Pending => $"Still waiting for the user. Call approval_wait again, or remind them of the link: {service.ApprovalUrl(record.Id)}",
            ApprovalStatus.Approved => $"Approved by {record.DecidedByName}. Now call {record.Tool} again with exactly the same arguments; it will run once. The approval lapses at {record.ExpiresUtc.ToLocalTime():t}.",
            ApprovalStatus.Denied => $"Denied by {record.DecidedByName}. Do not retry unless the user asks.",
            ApprovalStatus.Consumed => $"Already used: it ran at {record.ConsumedUtc?.ToLocalTime():t}. {record.Outcome}",
            _ => $"Expired without being used. Call {record.Tool} again to open a new request.",
        };

        return new ApprovalWaitResult(record.Id, record.Code, record.Tool, status, record.DecidedByName, record.DecidedUtc?.ToLocalTime(), record.ExpiresUtc.ToLocalTime(), message);
    }
}
