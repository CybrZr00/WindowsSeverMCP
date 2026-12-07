using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;
using WindowsServerMcp.Core.Audit;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Policy;
using WindowsServerMcp.Core.Secrets;
using WindowsServerMcp.Core.Security;
using WindowsServerMcp.Core.Storage;

namespace WindowsServerMcp.Core.Approvals;

/// <summary>
/// The approval gate for Write/Destructive calls. First call: dry-run the tool (only tools marked
/// <see cref="ApprovalPreviewAttribute"/>), freeze the preview with the argument hash, and hand the
/// agent an approval link. After a person approves at /approve, the agent repeats the identical
/// call: the approval is consumed (once) and the call runs. Different arguments never match.
/// </summary>
public sealed class ApprovalService(
    ApprovalStore store,
    IHttpContextAccessor http,
    IOptionsMonitor<ServerMcpOptions> options,
    KnownSecretScrubber scrubber,
    TimeProvider time) : IApprovalGate
{
    private const string CodeAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";

    /// <summary>The approval page shows the summary and details in full; anything longer is refused, never cut.</summary>
    internal const int MaxSummaryChars = 4000;

    internal const int MaxDetailsChars = 60_000;

    public async ValueTask<ApprovalDecision> AuthorizeAsync(
        RequestContext<CallToolRequestParams> context,
        RiskTier tier,
        McpRequestHandler<CallToolRequestParams, CallToolResult> invokeTool,
        CancellationToken cancellationToken)
    {
        var deviceId = context.User.DeviceId();
        if (deviceId is null)
        {
            return ApprovalDecision.Stop(ToolGateway.ErrorResult("Approvals need an authenticated device."), AuditOutcome.Blocked, null, "no device");
        }

        var tool = context.Params?.Name ?? "(unknown)";
        var arguments = context.Params?.Arguments;
        var hash = ToolArguments.Hash(arguments);
        var actions = context.Services!.GetRequiredService<ToolActionContext>();
        var now = time.GetUtcNow();

        if (store.FindLatest(deviceId, tool, hash) is { } existing)
        {
            switch (existing.EffectiveStatus(now))
            {
                case ApprovalStatus.Approved when store.TryConsume(existing.Id, now):
                    actions.Approval = existing;
                    actions.Mode = ToolActionMode.Execute;
                    return ApprovalDecision.Run(existing.Id, $"approval {existing.Code} by {existing.DecidedByName}");

                case ApprovalStatus.Pending:
                    return ApprovalDecision.Stop(NotYetResult(existing, repeat: true), AuditOutcome.ApprovalRequired, existing.Id, $"still pending {existing.Code}");

                case ApprovalStatus.Denied when store.TryMarkDenialReported(existing.Id):
                    return ApprovalDecision.Stop(
                        ToolGateway.ErrorResult($"{existing.DecidedByName} DENIED this action ({existing.Code}) at {existing.DecidedUtc?.ToLocalTime():t}. " +
                                                "Do not retry unless the user asks; calling again with the same arguments opens a new approval request."),
                        AuditOutcome.Blocked, existing.Id, $"denied {existing.Code}");
            }
        }

        ActionPreview preview;
        var supportsPreview = context.MatchedPrimitive?.Metadata.OfType<ApprovalPreviewAttribute>().Any() == true;
        if (supportsPreview)
        {
            actions.Mode = ToolActionMode.Preview;
            CallToolResult dryRun;
            try
            {
                dryRun = await invokeTool(context, cancellationToken);
            }
            finally
            {
                actions.Mode = ToolActionMode.Execute;
            }

            if (dryRun.IsError == true)
            {
                // Validation failed (path not allowed, text not found, …): no point asking anyone.
                return ApprovalDecision.Stop(dryRun, AuditOutcome.Failed, null, "preview failed");
            }

            if (actions.CapturedPreview is null)
            {
                // A preview-capable tool must capture a preview before changing anything. If it returned
                // without one, it has no dry run for these arguments: never turn that into an approval.
                return ApprovalDecision.Stop(
                    ToolGateway.ErrorResult($"{tool} could not prepare a preview for these arguments, so no approval was requested and nothing was changed."),
                    AuditOutcome.Failed, null, "no preview captured");
            }

            preview = actions.CapturedPreview;
        }
        else
        {
            // Never run a tool that cannot dry-run before it is approved.
            preview = GenericPreview(tool, arguments);
        }

        var summary = preview.Verbatim ? scrubber.ScrubValues(preview.Summary) : SecretRedactor.RedactText(preview.Summary);
        var details = preview.Details is null ? null : preview.Verbatim ? scrubber.ScrubValues(preview.Details) : SecretRedactor.RedactText(preview.Details);
        if (summary.Length > MaxSummaryChars || details?.Length > MaxDetailsChars)
        {
            // The argument hash covers everything, so the approver must be able to see everything.
            return ApprovalDecision.Stop(
                ToolGateway.ErrorResult($"This change is too large to show in full on the approval page ({details?.Length ?? summary.Length:N0} characters; " +
                                        $"the limit is {MaxDetailsChars:N0}). Nothing was changed. Split it into smaller changes."),
                AuditOutcome.Blocked, null, "preview too large");
        }

        var approvals = options.CurrentValue.Approvals;
        var record = new ApprovalRecord(
            Id: Base64UrlId(),
            Code: HumanCode(),
            DeviceId: deviceId,
            DeviceName: context.User.DeviceName() ?? deviceId,
            OwnerSubject: context.User?.FindFirst(ServerMcpClaimTypes.Subject)?.Value ?? string.Empty,
            OwnerName: context.User.OwnerName() ?? string.Empty,
            ClientIp: context.User.ClientIp(),
            Tool: tool,
            Tier: tier,
            ArgumentsHash: hash,
            ArgumentsSummary: ToolArguments.Summarize(arguments),
            Title: Truncate(preview.Title, 300),
            Summary: summary,
            Details: details,
            Precondition: preview.Precondition,
            CreatedUtc: now,
            ExpiresUtc: now.AddMinutes(Math.Clamp(approvals.PendingMinutes, 1, 120)),
            Status: ApprovalStatus.Pending,
            DecidedUtc: null,
            DecidedBySubject: null,
            DecidedByName: null,
            DecidedAmr: null,
            ConsumedUtc: null,
            Outcome: null,
            DenialReported: false);

        store.Add(record);
        return ApprovalDecision.Stop(NotYetResult(record, repeat: false), AuditOutcome.ApprovalRequired, record.Id, $"requested {record.Code}");
    }

    public void RecordOutcome(string approvalId, CallToolResult result)
    {
        var text = string.Concat(result.Content.OfType<TextContentBlock>().Select(t => t.Text));
        store.RecordOutcome(approvalId, (result.IsError == true ? "ERROR: " : "OK: ") + SecretRedactor.RedactText(text));
    }

    public string ApprovalUrl(string id)
    {
        if (options.CurrentValue.Approvals.PublicBaseUrl is { Length: > 0 } configured)
        {
            return $"{configured.TrimEnd('/')}/approve/{id}";
        }

        var request = http.HttpContext?.Request;
        return request is null ? $"/approve/{id}" : $"{request.Scheme}://{request.Host}{request.PathBase}/approve/{id}";
    }

    private CallToolResult NotYetResult(ApprovalRecord record, bool repeat)
    {
        var text = new StringBuilder()
            .AppendLine(repeat
                ? $"NOT RUN YET: still waiting for the user to approve this {record.Tier} action ({record.Code})."
                : $"NOT RUN YET: this is a {record.Tier} action and needs the user's approval ({record.Code}).")
            .AppendLine(record.Title)
            .AppendLine(record.Summary)
            .AppendLine()
            .AppendLine($"Approval link: {ApprovalUrl(record.Id)}  (expires {record.ExpiresUtc.ToLocalTime():t})")
            .AppendLine($"Next: give the user the link; they sign in to the STS and approve or deny. Then call approval_wait with approvalId \"{record.Id}\". " +
                        $"When it reports approved, call {record.Tool} again with exactly the same arguments; it will run once.")
            .ToString();

        return new CallToolResult { IsError = false, Content = [new TextContentBlock { Text = text }] };
    }

    /// <summary>For tools without a dry run: every argument, in full (secret-looking values masked), since the approval covers all of them.</summary>
    private static ActionPreview GenericPreview(string tool, IEnumerable<KeyValuePair<string, System.Text.Json.JsonElement>>? arguments) =>
        new($"Run {tool}", "Run with the arguments below.", ToolArguments.Describe(arguments) is { Length: > 0 } listing ? listing : "(no arguments)");

    private static string Base64UrlId() => System.Buffers.Text.Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(18));

    private static string HumanCode()
    {
        Span<char> chars = stackalloc char[9];
        for (var i = 0; i < chars.Length; i++)
        {
            chars[i] = i == 4 ? '-' : CodeAlphabet[RandomNumberGenerator.GetInt32(CodeAlphabet.Length)];
        }

        return new string(chars);
    }

    private static string Truncate(string value, int max) => value.Length <= max ? value : string.Concat(value.AsSpan(0, max), "…");
}
