using System.Text.Json.Serialization;
using ModelContextProtocol;
using WindowsServerMcp.Core.Policy;

namespace WindowsServerMcp.Core.Approvals;

[JsonConverter(typeof(JsonStringEnumConverter<ApprovalStatus>))]
public enum ApprovalStatus
{
    Pending,
    Approved,
    Denied,
    Expired,

    /// <summary>Approved and then run (once).</summary>
    Consumed,
}

/// <summary>A frozen Write/Destructive call waiting for, or carrying, a person's decision.</summary>
public sealed record ApprovalRecord(
    string Id,
    string Code,
    string DeviceId,
    string DeviceName,
    string OwnerSubject,
    string OwnerName,
    string? ClientIp,
    string Tool,
    RiskTier Tier,
    string ArgumentsHash,
    string ArgumentsSummary,
    string Title,
    string Summary,
    string? Details,
    string? Precondition,
    DateTimeOffset CreatedUtc,
    DateTimeOffset ExpiresUtc,
    ApprovalStatus Status,
    DateTimeOffset? DecidedUtc,
    string? DecidedBySubject,
    string? DecidedByName,
    string? DecidedAmr,
    DateTimeOffset? ConsumedUtc,
    string? Outcome,
    bool DenialReported)
{
    /// <summary>Pending and Approved requests lapse at <see cref="ExpiresUtc"/>.</summary>
    public ApprovalStatus EffectiveStatus(DateTimeOffset now) =>
        Status is ApprovalStatus.Pending or ApprovalStatus.Approved && now >= ExpiresUtc ? ApprovalStatus.Expired : Status;

    /// <summary>Raised with a loopback-only development key: no STS owner, so any administrator may decide.</summary>
    public bool IsDevelopmentKey => OwnerSubject == Security.DevKeyValidator.DevSubject;
}

/// <summary>What a tool shows the approver: a title, a one-line summary, and optional detail such as a diff.</summary>
/// <param name="Precondition">
/// A fingerprint of the target as previewed (e.g. the file's SHA-256). When the approved call runs,
/// the tool refuses if the target no longer matches, so what runs is what was approved.
/// </param>
/// <param name="Verbatim">
/// The details are code that will run (a script, a SQL batch). They are shown exactly as written, with only
/// the values of known secrets masked: pattern-based masking could hide part of the code from the approver.
/// </param>
public sealed record ActionPreview(string Title, string Summary, string? Details = null, string? Precondition = null, bool Verbatim = false);

/// <summary>
/// Marks a Write/Destructive tool that supports a dry run: in preview mode it computes and captures an
/// <see cref="ActionPreview"/> through <see cref="ToolActionContext.TryPreview"/> and changes nothing.
/// Tools without it are never invoked before approval; they get a preview built from their arguments.
/// </summary>
[AttributeUsage(AttributeTargets.Method, AllowMultiple = false, Inherited = false)]
public sealed class ApprovalPreviewAttribute : Attribute;

public enum ToolActionMode
{
    Execute,
    Preview,
}

/// <summary>
/// Per-request state shared between the tool gateway and the tool: whether this invocation is a dry
/// run, and which approval (if any) it is executing under.
/// </summary>
public sealed class ToolActionContext
{
    public ToolActionMode Mode { get; internal set; } = ToolActionMode.Execute;

    public ApprovalRecord? Approval { get; internal set; }

    public ActionPreview? CapturedPreview { get; private set; }

    /// <summary>In preview mode, records the preview and returns true: the tool must then return without changing anything.</summary>
    public bool TryPreview(ActionPreview preview)
    {
        if (Mode != ToolActionMode.Preview)
        {
            return false;
        }

        CapturedPreview = preview;
        return true;
    }

    /// <summary>When running under an approval, refuses if the target changed since it was previewed.</summary>
    public void EnsurePrecondition(string? current)
    {
        if (Approval?.Precondition is { } expected && !string.Equals(expected, current, StringComparison.Ordinal))
        {
            throw new McpException("The target changed after you approved this action, so it was not run. Call the tool again to get a fresh preview and approval.");
        }
    }
}
