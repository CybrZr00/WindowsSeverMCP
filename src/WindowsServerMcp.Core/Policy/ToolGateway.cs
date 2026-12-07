using System.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;
using WindowsServerMcp.Core.Audit;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Security;

namespace WindowsServerMcp.Core.Policy;

/// <summary>
/// The single call-tool filter: resolves the risk tier, applies policy (including approvals), runs
/// the tool and writes one audit entry for every outcome, including blocked calls and failed
/// previews. Doing all of it in one filter means nothing reaches a tool unaudited, whatever order
/// other filters run in.
/// </summary>
public static partial class ToolGateway
{
    public static McpRequestHandler<CallToolRequestParams, CallToolResult> Wrap(McpRequestHandler<CallToolRequestParams, CallToolResult> next) =>
        async (context, cancellationToken) =>
        {
            var services = context.Services ?? throw new InvalidOperationException("MCP request has no service provider.");
            var options = services.GetRequiredService<IOptionsMonitor<ServerMcpOptions>>().CurrentValue;
            var sinks = services.GetServices<IAuditSink>();
            var logger = services.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(ToolGateway));

            var toolName = context.Params?.Name ?? "(unknown)";
            var arguments = context.Params?.Arguments;
            var tier = ToolPolicy.ResolveTier(toolName, context.MatchedPrimitive, options.Policy, arguments, services);
            var stopwatch = Stopwatch.StartNew();
            string? approvalId = null;

            async ValueTask AuditAsync(AuditOutcome outcome, string? detail)
            {
                var entry = new AuditEntry(
                    DateTimeOffset.UtcNow,
                    toolName,
                    tier,
                    outcome,
                    context.User.DeviceId(),
                    context.User.DeviceName(),
                    context.User.OwnerName(),
                    context.User.ClientIp(),
                    ToolArguments.Hash(arguments),
                    ToolArguments.Summarize(arguments),
                    stopwatch.ElapsedMilliseconds,
                    detail,
                    approvalId);

                foreach (var sink in sinks)
                {
                    try
                    {
                        await sink.WriteAsync(entry, CancellationToken.None);
                    }
                    catch (Exception ex)
                    {
                        LogSinkFailure(logger, ex, sink.GetType().Name);
                    }
                }
            }

            if (context.MatchedPrimitive is null)
            {
                // An unknown name would otherwise resolve to Destructive and open an approval request for nothing.
                await AuditAsync(AuditOutcome.Blocked, "unknown tool");
                return ErrorResult($"There is no tool named '{(toolName.Length > 100 ? toolName[..100] + "..." : toolName)}'.");
            }

            var decision = ToolPolicy.Evaluate(toolName, tier, options.Policy);
            if (decision.Verdict == PolicyVerdict.Block)
            {
                await AuditAsync(AuditOutcome.Blocked, decision.Reason);
                return ErrorResult(decision.Reason!);
            }

            var gate = services.GetService<IApprovalGate>();
            try
            {
                if (decision.Verdict == PolicyVerdict.RequiresApproval)
                {
                    if (gate is null)
                    {
                        const string notYet = "The approval workflow is not enabled in this build, so this action cannot run yet.";
                        await AuditAsync(AuditOutcome.Blocked, notYet);
                        return ErrorResult($"{decision.Reason} {notYet}");
                    }

                    var gated = await gate.AuthorizeAsync(context, tier, next, cancellationToken);
                    approvalId = gated.ApprovalId;
                    if (!gated.Proceed)
                    {
                        await AuditAsync(gated.AuditOutcome, gated.Detail);
                        return gated.Result!;
                    }
                }

                var result = await next(context, cancellationToken);
                await AuditAsync(result.IsError == true ? AuditOutcome.Failed : AuditOutcome.Succeeded, result.IsError == true ? FirstText(result) : null);
                if (approvalId is not null)
                {
                    gate?.RecordOutcome(approvalId, result);
                }

                return result;
            }
            catch (McpException ex)
            {
                await AuditAsync(AuditOutcome.Failed, SecretRedactor.RedactConnectionString(ex.Message));
                if (approvalId is not null)
                {
                    gate?.RecordOutcome(approvalId, ErrorResult(ex.Message));
                }

                throw;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                await AuditAsync(AuditOutcome.Failed, "cancelled");
                if (approvalId is not null)
                {
                    // The approval is used up; say so rather than leaving it looking as if it ran.
                    gate?.RecordOutcome(approvalId, ErrorResult("Cancelled by the client before it finished; it may have partly run."));
                }

                throw;
            }
            catch (Exception ex)
            {
                LogToolFailure(logger, ex, toolName);
                var message = SecretRedactor.RedactConnectionString($"{ex.GetType().Name}: {ex.Message}");
                await AuditAsync(AuditOutcome.Failed, message);
                if (approvalId is not null)
                {
                    gate?.RecordOutcome(approvalId, ErrorResult(message));
                }

                return ErrorResult(message);
            }
        };

    public static CallToolResult ErrorResult(string message) => new()
    {
        IsError = true,
        Content = [new TextContentBlock { Text = message }],
    };

    private static string? FirstText(CallToolResult result)
    {
        var text = result.Content.OfType<TextContentBlock>().FirstOrDefault()?.Text;
        return text is { Length: > 500 } ? text[..500] : text;
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "Audit sink {Sink} failed")]
    private static partial void LogSinkFailure(ILogger logger, Exception exception, string sink);

    [LoggerMessage(Level = LogLevel.Error, Message = "Tool {Tool} threw")]
    private static partial void LogToolFailure(ILogger logger, Exception exception, string tool);
}

/// <summary>What the gate decided: run the tool now (under an approval), or return <see cref="Result"/> instead.</summary>
public sealed record ApprovalDecision(bool Proceed, CallToolResult? Result, string? ApprovalId, string? Detail, AuditOutcome AuditOutcome)
{
    public static ApprovalDecision Run(string approvalId, string detail) => new(true, null, approvalId, detail, AuditOutcome.Succeeded);

    public static ApprovalDecision Stop(CallToolResult result, AuditOutcome outcome, string? approvalId, string detail) => new(false, result, approvalId, detail, outcome);
}

/// <summary>Gates Write/Destructive calls behind a person's approval. Without one registered, those tiers are blocked outright.</summary>
public interface IApprovalGate
{
    ValueTask<ApprovalDecision> AuthorizeAsync(
        RequestContext<CallToolRequestParams> context,
        RiskTier tier,
        McpRequestHandler<CallToolRequestParams, CallToolResult> invokeTool,
        CancellationToken cancellationToken);

    void RecordOutcome(string approvalId, CallToolResult result);
}
