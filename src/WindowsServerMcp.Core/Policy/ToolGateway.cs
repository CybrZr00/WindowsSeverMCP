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
/// The single call-tool filter: resolves the risk tier, applies policy, runs the tool and
/// writes one audit entry for every outcome, including blocked calls. Doing all of it in one
/// filter means a blocked call is always audited, whatever order other filters run in.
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
            var tier = ToolPolicy.ResolveTier(toolName, context.MatchedPrimitive, options.Policy);
            var stopwatch = Stopwatch.StartNew();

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
                    detail);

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

            var decision = ToolPolicy.Evaluate(toolName, tier, options.Policy);
            if (decision.Verdict == PolicyVerdict.Block)
            {
                await AuditAsync(AuditOutcome.Blocked, decision.Reason);
                return ErrorResult(decision.Reason!);
            }

            if (decision.Verdict == PolicyVerdict.RequiresApproval)
            {
                var gate = services.GetService<IApprovalGate>();
                if (gate is null)
                {
                    const string notYet = "The approval workflow is not enabled in this build, so this action cannot run yet.";
                    await AuditAsync(AuditOutcome.Blocked, notYet);
                    return ErrorResult($"{decision.Reason} {notYet}");
                }

                var pending = await gate.RequestApprovalAsync(context, tier, cancellationToken);
                await AuditAsync(AuditOutcome.ApprovalRequired, pending.Detail);
                return pending.Result;
            }

            try
            {
                var result = await next(context, cancellationToken);
                await AuditAsync(result.IsError == true ? AuditOutcome.Failed : AuditOutcome.Succeeded, result.IsError == true ? FirstText(result) : null);
                return result;
            }
            catch (McpException ex)
            {
                await AuditAsync(AuditOutcome.Failed, SecretRedactor.RedactConnectionString(ex.Message));
                throw;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                await AuditAsync(AuditOutcome.Failed, "cancelled");
                throw;
            }
            catch (Exception ex)
            {
                LogToolFailure(logger, ex, toolName);
                var message = SecretRedactor.RedactConnectionString($"{ex.GetType().Name}: {ex.Message}");
                await AuditAsync(AuditOutcome.Failed, message);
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

/// <summary>Outcome of asking for approval: the result returned to the agent, plus a note for the audit log.</summary>
public sealed record ApprovalRequest(CallToolResult Result, string? Detail);

/// <summary>
/// Creates a pending approval for a Write or Destructive call (Phase 4). Until an
/// implementation is registered, those tiers are blocked outright.
/// </summary>
public interface IApprovalGate
{
    ValueTask<ApprovalRequest> RequestApprovalAsync(RequestContext<CallToolRequestParams> context, RiskTier tier, CancellationToken cancellationToken);
}
