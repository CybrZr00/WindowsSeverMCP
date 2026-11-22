using Microsoft.Extensions.Options;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Sts;

namespace WindowsServerMcp.Tests;

/// <summary>A clock tests move by hand.</summary>
public sealed class ManualTime(DateTimeOffset start) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = start;

    public override DateTimeOffset GetUtcNow() => Now;

    public void Advance(TimeSpan by) => Now += by;
}

public sealed class StaticOptionsMonitor<T>(T value) : IOptionsMonitor<T>
{
    public T CurrentValue => value;

    public T Get(string? name) => value;

    public IDisposable? OnChange(Action<T, string?> listener) => null;
}

/// <summary>Scripted STS: queue the answers each call should give and inspect what was asked.</summary>
public sealed class FakeStsClient : IStsClient
{
    public DeviceAuthorization Authorization { get; set; } = new("device-code-1", "ABCD-EFGH", "https://sts.test/device", "https://sts.test/device?userCode=ABCD-EFGH", 300, 5);

    public Queue<StsTokenResult> PollResults { get; } = new();

    public Queue<Func<StsTokenResult>> RefreshResults { get; } = new();

    public StsIdentity Identity { get; set; } = new("sub-1", "Mark", ["ServerMcpAdmin"], ["pwd", "mfa"]);

    public int StartCalls { get; private set; }

    public int PollCalls { get; private set; }

    public List<string> RefreshedWith { get; } = [];

    public List<string> Revoked { get; } = [];

    public static StsTokenResult Tokens(string refresh = "refresh-1") => StsTokenResult.Success(new StsTokens("access-1", "id-token-1", refresh, 3600));

    public Task<DeviceAuthorization> StartDeviceAuthorizationAsync(CancellationToken cancellationToken)
    {
        StartCalls++;
        return Task.FromResult(Authorization);
    }

    public Task<StsTokenResult> PollDeviceTokenAsync(string deviceCode, CancellationToken cancellationToken)
    {
        PollCalls++;
        Assert.Equal(Authorization.DeviceCode, deviceCode);
        return Task.FromResult(PollResults.Count > 0 ? PollResults.Dequeue() : StsTokenResult.Failure("authorization_pending"));
    }

    public Task<StsTokenResult> RefreshAsync(string refreshToken, CancellationToken cancellationToken)
    {
        RefreshedWith.Add(refreshToken);
        return Task.FromResult(RefreshResults.Dequeue()());
    }

    public Task<StsIdentity> ResolveIdentityAsync(StsTokens tokens, CancellationToken cancellationToken) => Task.FromResult(Identity);

    public Task RevokeRefreshTokenAsync(string refreshToken, CancellationToken cancellationToken)
    {
        Revoked.Add(refreshToken);
        return Task.CompletedTask;
    }
}

internal static class TestOptions
{
    public static ServerMcpOptions Create(Action<ServerMcpOptions>? configure = null)
    {
        var options = new ServerMcpOptions();
        configure?.Invoke(options);
        ServerMcpOptionsDefaults.Apply(options);
        return options;
    }
}
