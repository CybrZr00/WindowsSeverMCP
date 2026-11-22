using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using Microsoft.Extensions.Options;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Network;

namespace WindowsServerMcp.Tools.Browser;

public sealed record UrlDecision(bool Allowed, string? Reason)
{
    public static readonly UrlDecision Allow = new(true, null);

    public static UrlDecision Block(string reason) => new(false, reason);
}

/// <summary>Is a host name or address this machine? (Loopback, machine name/FQDN, or a name resolving to a local address.)</summary>
public class SelfHostDetector
{
    private readonly ConcurrentDictionary<string, (bool IsSelf, DateTimeOffset Checked)> _cache = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _names;
    private readonly HashSet<IPAddress> _addresses;

    public SelfHostDetector()
    {
        var properties = IPGlobalProperties.GetIPGlobalProperties();
        _names = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "localhost", Environment.MachineName, properties.HostName };
        if (!string.IsNullOrEmpty(properties.DomainName))
        {
            _names.Add($"{properties.HostName}.{properties.DomainName}");
        }

        _addresses = NetworkInterface.GetAllNetworkInterfaces()
            .SelectMany(n => n.GetIPProperties().UnicastAddresses)
            .Select(u => IpAllowList.Normalize(u.Address))
            .ToHashSet();
    }

    public virtual async ValueTask<bool> IsSelfAsync(string host)
    {
        host = host.Trim('[', ']');
        if (_names.Contains(host))
        {
            return true;
        }

        if (IPAddress.TryParse(host, out var address))
        {
            return IsLocal(address);
        }

        if (_cache.TryGetValue(host, out var cached) && DateTimeOffset.UtcNow - cached.Checked < TimeSpan.FromMinutes(5))
        {
            return cached.IsSelf;
        }

        var isSelf = false;
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            var resolved = await Dns.GetHostAddressesAsync(host, timeout.Token);
            isSelf = resolved.Any(IsLocal);
        }
        catch (Exception ex) when (ex is System.Net.Sockets.SocketException or OperationCanceledException or ArgumentException)
        {
            // Unresolvable: not this machine (and the navigation will fail anyway).
        }

        _cache[host] = (isSelf, DateTimeOffset.UtcNow);
        return isSelf;
    }

    private bool IsLocal(IPAddress address)
    {
        var normalized = IpAllowList.Normalize(address);
        return IPAddress.IsLoopback(normalized) || _addresses.Contains(normalized);
    }
}

/// <summary>
/// Where the server-side browser may go. Pages (navigations, including frames) must be http(s) on
/// loopback or an allowed host. This MCP's own approval, pairing and admin pages are refused for
/// every request on any name that reaches this machine, so an agent can never approve itself.
/// </summary>
public sealed class BrowserUrlPolicy(IOptionsMonitor<ServerMcpOptions> options, SelfHostDetector self)
{
    /// <summary>Paths of this MCP that the browser must never load.</summary>
    public static readonly string[] SelfPaths = ["/approve", "/pair", "/devices", "/signin-oidc", "/signin-error", "/signout", "/denied", "/mcp"];

    public async ValueTask<UrlDecision> DecideAsync(Uri uri, bool isNavigation)
    {
        if (uri.Scheme is not ("http" or "https"))
        {
            return isNavigation ? UrlDecision.Block($"Only http and https pages can be opened ('{uri.Scheme}:' is not allowed).") : UrlDecision.Allow;
        }

        if (IsSelfPath(uri.AbsolutePath) && await self.IsSelfAsync(uri.Host))
        {
            return UrlDecision.Block("This MCP server's own approval, pairing and admin pages are off limits to the browser.");
        }

        if (IsStsDeviceApproval(uri))
        {
            return UrlDecision.Block("The STS device-approval page is off limits to the browser, so it can never pair a device.");
        }

        var allowedHost = IsAllowedHost(uri.Host);
        if (isNavigation && !allowedHost)
        {
            return UrlDecision.Block($"{uri.Host} is not one of the browser's allowed hosts (ServerMcp:Browser:AllowedHosts).");
        }

        if (!isNavigation && !allowedHost && options.CurrentValue.Browser.BlockThirdPartyResources)
        {
            return UrlDecision.Block($"Resources from {uri.Host} are blocked (ServerMcp:Browser:BlockThirdPartyResources).");
        }

        return UrlDecision.Allow;
    }

    public bool IsAllowedHost(string host)
    {
        var browser = options.CurrentValue.Browser;
        var bare = host.Trim('[', ']');
        if (browser.AllowLoopback && IsLoopback(bare))
        {
            return true;
        }

        return MatchesAny(bare, browser.AllowedHosts);
    }

    /// <summary>May the named secret be typed into a page on <paramref name="host"/>?</summary>
    public bool MayFillSecret(string secretName, string host, out string? reason)
    {
        var fillable = options.CurrentValue.Browser.FillableSecrets;
        if (!fillable.TryGetValue(secretName, out var hosts))
        {
            reason = $"The secret '{secretName}' is not one the browser may type. Fillable secrets: " +
                     (fillable.Count == 0 ? "none (ServerMcp:Browser:FillableSecrets)." : string.Join(", ", fillable.Keys.Order(StringComparer.OrdinalIgnoreCase)) + ".");
            return false;
        }

        var bare = host.Trim('[', ']');
        var patterns = hosts.Where(h => !string.IsNullOrWhiteSpace(h)).ToList();
        if (!IsAllowedHost(bare) || (patterns.Count > 0 && !MatchesAny(bare, patterns)))
        {
            reason = $"The secret '{secretName}' may only be typed on {(patterns.Count > 0 ? string.Join(", ", patterns) : "the browser's allowed hosts")}, not on {bare}.";
            return false;
        }

        reason = null;
        return true;
    }

    internal static bool MatchesAny(string host, IEnumerable<string> patterns)
    {
        foreach (var pattern in patterns.Select(p => p.Trim()).Where(p => p.Length > 0))
        {
            if (pattern.StartsWith("*.", StringComparison.Ordinal)
                ? host.EndsWith(pattern[1..], StringComparison.OrdinalIgnoreCase) && host.Length > pattern.Length - 1
                : host.Equals(pattern, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsLoopback(string host) =>
        host.Equals("localhost", StringComparison.OrdinalIgnoreCase) || (IPAddress.TryParse(host, out var ip) && IPAddress.IsLoopback(ip));

    /// <summary>IdentityServer's device-flow verification page (/device) on the STS this server pairs with.</summary>
    private bool IsStsDeviceApproval(Uri uri) =>
        Uri.TryCreate(options.CurrentValue.Sts.Authority, UriKind.Absolute, out var sts)
        && uri.Host.Equals(sts.Host, StringComparison.OrdinalIgnoreCase)
        && (uri.AbsolutePath.Equals("/device", StringComparison.OrdinalIgnoreCase) || uri.AbsolutePath.StartsWith("/device/", StringComparison.OrdinalIgnoreCase));

    internal static bool IsSelfPath(string path) =>
        SelfPaths.Any(p => path.Equals(p, StringComparison.OrdinalIgnoreCase) || path.StartsWith(p + "/", StringComparison.OrdinalIgnoreCase));
}
