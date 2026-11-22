using System.Net;
using System.Net.Sockets;
using WindowsServerMcp.Core.Configuration;

namespace WindowsServerMcp.Core.Network;

/// <summary>One allowed range and why it is on the list (shown in the startup log and server_info).</summary>
public sealed record AllowedNetwork(IPNetwork Network, string Source)
{
    public override string ToString() => $"{Network} ({Source})";
}

/// <summary>The effective set of client addresses that may reach any endpoint of this server.</summary>
public sealed class IpAllowList
{
    private static readonly IPNetwork[] PrivateRanges =
    [
        IPNetwork.Parse("10.0.0.0/8"),
        IPNetwork.Parse("172.16.0.0/12"),
        IPNetwork.Parse("192.168.0.0/16"),
        IPNetwork.Parse("169.254.0.0/16"),
        IPNetwork.Parse("fc00::/7"),
        IPNetwork.Parse("fe80::/10"),
    ];

    public IpAllowList(IReadOnlyList<AllowedNetwork> entries) => Entries = entries;

    public IReadOnlyList<AllowedNetwork> Entries { get; }

    /// <summary>True when the address falls in any allowed range. A null address is never allowed.</summary>
    public bool IsAllowed(IPAddress? address)
    {
        if (address is null)
        {
            return false;
        }

        var normalized = Normalize(address);
        foreach (var entry in Entries)
        {
            if (entry.Network.Contains(normalized))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Builds the list from options plus the machine's own private interface subnets.</summary>
    public static IpAllowList Build(NetworkOptions options, ILocalSubnetSource subnets)
    {
        var entries = new List<AllowedNetwork>();

        if (options.AllowLoopback)
        {
            entries.Add(new AllowedNetwork(IPNetwork.Parse("127.0.0.0/8"), "loopback"));
            entries.Add(new AllowedNetwork(IPNetwork.Parse("::1/128"), "loopback"));
        }

        if (options.AllowPrivateLocalSubnets)
        {
            foreach (var subnet in subnets.GetSubnets())
            {
                if (IsPrivate(subnet.Network))
                {
                    entries.Add(new AllowedNetwork(subnet.Network, $"local interface {subnet.InterfaceName}"));
                }
            }
        }

        foreach (var range in options.AllowedRanges)
        {
            if (!TryParseRange(range, out var network))
            {
                throw new FormatException($"ServerMcp:Network:AllowedRanges contains an invalid entry '{range}'. Use CIDR (10.0.0.0/8) or a single address.");
            }

            entries.Add(new AllowedNetwork(network, "configured"));
        }

        // De-duplicate while keeping the first (most descriptive) source.
        var distinct = entries
            .GroupBy(e => e.Network)
            .Select(g => g.First())
            .ToList();

        return new IpAllowList(distinct);
    }

    /// <summary>True when the whole subnet lies inside a private, ULA or link-local range.</summary>
    public static bool IsPrivate(IPNetwork network)
    {
        foreach (var range in PrivateRanges)
        {
            if (range.BaseAddress.AddressFamily == network.BaseAddress.AddressFamily
                && network.PrefixLength >= range.PrefixLength
                && range.Contains(network.BaseAddress))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Parses "10.0.0.0/8", a sloppy "10.1.2.3/8" (host bits are masked off) or a single
    /// address ("192.168.1.5" becomes /32, an IPv6 address becomes /128).
    /// </summary>
    public static bool TryParseRange(string? value, out IPNetwork network)
    {
        network = default;
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var text = value.Trim();
        var slash = text.IndexOf('/', StringComparison.Ordinal);
        var addressPart = slash >= 0 ? text[..slash] : text;

        if (!IPAddress.TryParse(addressPart, out var address))
        {
            return false;
        }

        address = Normalize(address);
        var maxPrefix = address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        var prefix = maxPrefix;

        if (slash >= 0 && (!int.TryParse(text[(slash + 1)..], out prefix) || prefix < 0 || prefix > maxPrefix))
        {
            return false;
        }

        network = new IPNetwork(MaskAddress(address, prefix), prefix);
        return true;
    }

    /// <summary>Zeroes the host bits of an address for the given prefix length.</summary>
    public static IPAddress MaskAddress(IPAddress address, int prefixLength)
    {
        var bytes = address.GetAddressBytes();
        for (var i = 0; i < bytes.Length; i++)
        {
            var bitsInThisByte = Math.Clamp(prefixLength - (i * 8), 0, 8);
            bytes[i] &= (byte)(0xFF << (8 - bitsInThisByte));
        }

        return new IPAddress(bytes);
    }

    /// <summary>Maps IPv4-mapped IPv6 to IPv4 and drops any IPv6 scope id so range checks behave.</summary>
    public static IPAddress Normalize(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            return address.MapToIPv4();
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6 && address.ScopeId != 0)
        {
            return new IPAddress(address.GetAddressBytes());
        }

        return address;
    }
}
