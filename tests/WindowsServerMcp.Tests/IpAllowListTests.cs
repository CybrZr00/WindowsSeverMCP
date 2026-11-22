using System.Net;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Network;

namespace WindowsServerMcp.Tests;

public sealed class IpAllowListTests
{
    private sealed class FakeSubnets(params LocalSubnet[] subnets) : ILocalSubnetSource
    {
        public IEnumerable<LocalSubnet> GetSubnets() => subnets;
    }

    private static LocalSubnet Subnet(string cidr, string name = "eth0")
    {
        Assert.True(IpAllowList.TryParseRange(cidr, out var network));
        return new LocalSubnet(network, name);
    }

    [Theory]
    [InlineData("10.0.0.0/8", "10.0.0.0/8")]
    [InlineData("10.1.2.3/8", "10.0.0.0/8")] // host bits masked
    [InlineData("192.168.1.5", "192.168.1.5/32")]
    [InlineData(" 172.20.0.0/14 ", "172.20.0.0/14")]
    [InlineData("2001:db8::1/32", "2001:db8::/32")]
    [InlineData("fe80::1", "fe80::1/128")]
    [InlineData("::ffff:10.0.0.1", "10.0.0.1/32")] // mapped IPv4 normalized
    public void TryParseRange_accepts_and_normalizes(string input, string expected)
    {
        Assert.True(IpAllowList.TryParseRange(input, out var network));
        Assert.Equal(expected, network.ToString());
    }

    [Theory]
    [InlineData("")]
    [InlineData("not-an-ip")]
    [InlineData("10.0.0.0/33")]
    [InlineData("10.0.0.0/-1")]
    [InlineData("10.0.0.0/abc")]
    [InlineData("::/129")]
    public void TryParseRange_rejects_garbage(string input) => Assert.False(IpAllowList.TryParseRange(input, out _));

    [Theory]
    [InlineData("10.20.0.0/16", true)]
    [InlineData("172.16.5.0/24", true)]
    [InlineData("172.32.0.0/16", false)] // just outside 172.16/12
    [InlineData("192.168.0.0/16", true)]
    [InlineData("192.168.0.0/15", false)] // wider than the private range
    [InlineData("169.254.0.0/16", true)]
    [InlineData("fd12:3456::/64", true)]
    [InlineData("fe80::/64", true)]
    [InlineData("51.89.0.0/24", false)] // a public VPS subnet
    [InlineData("2001:db8::/64", false)]
    public void IsPrivate_only_for_fully_private_subnets(string cidr, bool expected)
    {
        Assert.True(IpAllowList.TryParseRange(cidr, out var network));
        Assert.Equal(expected, IpAllowList.IsPrivate(network));
    }

    [Fact]
    public void Build_includes_loopback_private_nics_and_configured_ranges_but_not_public_nics()
    {
        var options = new NetworkOptions { AllowedRanges = ["203.0.113.0/24"] };
        var list = IpAllowList.Build(options, new FakeSubnets(Subnet("192.168.10.0/24", "LAN"), Subnet("51.89.12.0/24", "WAN")));

        Assert.True(list.IsAllowed(IPAddress.Loopback));
        Assert.True(list.IsAllowed(IPAddress.IPv6Loopback));
        Assert.True(list.IsAllowed(IPAddress.Parse("192.168.10.44")));
        Assert.True(list.IsAllowed(IPAddress.Parse("203.0.113.9")));
        Assert.False(list.IsAllowed(IPAddress.Parse("51.89.12.7"))); // public NIC subnet: other tenants
        Assert.False(list.IsAllowed(IPAddress.Parse("8.8.8.8")));
        Assert.False(list.IsAllowed(null));

        Assert.Contains(list.Entries, e => e.Source == "local interface LAN");
        Assert.DoesNotContain(list.Entries, e => e.Source == "local interface WAN");
    }

    [Fact]
    public void Build_respects_switches()
    {
        var options = new NetworkOptions { AllowLoopback = false, AllowPrivateLocalSubnets = false };
        var list = IpAllowList.Build(options, new FakeSubnets(Subnet("10.0.0.0/24")));

        Assert.Empty(list.Entries);
        Assert.False(list.IsAllowed(IPAddress.Loopback));
        Assert.False(list.IsAllowed(IPAddress.Parse("10.0.0.5")));
    }

    [Fact]
    public void IsAllowed_handles_ipv4_mapped_ipv6_and_scope_ids()
    {
        var list = IpAllowList.Build(new NetworkOptions(), new FakeSubnets(Subnet("10.1.0.0/16"), Subnet("fe80::/64")));

        Assert.True(list.IsAllowed(IPAddress.Parse("::ffff:10.1.2.3")));
        Assert.True(list.IsAllowed(IPAddress.Parse("::ffff:127.0.0.1")));
        Assert.True(list.IsAllowed(IPAddress.Parse("fe80::1234%12")));
    }

    [Fact]
    public void Build_throws_on_invalid_configured_range()
    {
        var options = new NetworkOptions { AllowedRanges = ["10.0.0.0/99"] };
        Assert.Throws<FormatException>(() => IpAllowList.Build(options, new FakeSubnets()));
    }
}
