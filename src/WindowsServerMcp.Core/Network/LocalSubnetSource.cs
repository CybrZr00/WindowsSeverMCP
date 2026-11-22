using System.Net;
using System.Net.NetworkInformation;

namespace WindowsServerMcp.Core.Network;

/// <summary>A subnet attached to one of this machine's network interfaces.</summary>
public sealed record LocalSubnet(IPNetwork Network, string InterfaceName);

/// <summary>Source of the machine's own interface subnets (abstracted for tests).</summary>
public interface ILocalSubnetSource
{
    IEnumerable<LocalSubnet> GetSubnets();
}

/// <summary>Reads subnets from the operational, non-loopback network interfaces.</summary>
public sealed class NetworkInterfaceSubnetSource : ILocalSubnetSource
{
    public IEnumerable<LocalSubnet> GetSubnets()
    {
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up
                || nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
            {
                continue;
            }

            foreach (var unicast in nic.GetIPProperties().UnicastAddresses)
            {
                var address = IpAllowList.Normalize(unicast.Address);
                var prefix = unicast.PrefixLength;
                if (prefix <= 0)
                {
                    continue;
                }

                yield return new LocalSubnet(new IPNetwork(IpAllowList.MaskAddress(address, prefix), prefix), nic.Name);
            }
        }
    }
}
