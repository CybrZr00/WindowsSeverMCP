using System.Diagnostics;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using ModelContextProtocol;

namespace WindowsServerMcp.Tools.Windows.Network;

public sealed record NetworkConnection(string Protocol, string LocalAddress, int LocalPort, string? RemoteAddress, int? RemotePort, string State, int ProcessId, string? Process);

public sealed record NetworkConnections(int Total, int Listening, int Established, IReadOnlyList<NetworkConnection> Connections, bool Truncated);

public sealed record AdapterInfo(
    string Name,
    string Description,
    string Status,
    string Type,
    long? SpeedMbps,
    string? Mac,
    bool Dhcp,
    IReadOnlyList<string> Addresses,
    IReadOnlyList<string> Gateways,
    IReadOnlyList<string> DnsServers,
    string? DnsSuffix);

public sealed record PingResult(string Host, string? Address, int Sent, int Received, int LossPercent, long? MinMs, long? AvgMs, long? MaxMs, IReadOnlyList<string> Replies);

public sealed record CertificateInfo(string Subject, string Issuer, DateTime NotBefore, DateTime NotAfter, int DaysLeft, IReadOnlyList<string> Names, string? Error, string Protocol);

public sealed record PortTestResult(string Host, int Port, string? Address, bool Open, long ElapsedMs, string? Error, CertificateInfo? Tls);

public sealed record DnsResult(string Name, string? CanonicalName, IReadOnlyList<string> Addresses, IReadOnlyList<string> Aliases, long ElapsedMs);

public sealed record HttpCheckResult(
    string Url,
    string FinalUrl,
    int? Status,
    string? Reason,
    long ElapsedMs,
    string? Server,
    string? ContentType,
    long? ContentLength,
    IReadOnlyList<string> Redirects,
    CertificateInfo? Tls,
    string? Error,
    string? Body);

/// <summary>Connections, adapters and reachability checks run from this server.</summary>
public sealed class NetworkDiagnostics
{
    private static readonly string[] TcpStates = ["", "Closed", "Listen", "SynSent", "SynReceived", "Established", "FinWait1", "FinWait2", "CloseWait", "Closing", "LastAck", "TimeWait", "DeleteTcb"];

    public NetworkConnections Connections(string? state, int? port, string? process, bool includeUdp, int limit)
    {
        var services = ServiceNamesByProcess();
        var names = new Dictionary<int, string?>();
        string? ProcessName(int pid)
        {
            if (!names.TryGetValue(pid, out var name))
            {
                try
                {
                    using var p = System.Diagnostics.Process.GetProcessById(pid);
                    name = pid == 0 ? "Idle" : pid == 4 ? "System" : p.ProcessName;
                }
                catch (ArgumentException)
                {
                    name = null;
                }

                if (name is not null && services.TryGetValue(pid, out var svc))
                {
                    name += $" ({svc})";
                }

                names[pid] = name;
            }

            return name;
        }

        var all = new List<NetworkConnection>();
        try
        {
            using (var searcher = new ManagementObjectSearcher(@"root\StandardCimv2", "SELECT LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess FROM MSFT_NetTCPConnection"))
            {
                foreach (ManagementObject row in searcher.Get())
                {
                    using (row)
                    {
                        var stateCode = Convert.ToInt32(row["State"]);
                        var pid = Convert.ToInt32(row["OwningProcess"]);
                        var remote = row["RemoteAddress"] as string;
                        var listening = stateCode == 2;
                        all.Add(new NetworkConnection("TCP", (string)row["LocalAddress"], Convert.ToInt32(row["LocalPort"]),
                            listening ? null : remote, listening ? null : Convert.ToInt32(row["RemotePort"]),
                            stateCode == 100 ? "Bound" : stateCode < TcpStates.Length ? TcpStates[stateCode] : stateCode.ToString(), pid, ProcessName(pid)));
                    }
                }
            }

            if (includeUdp)
            {
                using var udp = new ManagementObjectSearcher(@"root\StandardCimv2", "SELECT LocalAddress, LocalPort, OwningProcess FROM MSFT_NetUDPEndpoint");
                foreach (ManagementObject row in udp.Get())
                {
                    using (row)
                    {
                        var pid = Convert.ToInt32(row["OwningProcess"]);
                        all.Add(new NetworkConnection("UDP", (string)row["LocalAddress"], Convert.ToInt32(row["LocalPort"]), null, null, "Endpoint", pid, ProcessName(pid)));
                    }
                }
            }
        }
        catch (ManagementException ex)
        {
            throw new McpException($"Could not read TCP connections: {ex.Message}");
        }

        var filtered = all
            .Where(c => state is null || c.State.Equals(state, StringComparison.OrdinalIgnoreCase))
            .Where(c => port is null || c.LocalPort == port || c.RemotePort == port)
            .Where(c => process is null || (c.Process?.Contains(process, StringComparison.OrdinalIgnoreCase) ?? false) || c.ProcessId.ToString() == process)
            .OrderBy(c => c.State == "Listen" ? 0 : 1).ThenBy(c => c.Protocol).ThenBy(c => c.LocalPort)
            .ToList();

        return new NetworkConnections(all.Count, all.Count(c => c.State == "Listen"), all.Count(c => c.State == "Established"),
            filtered.Take(limit).ToList(), filtered.Count > limit);
    }

    public IReadOnlyList<AdapterInfo> Adapters(bool includeDown) =>
        NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .Where(n => includeDown || n.OperationalStatus == OperationalStatus.Up)
            .Select(n =>
            {
                var ip = n.GetIPProperties();
                bool dhcp;
                try
                {
                    dhcp = ip.GetIPv4Properties()?.IsDhcpEnabled ?? false;
                }
                catch (NetworkInformationException)
                {
                    dhcp = false;
                }

                var mac = n.GetPhysicalAddress().GetAddressBytes();
                return new AdapterInfo(
                    n.Name,
                    n.Description,
                    n.OperationalStatus.ToString(),
                    n.NetworkInterfaceType.ToString(),
                    n.Speed > 0 ? n.Speed / 1_000_000 : null,
                    mac.Length == 0 ? null : string.Join("-", mac.Select(b => b.ToString("X2"))),
                    dhcp,
                    ip.UnicastAddresses.Select(a => $"{a.Address}/{a.PrefixLength}").ToList(),
                    ip.GatewayAddresses.Select(g => g.Address.ToString()).Where(g => g != "0.0.0.0").ToList(),
                    ip.DnsAddresses.Select(d => d.ToString()).ToList(),
                    string.IsNullOrEmpty(ip.DnsSuffix) ? null : ip.DnsSuffix);
            })
            .ToList();

    public async Task<PingResult> PingAsync(string host, int count, int timeoutMs, CancellationToken cancellationToken)
    {
        using var ping = new Ping();
        var replies = new List<string>();
        var times = new List<long>();
        string? address = null;
        count = Math.Clamp(count, 1, 20);
        for (var i = 0; i < count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                var reply = await ping.SendPingAsync(host, Math.Clamp(timeoutMs, 100, 10_000));
                address ??= reply.Address?.ToString();
                if (reply.Status == IPStatus.Success)
                {
                    times.Add(reply.RoundtripTime);
                    replies.Add($"{reply.RoundtripTime} ms");
                }
                else
                {
                    replies.Add(reply.Status.ToString());
                }
            }
            catch (PingException ex)
            {
                replies.Add(ex.InnerException?.Message ?? ex.Message);
                break;
            }

            if (i < count - 1)
            {
                await Task.Delay(500, cancellationToken);
            }
        }

        var sent = replies.Count;
        return new PingResult(host, address, sent, times.Count, sent == 0 ? 100 : (sent - times.Count) * 100 / sent,
            times.Count > 0 ? times.Min() : null, times.Count > 0 ? (long)times.Average() : null, times.Count > 0 ? times.Max() : null, replies);
    }

    public async Task<PortTestResult> PortTestAsync(string host, int port, int timeoutMs, bool tls, CancellationToken cancellationToken)
    {
        if (port is < 1 or > 65535)
        {
            throw new McpException("port must be 1-65535.");
        }

        var stopwatch = Stopwatch.StartNew();
        using var client = new TcpClient();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(Math.Clamp(timeoutMs, 100, 30_000));
        try
        {
            await client.ConnectAsync(host, port, timeout.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new PortTestResult(host, port, null, false, stopwatch.ElapsedMilliseconds, "Timed out (filtered by a firewall, or nothing answering)", null);
        }
        catch (SocketException ex)
        {
            return new PortTestResult(host, port, null, false, stopwatch.ElapsedMilliseconds, ex.SocketErrorCode switch
            {
                SocketError.ConnectionRefused => "Refused (reachable, but nothing is listening on the port)",
                SocketError.HostNotFound or SocketError.NoData => "The host name does not resolve",
                _ => ex.Message,
            }, null);
        }

        var connected = stopwatch.ElapsedMilliseconds;
        var address = (client.Client.RemoteEndPoint as IPEndPoint)?.Address.ToString();
        CertificateInfo? certificate = null;
        if (tls)
        {
            certificate = await ReadCertificateAsync(client.GetStream(), host, timeout.Token);
        }

        return new PortTestResult(host, port, address, true, connected, null, certificate);
    }

    public async Task<DnsResult> ResolveAsync(string name, CancellationToken cancellationToken)
    {
        var stopwatch = Stopwatch.StartNew();
        try
        {
            var entry = await Dns.GetHostEntryAsync(name, cancellationToken);
            return new DnsResult(name, entry.HostName, entry.AddressList.Select(a => a.ToString()).ToList(), entry.Aliases, stopwatch.ElapsedMilliseconds);
        }
        catch (SocketException ex)
        {
            throw new McpException($"{name} does not resolve: {ex.Message}");
        }
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "CA5359", Justification = "A diagnostic: certificate problems are reported in the result, not enforced.")]
    public async Task<HttpCheckResult> HttpCheckAsync(string url, bool head, int timeoutSeconds, bool includeBody, CancellationToken cancellationToken)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https"))
        {
            throw new McpException("url must be an absolute http or https URL.");
        }

        CertificateInfo? certificate = null;
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            Credentials = null,
            UseProxy = false, // a proxy would reach link-local targets on our behalf
            ConnectTimeout = TimeSpan.FromSeconds(Math.Clamp(timeoutSeconds, 1, 60)),
            ConnectCallback = async (context, token) =>
            {
                // Never reach cloud metadata endpoints (link-local), which hand out machine credentials.
                var addresses = await Dns.GetHostAddressesAsync(context.DnsEndPoint.Host, token);
                var target = addresses.FirstOrDefault(a => !IsLinkLocal(a)) ?? throw new HttpRequestException($"{context.DnsEndPoint.Host} resolves only to link-local addresses, which are not checked.");
                var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                try
                {
                    await socket.ConnectAsync(target, context.DnsEndPoint.Port, token);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            },
            SslOptions = new SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = (_, cert, _, errors) =>
                {
                    if (cert is not null)
                    {
                        certificate = Describe(new X509Certificate2(cert), errors, "TLS");
                    }

                    return true;
                },
            },
        };

        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(Math.Clamp(timeoutSeconds, 1, 120)) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("WindowsServerMcp-HttpCheck/1.0");
        var redirects = new List<string>();
        var current = uri;
        var stopwatch = Stopwatch.StartNew();
        try
        {
            for (var hop = 0; hop <= 5; hop++)
            {
                using var request = new HttpRequestMessage(head ? HttpMethod.Head : HttpMethod.Get, current);
                using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
                var status = (int)response.StatusCode;
                if (status is >= 300 and < 400 && response.Headers.Location is { } location && hop < 5)
                {
                    current = location.IsAbsoluteUri ? location : new Uri(current, location);
                    redirects.Add($"{status} -> {current}");
                    continue;
                }

                string? body = null;
                if (includeBody && !head)
                {
                    var buffer = new char[2048];
                    using var reader = new StreamReader(await response.Content.ReadAsStreamAsync(cancellationToken));
                    var read = await reader.ReadBlockAsync(buffer, cancellationToken);
                    body = new string(buffer, 0, read);
                }

                return new HttpCheckResult(url, current.ToString(), status, response.ReasonPhrase, stopwatch.ElapsedMilliseconds,
                    response.Headers.Server.ToString() is { Length: > 0 } server ? server : null,
                    response.Content.Headers.ContentType?.ToString(), response.Content.Headers.ContentLength, redirects, certificate, null, body);
            }

            throw new HttpRequestException("Too many redirects.");
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or AuthenticationException)
        {
            var error = ex is TaskCanceledException && !cancellationToken.IsCancellationRequested ? $"Timed out after {timeoutSeconds} s" : ex.InnerException?.Message ?? ex.Message;
            return new HttpCheckResult(url, current.ToString(), null, null, stopwatch.ElapsedMilliseconds, null, null, null, redirects, certificate, error, null);
        }
    }

    internal static bool IsLinkLocal(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        var bytes = address.GetAddressBytes();
        return address.AddressFamily == AddressFamily.InterNetwork ? bytes[0] == 169 && bytes[1] == 254 : address.IsIPv6LinkLocal || address.Equals(IPAddress.Parse("fd00:ec2::254"));
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Security", "CA5359", Justification = "A diagnostic: certificate problems are reported in the result, not enforced.")]
    private static async Task<CertificateInfo?> ReadCertificateAsync(NetworkStream stream, string host, CancellationToken cancellationToken)
    {
        CertificateInfo? info = null;
        await using var ssl = new SslStream(stream, leaveInnerStreamOpen: true, (_, cert, _, errors) =>
        {
            if (cert is not null)
            {
                info = Describe(new X509Certificate2(cert), errors, "TLS");
            }

            return true;
        });

        try
        {
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host }, cancellationToken);
            return info is null ? null : info with { Protocol = ssl.SslProtocol.ToString() };
        }
        catch (Exception ex) when (ex is AuthenticationException or IOException)
        {
            return info ?? new CertificateInfo("-", "-", default, default, 0, [], $"TLS handshake failed: {ex.Message}", "-");
        }
    }

    private static CertificateInfo Describe(X509Certificate2 certificate, SslPolicyErrors errors, string protocol)
    {
        var names = certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>().SelectMany(e => e.EnumerateDnsNames()).Take(20).ToList();
        var error = errors == SslPolicyErrors.None ? null : errors.ToString();
        return new CertificateInfo(certificate.Subject, certificate.Issuer, certificate.NotBefore, certificate.NotAfter,
            (int)Math.Floor((certificate.NotAfter - DateTime.Now).TotalDays), names, error, protocol);
    }

    private static Dictionary<int, string> ServiceNamesByProcess()
    {
        var map = new Dictionary<int, string>();
        try
        {
            using var searcher = new ManagementObjectSearcher("SELECT Name, ProcessId FROM Win32_Service WHERE ProcessId <> 0");
            foreach (ManagementObject service in searcher.Get())
            {
                using (service)
                {
                    var pid = Convert.ToInt32(service["ProcessId"]);
                    var name = (string)service["Name"];
                    map[pid] = map.TryGetValue(pid, out var existing) ? (existing.Length > 60 ? existing : existing + "," + name) : name;
                }
            }
        }
        catch (ManagementException)
        {
            // service names are a nicety
        }

        return map;
    }
}
