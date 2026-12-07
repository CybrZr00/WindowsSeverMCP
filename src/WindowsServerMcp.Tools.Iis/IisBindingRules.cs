using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using ModelContextProtocol;

namespace WindowsServerMcp.Tools.Iis;

/// <summary>An http or https binding: IP ("*" for all unassigned), port and host name ("" for any).</summary>
public sealed record BindingSpec(string Protocol, string Ip, int Port, string Host)
{
    public string Information => $"{(Ip.Contains(':', StringComparison.Ordinal) ? $"[{Ip}]" : Ip)}:{Port}:{Host}";

    /// <summary>The HTTP.sys certificate endpoint: hostnameport for SNI, else ipport (0.0.0.0 for "*").</summary>
    public string CertificateEndpoint(bool sni) =>
        sni ? $"hostnameport={Host}:{Port}" : $"ipport={(Ip == "*" ? "0.0.0.0" : Ip.Contains(':', StringComparison.Ordinal) ? $"[{Ip}]" : Ip)}:{Port}";

    public override string ToString() => $"{Protocol} {Information}";
}

/// <summary>A binding that already exists, on this site or another.</summary>
public sealed record ExistingBinding(string Site, BindingSpec Binding, bool Sni, string? CertificateHash);

/// <summary>Checks for new and changed IIS bindings, kept free of IIS so they can be tested.</summary>
public static partial class IisBindingRules
{
    private const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";

    public static BindingSpec Normalize(string protocol, int port, string? hostName, string? ipAddress)
    {
        var scheme = protocol?.Trim().ToLowerInvariant() switch
        {
            "http" => "http",
            "https" => "https",
            _ => throw new McpException($"protocol must be http or https, not '{protocol}'."),
        };

        if (port is < 1 or > 65535)
        {
            throw new McpException($"Port {port} is out of range (1-65535).");
        }

        var host = (hostName ?? string.Empty).Trim().TrimEnd('.').ToLowerInvariant();
        if (host.Length > 0)
        {
            var name = host.StartsWith("*.", StringComparison.Ordinal) ? host[2..] : host;
            if (Uri.CheckHostName(name) == UriHostNameType.Unknown || host.Contains(':', StringComparison.Ordinal))
            {
                throw new McpException($"'{hostName}' is not a valid host name.");
            }
        }

        var ip = (ipAddress ?? string.Empty).Trim().Trim('[', ']');
        if (ip is "" or "*" or "0.0.0.0")
        {
            ip = "*";
        }
        else if (IPAddress.TryParse(ip, out var address))
        {
            ip = address.ToString();
        }
        else
        {
            throw new McpException($"'{ipAddress}' is not an IP address; use * for all unassigned addresses.");
        }

        return new BindingSpec(scheme, ip, port, host);
    }

    /// <summary>Parses IIS bindingInformation ("ip:port:host", IPv6 in brackets); null for other protocols' formats.</summary>
    public static BindingSpec? Parse(string protocol, string information)
    {
        if (protocol is not ("http" or "https"))
        {
            return null;
        }

        string ip;
        string rest;
        if (information.StartsWith('['))
        {
            var close = information.IndexOf(']', StringComparison.Ordinal);
            if (close < 0 || close + 1 >= information.Length || information[close + 1] != ':')
            {
                return null;
            }

            ip = information[1..close];
            rest = information[(close + 2)..];
        }
        else
        {
            var colon = information.IndexOf(':', StringComparison.Ordinal);
            if (colon < 0)
            {
                return null;
            }

            ip = information[..colon];
            rest = information[(colon + 1)..];
        }

        var portEnd = rest.IndexOf(':', StringComparison.Ordinal);
        var portText = portEnd < 0 ? rest : rest[..portEnd];
        var host = portEnd < 0 ? string.Empty : rest[(portEnd + 1)..];
        return int.TryParse(portText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var port)
            ? new BindingSpec(protocol, ip is "" or "*" or "0.0.0.0" ? "*" : ip, port, host.ToLowerInvariant())
            : null;
    }

    /// <summary>
    /// Why the candidate cannot sit alongside the existing bindings, or null. Two bindings may not share
    /// ip:port:host; http and https may not share a port on overlapping addresses; and HTTP.sys keeps one
    /// certificate per ip:port (non-SNI) or host:port (SNI), so a second binding there must use the same one.
    /// </summary>
    public static string? Clash(BindingSpec candidate, bool sni, string? certificateHash, IEnumerable<ExistingBinding> existing)
    {
        foreach (var other in existing)
        {
            var b = other.Binding;
            if (b.Port != candidate.Port)
            {
                continue;
            }

            var sameAddress = b.Ip.Equals(candidate.Ip, StringComparison.OrdinalIgnoreCase);
            var overlapping = sameAddress || b.Ip == "*" || candidate.Ip == "*";
            if (sameAddress && b.Host.Equals(candidate.Host, StringComparison.OrdinalIgnoreCase))
            {
                return $"site '{other.Site}' already has the binding {b}.";
            }

            if (overlapping && b.Protocol != candidate.Protocol)
            {
                return $"port {b.Port} is used for {b.Protocol} by site '{other.Site}' ({b.Information}); http and https cannot share a port.";
            }

            if (candidate.Protocol != "https" || b.Protocol != "https" || certificateHash is null || other.CertificateHash is null
                || other.CertificateHash.Equals(certificateHash, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!sni && !other.Sni && sameAddress)
            {
                return $"site '{other.Site}' already serves certificate {other.CertificateHash} on {b.CertificateEndpoint(false)[7..]} without SNI, " +
                       "and HTTP.sys keeps one certificate per address and port. Give this binding a host name with SNI, or use the same certificate.";
            }

            if (sni && other.Sni && b.Host.Equals(candidate.Host, StringComparison.OrdinalIgnoreCase))
            {
                return $"site '{other.Site}' already serves certificate {other.CertificateHash} for {candidate.Host}:{candidate.Port}.";
            }
        }

        return null;
    }

    /// <summary>Whether a certificate's names cover the host: exact, or one wildcard label (*.example.com covers a.example.com only).</summary>
    public static bool NameCovers(IEnumerable<string> names, string host)
    {
        foreach (var pattern in names)
        {
            if (pattern.Equals(host, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (pattern.StartsWith("*.", StringComparison.Ordinal))
            {
                var dot = host.IndexOf('.', StringComparison.Ordinal);
                if (dot > 0 && host[dot..].Equals(pattern[1..], StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary>The DNS names a certificate is valid for: its SAN entries, or the subject CN when it has none.</summary>
    public static IReadOnlyList<string> DnsNames(X509Certificate2 certificate)
    {
        var names = certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>().SelectMany(san => san.EnumerateDnsNames()).ToList();
        if (names.Count == 0 && certificate.GetNameInfo(X509NameType.DnsName, forIssuer: false) is { Length: > 0 } cn)
        {
            names.Add(cn);
        }

        return names;
    }

    /// <summary>Reasons the certificate cannot serve HTTPS for the host (empty when it can).</summary>
    public static IReadOnlyList<string> CertificateProblems(X509Certificate2 certificate, string host, DateTime now)
    {
        var problems = new List<string>();
        if (!certificate.HasPrivateKey)
        {
            problems.Add("it has no private key on this server");
        }

        if (certificate.NotAfter <= now)
        {
            problems.Add($"it expired on {certificate.NotAfter:yyyy-MM-dd}");
        }
        else if (certificate.NotBefore > now)
        {
            problems.Add($"it is not valid until {certificate.NotBefore:yyyy-MM-dd}");
        }

        var usages = certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().ToList();
        if (usages.Count > 0 && !usages.Any(u => u.EnhancedKeyUsages.Cast<System.Security.Cryptography.Oid>().Any(o => o.Value == ServerAuthentication)))
        {
            problems.Add("it is not issued for server authentication");
        }

        if (host.Length > 0 && DnsNames(certificate) is var names && !NameCovers(names, host))
        {
            problems.Add($"it does not cover {host} (it covers {(names.Count == 0 ? "no DNS names" : string.Join(", ", names))})");
        }

        return problems;
    }

    /// <summary>A thumbprint as pasted (spaces, colons, invisible marks from the certificate dialog) reduced to 40 hex digits.</summary>
    public static string NormalizeThumbprint(string thumbprint)
    {
        var hex = new string((thumbprint ?? string.Empty).Where(char.IsAsciiHexDigit).ToArray()).ToUpperInvariant();
        return hex.Length == 40 ? hex : throw new McpException($"'{thumbprint}' is not a certificate thumbprint (40 hex digits). certificates_list shows them.");
    }

    public static string NormalizeStore(string? store) => (store ?? "My").Trim() switch
    {
        var s when s.Equals("My", StringComparison.OrdinalIgnoreCase) || s.Equals("Personal", StringComparison.OrdinalIgnoreCase) => "My",
        var s when s.Equals("WebHosting", StringComparison.OrdinalIgnoreCase) => "WebHosting",
        var s => throw new McpException($"certificateStore must be My or WebHosting, not '{s}'."),
    };

    /// <summary>Opens LocalMachine\{store} and returns the certificate, or throws a readable error.</summary>
    public static X509Certificate2 LoadCertificate(string thumbprint, string store)
    {
        using var certificates = new X509Store(store, StoreLocation.LocalMachine);
        certificates.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var found = certificates.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false);
        return found.Count > 0
            ? found[0]
            : throw new McpException($"No certificate {thumbprint} in LocalMachine\\{store}. certificates_list shows what is there.");
    }

    [GeneratedRegex(@"Certificate Hash\s*:\s*([0-9a-fA-F]{40})")]
    private static partial Regex HashLine();

    [GeneratedRegex(@"Application ID\s*:\s*(\{[0-9a-fA-F-]{36}\})")]
    private static partial Regex AppIdLine();

    /// <summary>IIS's application ID in HTTP.sys certificate bindings.</summary>
    public const string IisAppId = "{4dc3e181-e14b-4a21-b022-59fc669b0914}";

    /// <summary>What HTTP.sys has for an endpoint (netsh http show sslcert): the certificate hash and owning app, or nulls when nothing is bound.</summary>
    public static (string? Hash, string? AppId, string? Error) HttpSysCertificate(string endpoint)
    {
        var (exit, output) = Netsh("http", "show", "sslcert", endpoint);
        if (HashLine().Match(output) is { Success: true } hash)
        {
            return (hash.Groups[1].Value.ToUpperInvariant(), AppIdLine().Match(output) is { Success: true } app ? app.Groups[1].Value.ToLowerInvariant() : null, null);
        }

        // netsh exits non-zero with "The system cannot find the file specified" when nothing is bound.
        return exit == 0 || output.Contains("cannot find", StringComparison.OrdinalIgnoreCase)
            ? (null, null, null)
            : (null, null, output.Trim());
    }

    /// <summary>Deletes an HTTP.sys certificate binding (netsh http delete sslcert).</summary>
    public static string? DeleteHttpSysCertificate(string endpoint)
    {
        var (exit, output) = Netsh("http", "delete", "sslcert", endpoint);
        return exit == 0 ? null : output.Trim();
    }

    internal static (int Exit, string Output) Netsh(params string[] arguments)
    {
        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "netsh.exe"))
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var argument in arguments)
        {
            start.ArgumentList.Add(argument);
        }

        using var process = Process.Start(start) ?? throw new McpException("Could not start netsh.");
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(15_000))
        {
            process.Kill();
            throw new McpException("netsh did not answer within 15 seconds.");
        }

        return (process.ExitCode, output.Result + error.Result);
    }
}
