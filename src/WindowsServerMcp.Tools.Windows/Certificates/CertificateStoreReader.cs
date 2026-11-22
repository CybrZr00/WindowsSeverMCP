using System.ComponentModel;
using System.Security.Cryptography.X509Certificates;
using ModelContextProtocol;
using ModelContextProtocol.Server;
using WindowsServerMcp.Core.Policy;

namespace WindowsServerMcp.Tools.Windows.Certificates;

public sealed record CertificateInfo(
    string Thumbprint,
    string Subject,
    string Issuer,
    string? FriendlyName,
    IReadOnlyList<string> DnsNames,
    DateTimeOffset NotBefore,
    DateTimeOffset NotAfter,
    int DaysLeft,
    bool HasPrivateKey,
    string Store);

/// <summary>Reads certificates from the LocalMachine stores.</summary>
public sealed class CertificateStoreReader
{
    public IReadOnlyList<CertificateInfo> List(string storeName)
    {
        using var store = new X509Store(storeName, StoreLocation.LocalMachine);
        try
        {
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        }
        catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or UnauthorizedAccessException)
        {
            throw new McpException($"Cannot open the LocalMachine\\{storeName} certificate store: {ex.Message}");
        }

        return store.Certificates.Select(c => Describe(c, storeName)).OrderBy(c => c.NotAfter).ToList();
    }

    public CertificateInfo? Find(string thumbprint, string storeName)
    {
        using var store = new X509Store(storeName, StoreLocation.LocalMachine);
        try
        {
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        }
        catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or UnauthorizedAccessException)
        {
            return null;
        }

        var found = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false);
        return found.Count == 0 ? null : Describe(found[0], storeName);
    }

    public static CertificateInfo Describe(X509Certificate2 certificate, string storeName)
    {
        var dnsNames = new List<string>();
        foreach (var extension in certificate.Extensions)
        {
            if (extension is X509SubjectAlternativeNameExtension san)
            {
                dnsNames.AddRange(san.EnumerateDnsNames());
            }
        }

        var notAfter = new DateTimeOffset(certificate.NotAfter);
        return new CertificateInfo(
            Thumbprint: certificate.Thumbprint,
            Subject: certificate.Subject,
            Issuer: certificate.Issuer,
            FriendlyName: string.IsNullOrEmpty(certificate.FriendlyName) ? null : certificate.FriendlyName,
            DnsNames: dnsNames,
            NotBefore: new DateTimeOffset(certificate.NotBefore),
            NotAfter: notAfter,
            DaysLeft: (int)Math.Floor((notAfter - DateTimeOffset.Now).TotalDays),
            HasPrivateKey: certificate.HasPrivateKey,
            Store: storeName);
    }
}

[McpServerToolType]
public sealed class CertificateTools(CertificateStoreReader certificates)
{
    [McpServerTool(Name = "certificates_list", Title = "List certificates", ReadOnly = true, Idempotent = true, OpenWorld = false)]
    [Description("Certificates in a LocalMachine store (default 'My', also 'WebHosting', 'Root', 'CA'), soonest expiry first, with subject, DNS names, thumbprint, days left and whether the private key is present.")]
    [RiskTier(RiskTier.Read)]
    public IReadOnlyList<CertificateInfo> List(
        [Description("Store name: My (default), WebHosting, Root, CA, …")] string store = "My",
        [Description("Only certificates expiring within this many days (expired ones included). Omit for all.")] int? expiringWithinDays = null)
    {
        var all = certificates.List(store);
        return expiringWithinDays is { } days ? all.Where(c => c.DaysLeft <= days).ToList() : all;
    }
}
