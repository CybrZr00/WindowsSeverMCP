using System.Security.Cryptography;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using WindowsServerMcp.Core;
using WindowsServerMcp.Core.Audit;
using WindowsServerMcp.Core.Pairing;
using WindowsServerMcp.Core.Storage;
using WindowsServerMcp.Core.Sts;

namespace WindowsServerMcp.Host.Pages;

[Authorize(Policy = McpPolicies.Admin)]
public sealed class DevicesModel(
    DeviceStore devices,
    IStsClient sts,
    IDataProtectionProvider dataProtection,
    SecurityEventLog securityLog,
    TimeProvider time) : PageModel
{
    public IReadOnlyList<DeviceView> Devices { get; private set; } = [];

    public bool ShowAll { get; private set; }

    [TempData]
    public string? Message { get; set; }

    public void OnGet(bool all = false)
    {
        ShowAll = all;
        var now = time.GetUtcNow();
        Devices = devices.List(includeRevoked: all).Select(d => DeviceView.From(d, null, now)).ToList();
    }

    public async Task<IActionResult> OnPostRevokeAsync(string id, CancellationToken cancellationToken)
    {
        var device = devices.Get(id);
        if (device is null)
        {
            return NotFound();
        }

        string? refreshToken = null;
        if (device.ProtectedRefreshToken is { } protectedToken)
        {
            try
            {
                refreshToken = dataProtection.CreateProtector(PairingService.RefreshTokenPurpose).Unprotect(protectedToken);
            }
            catch (CryptographicException)
            {
                // Cannot revoke at the STS; revoking locally still cuts the device off.
            }
        }

        var by = User.Identity?.Name ?? "an administrator";
        if (devices.Revoke(device.Id, $"Revoked by {by} on the /devices page.", time.GetUtcNow()))
        {
            securityLog.Write(SecurityEventLog.DeviceRevoked, $"Device '{device.Name}' ({device.Id}) owned by {device.OwnerName} was revoked by {by}.", warning: true);
            if (refreshToken is not null)
            {
                await sts.RevokeRefreshTokenAsync(refreshToken, cancellationToken);
            }

            Message = $"Revoked {device.Name}.";
        }

        return RedirectToPage();
    }
}
