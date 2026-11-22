namespace WindowsServerMcp.Core.Configuration;

/// <summary>Contributes extra directories the file tools may use (e.g. every IIS site's physical path).</summary>
public interface IFileRootProvider
{
    IEnumerable<string> GetRoots();
}
