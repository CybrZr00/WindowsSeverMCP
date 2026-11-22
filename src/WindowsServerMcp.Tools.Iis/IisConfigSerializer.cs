using System.Globalization;
using System.Runtime.InteropServices;
using Microsoft.Web.Administration;
using WindowsServerMcp.Core.Security;

namespace WindowsServerMcp.Tools.Iis;

/// <summary>Turns an IIS configuration element into a plain JSON-friendly tree, masking secrets.</summary>
internal static class IisConfigSerializer
{
    public static Dictionary<string, object?> Serialize(ConfigurationElement element, int depth, bool includeDefaults)
    {
        var node = new Dictionary<string, object?>(StringComparer.Ordinal);

        foreach (var attribute in element.Attributes)
        {
            if (!includeDefaults && attribute.IsInheritedFromDefaultValue)
            {
                continue;
            }

            node[attribute.Name] = SecretRedactor.IsSecretName(attribute.Name) && attribute.Value is not null and not ""
                ? SecretRedactor.Mask
                : Format(attribute.Value);
        }

        if (depth <= 0)
        {
            return node;
        }

        foreach (var child in element.ChildElements)
        {
            var serialized = Serialize(child, depth - 1, includeDefaults);
            if (serialized.Count > 0)
            {
                node[child.ElementTagName] = serialized;
            }
        }

        if (element.Schema?.CollectionSchema is not null)
        {
            try
            {
                var items = element.GetCollection().Select(item => (object?)Serialize(item, depth - 1, includeDefaults: true)).ToList();
                if (items.Count > 0)
                {
                    node["items"] = items;
                }
            }
            catch (Exception ex) when (ex is COMException or InvalidOperationException)
            {
                // Not a readable collection at this level.
            }
        }

        return node;
    }

    private static object? Format(object? value) => value switch
    {
        null => null,
        TimeSpan span => span.ToString("c", CultureInfo.InvariantCulture),
        byte[] bytes => Convert.ToHexString(bytes),
        _ => value,
    };
}
