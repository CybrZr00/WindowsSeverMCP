namespace WindowsServerMcp.Core.Configuration;

/// <summary>
/// Case-insensitive name lists where an entry ending in <c>*</c> is a prefix match, e.g.
/// <c>GoogleUpdaterService*</c> for services whose names carry a version number.
/// </summary>
public sealed class NamePatterns
{
    private readonly HashSet<string> _exact = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _prefixes = [];

    public NamePatterns(IEnumerable<string> patterns)
    {
        foreach (var pattern in patterns.Where(p => !string.IsNullOrWhiteSpace(p)).Select(p => p.Trim()))
        {
            if (pattern.EndsWith('*'))
            {
                _prefixes.Add(pattern[..^1]);
            }
            else
            {
                _exact.Add(pattern);
            }
        }
    }

    public bool Matches(string name) =>
        _exact.Contains(name) || _prefixes.Exists(p => name.StartsWith(p, StringComparison.OrdinalIgnoreCase));
}
