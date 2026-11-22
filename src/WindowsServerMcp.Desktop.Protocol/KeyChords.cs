using System.Globalization;

namespace WindowsServerMcp.Desktop.Protocol;

/// <summary>One key press with modifiers held: ctrl+shift+s is Modifiers [Control, Shift], Key S (Win32 virtual-key codes).</summary>
public sealed record KeyChord(IReadOnlyList<ushort> Modifiers, ushort Key, string Text);

/// <summary>
/// Parses key sequences like "ctrl+s", "alt+f4", "enter" or "ctrl+a, delete" (chords separated by commas or
/// spaces) into virtual-key codes, refusing anything unknown rather than guessing.
/// </summary>
public static class KeyChords
{
    public const ushort Shift = 0x10;
    public const ushort Control = 0x11;
    public const ushort Alt = 0x12;
    public const ushort Windows = 0x5B;

    private static readonly Dictionary<string, ushort> ModifierNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ["ctrl"] = Control, ["control"] = Control,
        ["alt"] = Alt, ["menu"] = Alt,
        ["shift"] = Shift,
        ["win"] = Windows, ["windows"] = Windows, ["meta"] = Windows, ["super"] = Windows,
    };

    private static readonly Dictionary<string, ushort> KeyNames = BuildKeyNames();

    public static IReadOnlyList<KeyChord> Parse(string keys)
    {
        if (string.IsNullOrWhiteSpace(keys))
        {
            throw new FormatException("No keys given. Examples: enter, ctrl+s, alt+f4, ctrl+shift+esc.");
        }

        var chords = new List<KeyChord>();
        foreach (var token in keys.Split([',', ' ', '\t'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            chords.Add(ParseChord(token));
        }

        if (chords.Count > 50)
        {
            throw new FormatException("At most 50 key chords per call; use desktop_type for text.");
        }

        return chords;
    }

    private static KeyChord ParseChord(string token)
    {
        if (token.Length > 1 && token.EndsWith('+') && !token.EndsWith("++", StringComparison.Ordinal))
        {
            throw new FormatException($"'{token}' ends with '+' but names no key.");
        }

        // "ctrl++" means ctrl and the plus key.
        string[] parts = token == "+" ? ["+"]
            : token.EndsWith("++", StringComparison.Ordinal) ? [.. token[..^2].Split('+', StringSplitOptions.RemoveEmptyEntries), "+"]
            : token.Split('+', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0)
        {
            throw new FormatException($"'{token}' is not a key.");
        }

        var modifiers = new List<ushort>();
        for (var i = 0; i < parts.Length - 1; i++)
        {
            if (!ModifierNames.TryGetValue(parts[i], out var modifier))
            {
                throw new FormatException($"'{parts[i]}' in '{token}' is not a modifier (ctrl, alt, shift, win).");
            }

            if (!modifiers.Contains(modifier))
            {
                modifiers.Add(modifier);
            }
        }

        var last = parts[^1];
        if (ModifierNames.TryGetValue(last, out var lone) && parts.Length == 1)
        {
            return new KeyChord([], lone, token); // a modifier on its own, e.g. "win"
        }

        if (!KeyNames.TryGetValue(last, out var key))
        {
            throw new FormatException($"'{last}' is not a key name. Use letters, digits, f1-f24, enter, tab, esc, space, backspace, delete, insert, home, end, pageup, pagedown, up, down, left, right, or punctuation.");
        }

        return new KeyChord(modifiers, key, token);
    }

    private static Dictionary<string, ushort> BuildKeyNames()
    {
        var names = new Dictionary<string, ushort>(StringComparer.OrdinalIgnoreCase)
        {
            ["enter"] = 0x0D, ["return"] = 0x0D,
            ["tab"] = 0x09,
            ["esc"] = 0x1B, ["escape"] = 0x1B,
            ["space"] = 0x20, ["spacebar"] = 0x20,
            ["backspace"] = 0x08, ["back"] = 0x08,
            ["delete"] = 0x2E, ["del"] = 0x2E,
            ["insert"] = 0x2D, ["ins"] = 0x2D,
            ["home"] = 0x24, ["end"] = 0x23,
            ["pageup"] = 0x21, ["pgup"] = 0x21, ["prior"] = 0x21,
            ["pagedown"] = 0x22, ["pgdn"] = 0x22, ["next"] = 0x22,
            ["up"] = 0x26, ["down"] = 0x28, ["left"] = 0x25, ["right"] = 0x27,
            ["arrowup"] = 0x26, ["arrowdown"] = 0x28, ["arrowleft"] = 0x25, ["arrowright"] = 0x27,
            ["capslock"] = 0x14, ["numlock"] = 0x90, ["scrolllock"] = 0x91,
            ["printscreen"] = 0x2C, ["prtsc"] = 0x2C, ["pause"] = 0x13,
            ["apps"] = 0x5D, ["contextmenu"] = 0x5D,
            [";"] = 0xBA, ["="] = 0xBB, ["+"] = 0xBB, [","] = 0xBC, ["comma"] = 0xBC, ["-"] = 0xBD, ["minus"] = 0xBD,
            ["."] = 0xBE, ["period"] = 0xBE, ["/"] = 0xBF, ["`"] = 0xC0, ["["] = 0xDB, ["\\"] = 0xDC, ["]"] = 0xDD, ["'"] = 0xDE,
            ["plus"] = 0xBB,
        };

        for (var c = 'a'; c <= 'z'; c++)
        {
            names[c.ToString()] = (ushort)char.ToUpperInvariant(c);
        }

        for (var d = 0; d <= 9; d++)
        {
            names[d.ToString(CultureInfo.InvariantCulture)] = (ushort)('0' + d);
        }

        for (var f = 1; f <= 24; f++)
        {
            names["f" + f.ToString(CultureInfo.InvariantCulture)] = (ushort)(0x70 + f - 1);
        }

        return names;
    }
}
