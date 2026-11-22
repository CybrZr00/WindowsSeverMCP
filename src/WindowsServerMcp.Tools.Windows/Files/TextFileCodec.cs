using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using ModelContextProtocol;

namespace WindowsServerMcp.Tools.Windows.Files;

/// <summary>A text file as loaded: content plus everything needed to write it back the same way.</summary>
public sealed record TextFile(string Text, Encoding Encoding, bool HasBom, string NewLine, string Sha256, long Length, DateTime LastWriteUtc)
{
    public string EncodingName => Encoding switch
    {
        UTF8Encoding => HasBom ? "utf-8-bom" : "utf-8",
        UnicodeEncoding u when u.CodePage == 1201 => "utf-16be",
        UnicodeEncoding => "utf-16le",
        _ => Encoding.WebName,
    };
}

/// <summary>Reads and writes text files without changing their encoding, BOM or line endings.</summary>
public static partial class TextFileCodec
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static TextFile Read(string path, long maxBytes)
    {
        var info = new FileInfo(path);
        if (!info.Exists)
        {
            throw new McpException($"'{path}' does not exist.");
        }

        if (info.Length > maxBytes)
        {
            throw new McpException($"'{path}' is {info.Length / 1048576d:0.0} MB, over the {maxBytes / 1048576d:0.#} MB limit. Use fs_tail or fs_search for large files.");
        }

        var bytes = ReadAllShared(path);
        var (encoding, bomLength) = Detect(bytes)
            ?? throw new McpException($"'{path}' looks like a binary file, so it is not shown as text.");
        var text = encoding.GetString(bytes, bomLength, bytes.Length - bomLength);
        return new TextFile(text, encoding, bomLength > 0, DetectNewLine(text), Sha256(bytes), info.Length, info.LastWriteTimeUtc);
    }

    /// <summary>Reads with sharing so files other processes hold open (logs, live config) can be read.</summary>
    public static byte[] ReadAllShared(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var buffer = new byte[stream.Length];
        stream.ReadExactly(buffer);
        return buffer;
    }

    public static string Sha256(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

    /// <summary>SHA-256 of a file's current bytes, or null when it does not exist (the precondition for "create").</summary>
    public static string? HashFile(string path)
    {
        if (!File.Exists(path))
        {
            return null;
        }

        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        return Convert.ToHexStringLower(SHA256.HashData(stream));
    }

    /// <summary>Encoding and BOM length, or null for binary content.</summary>
    public static (Encoding Encoding, int BomLength)? Detect(ReadOnlySpan<byte> bytes)
    {
        if (bytes.StartsWith((ReadOnlySpan<byte>)[0xEF, 0xBB, 0xBF]))
        {
            return (new UTF8Encoding(true), 3);
        }

        if (bytes.StartsWith((ReadOnlySpan<byte>)[0xFF, 0xFE]))
        {
            return (new UnicodeEncoding(bigEndian: false, byteOrderMark: true), 2);
        }

        if (bytes.StartsWith((ReadOnlySpan<byte>)[0xFE, 0xFF]))
        {
            return (new UnicodeEncoding(bigEndian: true, byteOrderMark: true), 2);
        }

        if (bytes[..Math.Min(bytes.Length, 8000)].Contains((byte)0))
        {
            return null;
        }

        try
        {
            StrictUtf8.GetCharCount(bytes);
            return (new UTF8Encoding(false), 0);
        }
        catch (DecoderFallbackException)
        {
            return (Encoding.Latin1, 0); // round-trips every byte unchanged
        }
    }

    public static bool LooksBinary(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        Span<byte> head = stackalloc byte[4096];
        var read = stream.Read(head);
        return Detect(head[..read]) is null;
    }

    public static string DetectNewLine(string text)
    {
        var crlf = 0;
        var lf = 0;
        for (var i = 0; i < text.Length; i++)
        {
            if (text[i] == '\n')
            {
                if (i > 0 && text[i - 1] == '\r')
                {
                    crlf++;
                }
                else
                {
                    lf++;
                }
            }
        }

        return crlf == 0 && lf == 0 ? Environment.NewLine : crlf >= lf ? "\r\n" : "\n";
    }

    public static string NormalizeNewLines(string text, string newLine) => AnyNewLine().Replace(text, newLine);

    public static byte[] Encode(string text, Encoding encoding, bool withBom)
    {
        var body = encoding.GetBytes(text);
        if (!withBom)
        {
            return body;
        }

        var preamble = encoding.GetPreamble();
        if (preamble.Length == 0)
        {
            return body;
        }

        var result = new byte[preamble.Length + body.Length];
        preamble.CopyTo(result, 0);
        body.CopyTo(result, preamble.Length);
        return result;
    }

    /// <summary>
    /// Writes via a temp file in the same folder, then swaps it in with File.Replace (which keeps the
    /// original's ACL and attributes), so readers never see a half-written file.
    /// </summary>
    public static void WriteAtomic(string path, byte[] bytes)
    {
        var directory = Path.GetDirectoryName(path)!;
        var temp = Path.Combine(directory, $".{Path.GetFileName(path)}.smcp-{Guid.NewGuid():N}.tmp");
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            {
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }

            if (File.Exists(path))
            {
                File.Replace(temp, path, destinationBackupFileName: null, ignoreMetadataErrors: true);
            }
            else
            {
                File.Move(temp, path);
            }
        }
        finally
        {
            if (File.Exists(temp))
            {
                File.Delete(temp);
            }
        }
    }

    [GeneratedRegex(@"\r\n|\r|\n")]
    private static partial Regex AnyNewLine();
}
