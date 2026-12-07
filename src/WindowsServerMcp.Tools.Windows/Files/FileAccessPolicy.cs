using System.IO.Enumeration;
using System.Runtime.InteropServices;
using Microsoft.Extensions.Options;
using Microsoft.Win32.SafeHandles;
using ModelContextProtocol;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Hosting;

namespace WindowsServerMcp.Tools.Windows.Files;

public enum FileIntent
{
    Read,
    Write,
}

/// <param name="Path">The normalised path as the caller named it.</param>
/// <param name="RealPath">The final path after junctions and symlinks; this is what was checked and what is used.</param>
public sealed record ResolvedPath(string Path, string RealPath, bool Exists, bool IsDirectory);

/// <summary>
/// Decides which paths the file tools may touch. A path is allowed only when its real location
/// (after junctions and symlinks) is under an allowed root, it is not inside this MCP's own install
/// folder or data directory, and its name does not match a denied pattern. UNC paths, device paths
/// and alternate data streams are refused outright.
/// </summary>
public sealed partial class FileAccessPolicy(
    IOptionsMonitor<ServerMcpOptions> options,
    ServerMcpHostInfo host,
    IEnumerable<IFileRootProvider> providers,
    TimeProvider time)
{
    private static readonly TimeSpan RootCacheLifetime = TimeSpan.FromSeconds(60);
    private readonly Lock _gate = new();
    private IReadOnlyList<string>? _roots;
    private DateTimeOffset _rootsLoaded;

    public IReadOnlyList<string> Roots()
    {
        lock (_gate)
        {
            if (_roots is not null && time.GetUtcNow() - _rootsLoaded < RootCacheLifetime)
            {
                return _roots;
            }
        }

        var configured = options.CurrentValue.Files.AllowedRoots.Select(Environment.ExpandEnvironmentVariables);
        var provided = options.CurrentValue.Files.IncludeIisSitePaths
            ? providers.SelectMany(p =>
            {
                try
                {
                    return p.GetRoots().ToList();
                }
                catch (Exception ex) when (ex is McpException or UnauthorizedAccessException or IOException or InvalidOperationException)
                {
                    return [];
                }
            })
            : [];

        var roots = configured.Concat(provided)
            .Where(r => !string.IsNullOrWhiteSpace(r) && System.IO.Path.IsPathFullyQualified(r) && !r.StartsWith(@"\\", StringComparison.Ordinal))
            .Select(r => Trim(RealPathOrSelf(System.IO.Path.GetFullPath(r))))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        lock (_gate)
        {
            _roots = roots;
            _rootsLoaded = time.GetUtcNow();
        }

        return roots;
    }

    public ResolvedPath Resolve(string path, FileIntent intent)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            throw new McpException("A path is required.");
        }

        var expanded = Environment.ExpandEnvironmentVariables(path.Trim().Trim('"'));
        if (expanded.StartsWith(@"\\", StringComparison.Ordinal) || expanded.StartsWith("//", StringComparison.Ordinal))
        {
            throw new McpException("UNC and device paths are not allowed; use a local path such as D:\\Sites\\Shop\\appsettings.json.");
        }

        if (!System.IO.Path.IsPathFullyQualified(expanded))
        {
            throw new McpException($"'{path}' is not an absolute path. Use a full path such as D:\\Sites\\Shop\\appsettings.json.");
        }

        var full = System.IO.Path.GetFullPath(expanded);
        if (full.IndexOf(':', 2) >= 0)
        {
            throw new McpException("Alternate data streams (':' in a file name) are not allowed.");
        }

        var exists = File.Exists(full) || Directory.Exists(full);
        string real;
        if (exists)
        {
            real = RealPathOrSelf(full);
        }
        else
        {
            // Resolve the nearest existing ancestor so a junction higher up cannot smuggle a new file out of the root.
            var ancestor = System.IO.Path.GetDirectoryName(full);
            while (ancestor is not null && !Directory.Exists(ancestor))
            {
                ancestor = System.IO.Path.GetDirectoryName(ancestor);
            }

            real = ancestor is null ? full : System.IO.Path.Combine(RealPathOrSelf(ancestor), System.IO.Path.GetRelativePath(ancestor, full));
        }

        var roots = Roots();
        if (!roots.Any(root => IsUnder(real, root)))
        {
            var reason = string.Equals(real, full, StringComparison.OrdinalIgnoreCase) ? string.Empty : $" (it resolves to {real})";
            throw new McpException($"'{full}'{reason} is outside the folders the file tools may use: {string.Join(", ", roots)}. " +
                                   "Add a folder to ServerMcp:Files:AllowedRoots to allow it.");
        }

        foreach (var own in new[] { host.ContentRoot, host.DataDirectory })
        {
            if (IsUnder(real, Trim(RealPathOrSelf(System.IO.Path.GetFullPath(own)))))
            {
                throw new McpException($"'{full}' belongs to this MCP server itself (its install folder or data). The file tools never touch it.");
            }
        }

        var isDirectory = Directory.Exists(real);
        var name = System.IO.Path.GetFileName(real);
        if (!isDirectory && options.CurrentValue.Files.DeniedPatterns.FirstOrDefault(p => FileSystemName.MatchesSimpleExpression(p, name, ignoreCase: true)) is { } pattern)
        {
            throw new McpException($"Files matching '{pattern}' (private keys and similar) are never {(intent == FileIntent.Read ? "read" : "written")} by the file tools.");
        }

        return new ResolvedPath(full, real, exists, isDirectory);
    }

    /// <summary>True when the file name matches a denied pattern (used to skip files while listing or searching).</summary>
    public bool IsDeniedName(string fileName) =>
        options.CurrentValue.Files.DeniedPatterns.Any(p => FileSystemName.MatchesSimpleExpression(p, fileName, ignoreCase: true));

    /// <summary>The real paths of this MCP's install folder and data directory.</summary>
    public IReadOnlyList<string> OwnFolders() =>
        [.. new[] { host.ContentRoot, host.DataDirectory }.Select(own => Trim(RealPathOrSelf(System.IO.Path.GetFullPath(own))))];

    /// <summary>
    /// Entries under a folder <see cref="Resolve"/> allowed, without leaving the policy while recursing: this
    /// MCP's own folders are skipped and never entered, junctions and symlinked folders are listed but not
    /// entered, and denied file names are skipped. With <paramref name="filesOnly"/>, linked files (which could
    /// point anywhere) are skipped too, since their content would be read.
    /// </summary>
    public IEnumerable<FileSystemInfo> Enumerate(ResolvedPath folder, string? pattern, bool recursive, bool filesOnly)
    {
        var own = OwnFolders();
        var denied = options.CurrentValue.Files.DeniedPatterns.ToArray();
        var match = string.IsNullOrWhiteSpace(pattern) ? "*" : pattern;
        var enumeration = new EnumerationOptions { RecurseSubdirectories = recursive, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.System };

        bool IsOwn(string fullPath)
        {
            foreach (var folder in own)
            {
                if (IsUnder(fullPath, folder))
                {
                    return true;
                }
            }

            return false;
        }

        return new FileSystemEnumerable<FileSystemInfo>(folder.RealPath, (ref FileSystemEntry entry) => entry.ToFileSystemInfo(), enumeration)
        {
            ShouldIncludePredicate = (ref FileSystemEntry entry) =>
            {
                var isLink = (entry.Attributes & FileAttributes.ReparsePoint) != 0;
                if ((filesOnly && (entry.IsDirectory || isLink)) || IsOwn(entry.ToFullPath()))
                {
                    return false;
                }

                var name = entry.FileName;
                if (!entry.IsDirectory)
                {
                    foreach (var deniedPattern in denied)
                    {
                        if (FileSystemName.MatchesSimpleExpression(deniedPattern, name, ignoreCase: true))
                        {
                            return false;
                        }
                    }
                }

                return FileSystemName.MatchesSimpleExpression(match, name, ignoreCase: true);
            },
            ShouldRecursePredicate = (ref FileSystemEntry entry) =>
                (entry.Attributes & FileAttributes.ReparsePoint) == 0 && !IsOwn(entry.ToFullPath()),
        };
    }

    internal static bool IsUnder(string path, string root)
    {
        var trimmedRoot = Trim(root);
        var trimmedPath = Trim(path);
        return trimmedPath.Equals(trimmedRoot, StringComparison.OrdinalIgnoreCase)
               || trimmedPath.StartsWith(trimmedRoot + System.IO.Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)
               || (trimmedRoot.EndsWith(':') && trimmedPath.StartsWith(trimmedRoot + System.IO.Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase));
    }

    private static string Trim(string path) =>
        path.Length > 3 ? path.TrimEnd(System.IO.Path.DirectorySeparatorChar, System.IO.Path.AltDirectorySeparatorChar) : path.TrimEnd('\\', '/').TrimEnd();

    /// <summary>The final path of an existing file or directory (junctions and symlinks followed), or the input if it cannot be opened.</summary>
    internal static string RealPathOrSelf(string path)
    {
        using var handle = Native.CreateFile(path, 0, 0x7, 0, 3 /* OPEN_EXISTING */, 0x02000000 /* FILE_FLAG_BACKUP_SEMANTICS */, 0);
        if (handle.IsInvalid)
        {
            return path;
        }

        var buffer = new char[1024];
        uint length;
        unsafe
        {
            fixed (char* pointer = buffer)
            {
                length = Native.GetFinalPathNameByHandle(handle, pointer, (uint)buffer.Length, 0);
            }

            if (length > buffer.Length)
            {
                buffer = new char[length];
                fixed (char* pointer = buffer)
                {
                    length = Native.GetFinalPathNameByHandle(handle, pointer, (uint)buffer.Length, 0);
                }
            }
        }

        if (length == 0)
        {
            return path;
        }

        var final = new string(buffer, 0, (int)length);
        if (final.StartsWith(@"\\?\UNC\", StringComparison.Ordinal))
        {
            return @"\\" + final[8..];
        }

        return final.StartsWith(@"\\?\", StringComparison.Ordinal) ? final[4..] : final;
    }

    private static partial class Native
    {
        [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
        internal static partial SafeFileHandle CreateFile(string fileName, uint desiredAccess, uint shareMode, nint securityAttributes, uint creationDisposition, uint flagsAndAttributes, nint templateFile);

        [LibraryImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW", SetLastError = true)]
        internal static unsafe partial uint GetFinalPathNameByHandle(SafeFileHandle file, char* buffer, uint bufferLength, uint flags);
    }
}
