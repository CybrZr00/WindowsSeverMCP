using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ModelContextProtocol;
using ModelContextProtocol.Server;
using WindowsServerMcp.Core.Approvals;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Hosting;
using WindowsServerMcp.Core.Policy;
using WindowsServerMcp.Core.Security;
using WindowsServerMcp.Tools.Windows.Files;

namespace WindowsServerMcp.Tests;

public sealed class JsonTextEditorTests
{
    private static readonly string Settings = """
        {
          // logging settings
          "Logging": {
            "LogLevel": {
              "Default": "Information", /* keep this comment */
              "Microsoft.AspNetCore": "Warning"
            }
          },
          "AllowedHosts": "*"
        }
        """.ReplaceLineEndings("\n");

    [Theory]
    [InlineData("/Logging/LogLevel/Default")]
    [InlineData("Logging:LogLevel:Default")]
    [InlineData("logging:loglevel:default")] // configuration keys are case-insensitive
    public void Replaces_only_the_value_bytes_keeping_comments_and_layout(string key)
    {
        var result = JsonTextEditor.SetValue(Settings, key, "\"Debug\"", createMissing: false);

        Assert.Equal(Settings.Replace("\"Information\"", "\"Debug\"", StringComparison.Ordinal), result.Text);
        Assert.Equal("\"Information\"", result.OldValue);
        Assert.False(result.Created);
    }

    [Fact]
    public void Adds_a_missing_property_with_its_siblings_indentation()
    {
        var result = JsonTextEditor.SetValue(Settings, "Logging:LogLevel:System", "\"Error\"", createMissing: true);

        Assert.True(result.Created);
        Assert.Contains("      \"Microsoft.AspNetCore\": \"Warning\",\n      \"System\": \"Error\"\n    }", result.Text, StringComparison.Ordinal);
        Assert.Contains("/* keep this comment */", result.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void Creates_missing_parent_objects()
    {
        var result = JsonTextEditor.SetValue(Settings, "Kestrel:Limits:MaxRequestBodySize", "1000", createMissing: true);

        Assert.EndsWith("""
              "AllowedHosts": "*",
              "Kestrel": {
                "Limits": {
                  "MaxRequestBodySize": 1000
                }
              }
            }
            """.ReplaceLineEndings("\n"), result.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void Keeps_a_trailing_comma_style()
    {
        var result = JsonTextEditor.SetValue("{\n  \"A\": 1,\n}", "B", "2", createMissing: true);

        Assert.Equal("{\n  \"A\": 1,\n  \"B\": 2,\n}", result.Text);
    }

    [Fact]
    public void Opens_up_an_empty_object()
    {
        var result = JsonTextEditor.SetValue("{\n  \"A\": {}\n}", "A:B", "true", createMissing: true);

        Assert.Equal("{\n  \"A\": {\n    \"B\": true\n  }\n}", result.Text);
    }

    [Fact]
    public void An_object_holding_only_comments_keeps_them()
    {
        var result = JsonTextEditor.SetValue("{\n  \"A\": {\n    // set B here\n  }\n}", "A:B", "true", createMissing: true);

        Assert.Equal("{\n  \"A\": {\n    // set B here\n    \"B\": true\n  }\n}", result.Text);
    }

    [Fact]
    public void Edits_array_elements_and_whole_objects()
    {
        Assert.Equal("{\"Urls\":[\"a\",\"c\"]}", JsonTextEditor.SetValue("{\"Urls\":[\"a\",\"b\"]}", "/Urls/1", "\"c\"", false).Text);

        var replaced = JsonTextEditor.SetValue(Settings, "Logging", "{\"LogLevel\":{\"Default\":\"Warning\"}}", false);
        using var document = JsonDocument.Parse(replaced.Text, new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip });
        Assert.Equal("Warning", document.RootElement.GetProperty("Logging").GetProperty("LogLevel").GetProperty("Default").GetString());
        Assert.Contains("  \"Logging\": {\n    \"LogLevel\": {\n      \"Default\": \"Warning\"\n    }\n  },", replaced.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void Bare_words_become_strings_and_say_so()
    {
        var result = JsonTextEditor.SetValue(Settings, "AllowedHosts", "example.com", false);

        Assert.True(result.ValueTreatedAsString);
        Assert.Contains("\"AllowedHosts\": \"example.com\"", result.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void Refuses_what_it_cannot_do_safely()
    {
        Assert.Throws<McpException>(() => JsonTextEditor.SetValue(Settings, "Logging:Nope", "1", createMissing: false));
        Assert.Throws<McpException>(() => JsonTextEditor.SetValue(Settings, "AllowedHosts:Inner", "1", createMissing: true));
        Assert.Throws<McpException>(() => JsonTextEditor.SetValue("{\"A\":[1]}", "/A/5", "1", false));
        Assert.Throws<McpException>(() => JsonTextEditor.SetValue("{ not json", "A", "1", false));
        Assert.Throws<McpException>(() => JsonTextEditor.SetValue(Settings, "", "1", false));
    }

    [Fact]
    public void Pointer_escapes_are_honoured() =>
        Assert.Equal(["a/b", "c~d"], JsonTextEditor.ParsePointer("/a~1b/c~0d"));

    [Fact]
    public void Removes_a_member_with_its_comma()
    {
        var middle = JsonTextEditor.Remove("{\n  \"A\": 1,\n  \"B\": 2,\n  \"C\": 3\n}", "B");
        Assert.Equal("{\n  \"A\": 1,\n  \"C\": 3\n}", middle.Text);
        Assert.Equal("2", middle.OldValue);

        // The last member takes the comma before it, and the comment after that comma stays.
        Assert.Equal("{\n  \"A\": 1 // keep\n}", JsonTextEditor.Remove("{\n  \"A\": 1, // keep\n  \"B\": 2\n}", "b").Text);
        Assert.Equal("{\n}", JsonTextEditor.Remove("{\n  \"A\": 1\n}", "A").Text);
        Assert.Equal("{\r\n  \"B\": 2\r\n}", JsonTextEditor.Remove("{\r\n  \"A\": 1,\r\n  \"B\": 2\r\n}", "A").Text);
        Assert.Equal("{\"Urls\":[\"a\",\"c\"]}", JsonTextEditor.Remove("{\"Urls\":[\"a\",\"b\",\"c\"]}", "Urls:1").Text);

        var nested = JsonTextEditor.Remove(Settings, "Logging:LogLevel:Microsoft.AspNetCore");
        Assert.Contains("\"Default\": \"Information\" /* keep this comment */\n    }", nested.Text, StringComparison.Ordinal);
        Assert.Contains("// logging settings", nested.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void Refuses_to_remove_what_is_not_there()
    {
        Assert.Throws<McpException>(() => JsonTextEditor.Remove(Settings, "Logging:Nope"));
        Assert.Throws<McpException>(() => JsonTextEditor.Remove("{\"Urls\":[\"a\"]}", "Urls:-"));
    }

    [Theory]
    [InlineData("Urls:-")]
    [InlineData("/Urls/1")]
    public void Appends_to_an_array(string key)
    {
        Assert.Equal("{\"Urls\":[\"a\", \"b\"]}", JsonTextEditor.SetValue("{\"Urls\":[\"a\"]}", key, "\"b\"", createMissing: true).Text);
        Assert.Equal(
            "{\n  \"Urls\": [\n    \"a\",\n    \"b\"\n  ]\n}",
            JsonTextEditor.SetValue("{\n  \"Urls\": [\n    \"a\"\n  ]\n}", key, "\"b\"", createMissing: true).Text);
    }

    [Fact]
    public void Appends_into_an_empty_array() =>
        Assert.Equal("{\n  \"Urls\": [\n    \"b\"\n  ]\n}", JsonTextEditor.SetValue("{\n  \"Urls\": []\n}", "Urls:-", "\"b\"", createMissing: true).Text);

    [Fact]
    public void Refuses_a_key_that_appears_twice()
    {
        var error = Assert.Throws<McpException>(() => JsonTextEditor.SetValue("{\"Mode\": 1, \"mode\": 2}", "Mode", "3", false));
        Assert.Contains("2 times", error.Message, StringComparison.Ordinal);
        Assert.False(JsonTextEditor.Contains("{\"Mode\": 1, \"mode\": 2}", "Mode"));
    }

    [Fact]
    public void Applies_a_batch_of_sets_and_removes()
    {
        var (text, changes) = JsonTextEditor.Edit(
            Settings,
            [("Logging:LogLevel:Default", JsonValue.Create("Debug")), ("Smtp:Port", JsonValue.Create(25))],
            ["AllowedHosts"],
            createMissing: true);

        using var document = JsonDocument.Parse(text, new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip });
        Assert.Equal("Debug", document.RootElement.GetProperty("Logging").GetProperty("LogLevel").GetProperty("Default").GetString());
        Assert.Equal(25, document.RootElement.GetProperty("Smtp").GetProperty("Port").GetInt32());
        Assert.False(document.RootElement.TryGetProperty("AllowedHosts", out _));
        Assert.Contains("/* keep this comment */", text, StringComparison.Ordinal);

        Assert.Equal(3, changes.Count);
        Assert.Equal(("\"Information\"", "\"Debug\"", false), (changes[0].OldValue, changes[0].NewValue, changes[0].Created));
        Assert.True(changes[1].Created);
        Assert.True(changes[2].Removed);
    }

    [Fact]
    public void A_batch_refuses_overlapping_keys()
    {
        Assert.Throws<McpException>(() => JsonTextEditor.Edit(Settings, [("Logging", null), ("Logging:LogLevel:Default", JsonValue.Create("Debug"))], [], true));
        Assert.Throws<McpException>(() => JsonTextEditor.Edit(Settings, [("AllowedHosts", JsonValue.Create("x"))], ["allowedhosts"], true));
        Assert.Throws<McpException>(() => JsonTextEditor.Edit(Settings, [], [], true));
    }

    [Fact]
    public void Describes_changes_with_secrets_masked()
    {
        Assert.Equal("Smtp:Port: 25 -> 26", JsonConfigEditor.Describe(new JsonKeyChange("Smtp:Port", "25", "26", false, false)));
        Assert.Equal("Smtp:Password: (new) " + SecretRedactor.Mask, JsonConfigEditor.Describe(new JsonKeyChange("Smtp:Password", null, "\"hunter2\"", true, false)));
        Assert.DoesNotContain("hunter2", JsonConfigEditor.Describe(new JsonKeyChange("ConnectionStrings:Main", "\"Server=x;Password=hunter2\"", null, false, false)), StringComparison.Ordinal);
    }
}

public sealed class LineDiffTests
{
    [Fact]
    public void Shows_a_single_changed_line_with_context()
    {
        var diff = LineDiff.Unified("a\nb\nc\n", "a\nB\nc\n", "x.txt");

        Assert.Equal(1, diff.Added);
        Assert.Equal(1, diff.Removed);
        Assert.Equal("--- a/x.txt\n+++ b/x.txt\n@@ -1,3 +1,3 @@\n a\n-b\n+B\n c\n", diff.Unified.ReplaceLineEndings("\n"));
    }

    [Fact]
    public void Distant_changes_get_separate_hunks_and_identical_text_has_none()
    {
        var before = string.Join("\n", Enumerable.Range(1, 40).Select(i => $"line {i}"));
        var after = before.Replace("line 2\n", "line two\n", StringComparison.Ordinal).Replace("line 38", "line thirty-eight", StringComparison.Ordinal);

        Assert.Equal(2, LineDiff.Unified(before, after, "f").Unified.Split("@@ -").Length - 1);
        Assert.False(LineDiff.Unified(before, before, "f").HasChanges);
    }

    [Fact]
    public void Output_is_capped()
    {
        var after = string.Join("\n", Enumerable.Range(1, 2000).Select(i => $"new {i}"));
        var diff = LineDiff.Unified(string.Empty, after, "f", maxLines: 50);

        Assert.Contains("diff truncated", diff.Unified, StringComparison.Ordinal);
        Assert.Equal(2000, diff.Added);
    }
}

public sealed class TextFileCodecTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("smcp-codec-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private string Write(string name, byte[] bytes)
    {
        var path = Path.Combine(_directory, name);
        File.WriteAllBytes(path, bytes);
        return path;
    }

    [Theory]
    [InlineData(new byte[] { 0xEF, 0xBB, 0xBF, (byte)'a', 13, 10, (byte)'b' }, "utf-8-bom", "\r\n")]
    [InlineData(new byte[] { (byte)'a', 10, (byte)'b' }, "utf-8", "\n")]
    [InlineData(new byte[] { 0xFF, 0xFE, (byte)'a', 0, 10, 0 }, "utf-16le", "\n")]
    [InlineData(new byte[] { (byte)'c', (byte)'a', (byte)'f', 0xE9 }, "iso-8859-1", "\r\n")] // not UTF-8: Latin-1 keeps the bytes
    public void Reads_and_re_encodes_byte_for_byte(byte[] bytes, string encoding, string newLine)
    {
        var path = Write("f.txt", bytes);
        var file = TextFileCodec.Read(path, 1024);

        Assert.Equal(encoding, file.EncodingName);
        if (file.Text.Contains('\n', StringComparison.Ordinal))
        {
            Assert.Equal(newLine, file.NewLine);
        }

        Assert.Equal(bytes, TextFileCodec.Encode(file.Text, file.Encoding, file.HasBom));
    }

    [Fact]
    public void Binary_and_oversized_files_are_refused()
    {
        Assert.Throws<McpException>(() => TextFileCodec.Read(Write("b.bin", [1, 2, 0, 3]), 1024));
        Assert.Throws<McpException>(() => TextFileCodec.Read(Write("big.txt", Encoding.ASCII.GetBytes(new string('x', 2000))), 1024));
    }

    [Fact]
    public void Atomic_write_replaces_content_and_leaves_no_temp_files()
    {
        var path = Write("w.json", "{}"u8.ToArray());
        TextFileCodec.WriteAtomic(path, "{\"a\":1}"u8.ToArray());

        Assert.Equal("{\"a\":1}", File.ReadAllText(path));
        Assert.Single(Directory.GetFiles(_directory));
    }

    [Fact]
    public void A_failed_replace_puts_the_original_back()
    {
        var path = Write("r.json", "{\"keep\":true}"u8.ToArray());

        // Error 1177: Windows moved the original to the backup name, then could not move the new file in.
        var ex = Assert.Throws<McpException>(() => TextFileCodec.WriteAtomic(path, "{}"u8.ToArray(), (temp, target, backup) =>
        {
            File.Move(target, backup);
            throw new IOException("Unable to move the replacement file", unchecked((int)0x80070499));
        }));

        Assert.Contains("held open", ex.Message, StringComparison.Ordinal);
        Assert.Equal("{\"keep\":true}", File.ReadAllText(path));
        Assert.Single(Directory.GetFiles(_directory));
    }

    [Fact]
    public void A_sharing_violation_is_retried()
    {
        var path = Write("s.json", "{}"u8.ToArray());
        var attempts = 0;

        TextFileCodec.WriteAtomic(path, "{\"a\":2}"u8.ToArray(), (temp, target, backup) =>
        {
            if (++attempts < 3)
            {
                throw new IOException("The process cannot access the file", unchecked((int)0x80070020));
            }

            File.Replace(temp, target, backup, ignoreMetadataErrors: true);
        });

        Assert.Equal(3, attempts);
        Assert.Equal("{\"a\":2}", File.ReadAllText(path));
        Assert.Single(Directory.GetFiles(_directory));
    }

    [Fact]
    public void Latin1_files_refuse_characters_they_would_turn_into_question_marks()
    {
        var ex = Assert.Throws<McpException>(() => TextFileCodec.Encode("caf\u00e9\nprice: 5 \u20ac", Encoding.Latin1, withBom: false));

        Assert.Contains("Line 2", ex.Message, StringComparison.Ordinal);
        Assert.Contains("U+20AC", ex.Message, StringComparison.Ordinal);
        Assert.Equal(4, TextFileCodec.Encode("caf\u00e9", Encoding.Latin1, withBom: false).Length); // the accented e is one byte in Latin-1
        TextFileCodec.EnsureEncodable("anything \u20ac \U0001F600", new UTF8Encoding(false));
    }
}

public sealed class RedactTextTests
{
    [Theory]
    [InlineData("\"Password\": \"hunter2\", \"User\": \"sa\"", "\"Password\": \"***\", \"User\": \"sa\"")]
    [InlineData("<add key=\"SmtpPassword\" value=\"hunter2\" />", "<add key=\"SmtpPassword\" value=\"***\" />")]
    [InlineData("<add key=\"Theme\" value=\"dark\" />", "<add key=\"Theme\" value=\"dark\" />")]
    [InlineData("<smtp host=\"mail\" password=\"hunter2\" />", "<smtp host=\"mail\" password=\"***\" />")]
    [InlineData("API_KEY=abc123", "API_KEY=***")]
    [InlineData("HOST=example.com", "HOST=example.com")]
    [InlineData("connecting with Server=sql;Password=hunter2;Encrypt=true", "connecting with Server=sql;Password=***;Encrypt=true")]
    public void Masks_secrets_in_common_formats(string input, string expected) => Assert.Equal(expected, SecretRedactor.RedactText(input));
}

public sealed class BackupStoreTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("smcp-backups-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private BackupStore Store() => new(
        new ServerMcpHostInfo(HostingMode.Console, null, null, 1, "x", false, _directory, Path.Combine(_directory, "data"), "1", DateTimeOffset.UtcNow),
        new StaticOptionsMonitor<ServerMcpOptions>(TestOptions.Create()),
        TimeProvider.System);

    [Fact]
    public void Backups_round_trip_and_detect_tampering()
    {
        var file = Path.Combine(_directory, "appsettings.json");
        File.WriteAllText(file, "{\"a\":1}");
        var store = Store();

        var backup = store.Create(file, "test", "approval-1", "dev-1");
        Assert.Equal(file, store.List(file, 10).Single().OriginalPath);
        Assert.Equal("{\"a\":1}", Encoding.UTF8.GetString(store.Get(backup.Id).Content));

        File.WriteAllText(Path.Combine(_directory, "data", "backups", backup.Id, "content"), "tampered");
        Assert.Throws<McpException>(() => store.Get(backup.Id));
        Assert.Throws<McpException>(() => store.Get(@"..\..\windows"));
    }
}

public sealed class FileAccessPolicyTests : IDisposable
{
    private readonly string _base = Directory.CreateTempSubdirectory("smcp-policy-").FullName;

    public FileAccessPolicyTests()
    {
        Directory.CreateDirectory(Path.Combine(_base, "allowed", "site"));
        Directory.CreateDirectory(Path.Combine(_base, "other"));
        Directory.CreateDirectory(Path.Combine(_base, "allowed", "mcp", "App_Data"));
        File.WriteAllText(Path.Combine(_base, "allowed", "site", "appsettings.json"), "{}");
        File.WriteAllText(Path.Combine(_base, "other", "secret.txt"), "nope");
    }

    public void Dispose() => Directory.Delete(_base, recursive: true);

    private FileAccessPolicy Policy()
    {
        var options = TestOptions.Create(o => o.Files.AllowedRoots.Add(Path.Combine(_base, "allowed")));
        var mcp = Path.Combine(_base, "allowed", "mcp");
        var host = new ServerMcpHostInfo(HostingMode.Iis, "pool", null, 1, "x", true, mcp, Path.Combine(mcp, "App_Data"), "1", DateTimeOffset.UtcNow);
        return new FileAccessPolicy(new StaticOptionsMonitor<ServerMcpOptions>(options), host, [], TimeProvider.System);
    }

    [Fact]
    public void Files_under_a_root_resolve_including_ones_not_yet_created()
    {
        var policy = Policy();
        var existing = policy.Resolve(Path.Combine(_base, "allowed", "site", "appsettings.json"), FileIntent.Read);
        Assert.True(existing.Exists);

        var created = policy.Resolve(Path.Combine(_base, "allowed", "site", "new.json"), FileIntent.Write);
        Assert.False(created.Exists);
    }

    [Theory]
    [InlineData(@"other\secret.txt", "outside")]
    [InlineData(@"allowed\site\..\..\other\secret.txt", "outside")]
    [InlineData(@"allowed\mcp\appsettings.json", "belongs to this MCP")]
    [InlineData(@"allowed\mcp\App_Data\servermcp.db", "belongs to this MCP")]
    [InlineData(@"allowed\site\cert.pfx", "never")]
    [InlineData(@"allowed\site\appsettings.json:hidden", "Alternate data streams")]
    public void Refuses_paths_outside_or_off_limits(string relative, string expected)
    {
        var ex = Assert.Throws<McpException>(() => Policy().Resolve(Path.Combine(_base, relative), FileIntent.Read));
        Assert.Contains(expected, ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(@"\\server\share\x.txt")]
    [InlineData(@"\\?\C:\Windows\win.ini")]
    [InlineData("relative.txt")]
    [InlineData("")]
    public void Refuses_unc_device_and_relative_paths(string path) =>
        Assert.Throws<McpException>(() => Policy().Resolve(path, FileIntent.Read));

    [Fact]
    public void A_junction_inside_a_root_cannot_reach_outside_it()
    {
        var link = Path.Combine(_base, "allowed", "escape");
        using var mklink = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{Path.Combine(_base, "other")}\"")
        {
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        })!;
        mklink.WaitForExit();
        if (mklink.ExitCode != 0 || !Directory.Exists(link))
        {
            Assert.Skip("Could not create a junction on this machine.");
        }

        try
        {
            var ex = Assert.Throws<McpException>(() => Policy().Resolve(Path.Combine(link, "secret.txt"), FileIntent.Read));
            Assert.Contains("resolves to", ex.Message, StringComparison.Ordinal);

            // A new file "through" the junction is refused too.
            Assert.Throws<McpException>(() => Policy().Resolve(Path.Combine(link, "new.txt"), FileIntent.Write));
        }
        finally
        {
            Directory.Delete(link); // removes the junction, not its target
        }
    }
}

public sealed class TierEscalationTests
{
    [McpServerTool(Name = "probe"), RiskTier(RiskTier.Read), EscalateTier("revealSecrets", RiskTier.Write)]
    public static string Probe(bool revealSecrets = false) => revealSecrets.ToString();

    private static Dictionary<string, JsonElement> Args(string json) => JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(json)!;

    [Fact]
    public void A_flagged_argument_raises_the_tier()
    {
        var tool = McpServerTool.Create(typeof(TierEscalationTests).GetMethod(nameof(Probe))!);
        var policy = TestOptions.Create().Policy;

        Assert.Equal(RiskTier.Read, ToolPolicy.ResolveTier("probe", tool, policy, Args("{}")));
        Assert.Equal(RiskTier.Read, ToolPolicy.ResolveTier("probe", tool, policy, Args("""{"revealSecrets":false}""")));
        Assert.Equal(RiskTier.Write, ToolPolicy.ResolveTier("probe", tool, policy, Args("""{"revealSecrets":true}""")));
        Assert.Equal(RiskTier.Read, ToolPolicy.ResolveTier("probe", tool, policy, Args("""{"revealSecrets":"true"}"""))); // only a real boolean counts
    }
}

public sealed class ToolActionContextTests
{
    [Fact]
    public void Preview_is_captured_only_in_preview_mode_and_preconditions_are_enforced()
    {
        var context = new ToolActionContext();
        Assert.False(context.TryPreview(new ActionPreview("t", "s")));
        Assert.Null(context.CapturedPreview);

        context.EnsurePrecondition("anything"); // no approval: nothing to compare
    }
}
