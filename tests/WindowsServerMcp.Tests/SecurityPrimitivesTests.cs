using System.Text.Json;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Policy;
using WindowsServerMcp.Core.Security;

namespace WindowsServerMcp.Tests;

public sealed class DeviceKeysTests
{
    [Fact]
    public void Generated_keys_have_the_expected_shape_and_are_unique()
    {
        var a = DeviceKeys.Generate();
        var b = DeviceKeys.Generate();

        Assert.StartsWith(DeviceKeys.Prefix, a, StringComparison.Ordinal);
        Assert.Equal(DeviceKeys.KeyLength, a.Length);
        Assert.True(DeviceKeys.LooksLikeKey(a));
        Assert.NotEqual(a, b);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("smcp_short")]
    [InlineData("xxxx_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("smcp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA!A")]
    public void LooksLikeKey_rejects_malformed_values(string? value) => Assert.False(DeviceKeys.LooksLikeKey(value));

    [Fact]
    public void Hash_is_stable_lowercase_hex_and_compares_case_insensitively()
    {
        var key = DeviceKeys.Generate();
        var hash = DeviceKeys.Hash(key);

        Assert.Equal(64, hash.Length);
        Assert.Equal(hash, DeviceKeys.Hash(key));
        Assert.Equal(hash, hash.ToLowerInvariant());
        Assert.True(DeviceKeys.HashEquals(hash, hash.ToUpperInvariant()));
        Assert.False(DeviceKeys.HashEquals(hash, DeviceKeys.Hash(DeviceKeys.Generate())));
    }

    [Fact]
    public void DisplayPrefix_never_reveals_the_whole_key()
    {
        var key = DeviceKeys.Generate();
        var prefix = DeviceKeys.DisplayPrefix(key);

        Assert.StartsWith(DeviceKeys.Prefix, prefix, StringComparison.Ordinal);
        Assert.True(prefix.Length < 16);
    }
}

public sealed class SecretRedactorTests
{
    [Theory]
    [InlineData("Password", true)]
    [InlineData("ClientSecret", true)]
    [InlineData("ApiKey", true)]
    [InlineData("SigningKey", true)]
    [InlineData("ConnectionStrings:Default", true)]
    [InlineData("AccessToken", true)]
    [InlineData("Logging", false)]
    [InlineData("KeyVaultUri", false)]
    [InlineData("AllowedHosts", false)]
    public void IsSecretName(string name, bool expected) => Assert.Equal(expected, SecretRedactor.IsSecretName(name));

    [Fact]
    public void RedactConnectionString_masks_only_the_secret_parts()
    {
        var redacted = SecretRedactor.RedactConnectionString("Server=sql01;Database=Shop;User Id=app;Password=Sup3r;Pwd=x;Encrypt=True");

        Assert.Equal("Server=sql01;Database=Shop;User Id=app;Password=***;Pwd=***;Encrypt=True", redacted);
    }
}

public sealed class ToolArgumentsTests
{
    private static Dictionary<string, JsonElement> Args(string json) =>
        JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(json)!;

    [Fact]
    public void Canonical_form_sorts_keys_at_every_depth()
    {
        var a = Args("""{"b":1,"a":{"z":true,"y":[{"d":1,"c":2}]}}""");
        var b = Args("""{"a":{"y":[{"c":2,"d":1}],"z":true},"b":1}""");

        Assert.Equal("""{"a":{"y":[{"c":2,"d":1}],"z":true},"b":1}""", ToolArguments.Canonicalize(a));
        Assert.Equal(ToolArguments.Hash(a), ToolArguments.Hash(b));
    }

    [Fact]
    public void Any_change_to_a_value_changes_the_hash()
    {
        Assert.NotEqual(
            ToolArguments.Hash(Args("""{"sql":"DELETE FROM Orders WHERE Id = 1"}""")),
            ToolArguments.Hash(Args("""{"sql":"DELETE FROM Orders WHERE Id = 2"}""")));
    }

    [Fact]
    public void Summary_redacts_secret_arguments_and_truncates_long_values()
    {
        var summary = ToolArguments.Summarize(Args($$"""{"name":"W3SVC","password":"hunter2","blob":"{{new string('x', 500)}}"}"""));

        Assert.Contains("name=W3SVC", summary, StringComparison.Ordinal);
        Assert.Contains("password=***", summary, StringComparison.Ordinal);
        Assert.DoesNotContain("hunter2", summary, StringComparison.Ordinal);
        Assert.Contains("…", summary, StringComparison.Ordinal);
    }

    [Fact]
    public void Setting_paths_stay_readable_but_secret_settings_and_content_are_masked()
    {
        var plain = ToolArguments.Summarize(Args("""{"key":"Logging:LogLevel:Default","value":"\"Debug\"","path":"D:\\Sites\\a.json"}"""));
        Assert.Contains("key=Logging:LogLevel:Default", plain, StringComparison.Ordinal);
        Assert.Contains("value=\"Debug\"", plain, StringComparison.Ordinal);

        var secret = ToolArguments.Summarize(Args("""{"key":"Smtp:Password","value":"\"hunter2\""}"""));
        Assert.Contains("key=Smtp:Password", secret, StringComparison.Ordinal);
        Assert.DoesNotContain("hunter2", secret, StringComparison.Ordinal);

        var content = ToolArguments.Summarize(Args("""{"path":"C:\\x.json","content":"{ \"ApiKey\": \"sk_live_123\", \"Name\": \"shop\" }"}"""));
        Assert.DoesNotContain("sk_live_123", content, StringComparison.Ordinal);
        Assert.Contains("shop", content, StringComparison.Ordinal);
    }

    [Fact]
    public void Null_and_empty_arguments_are_equivalent()
    {
        Assert.Equal("{}", ToolArguments.Canonicalize(null));
        Assert.Equal(ToolArguments.Hash(null), ToolArguments.Hash(new Dictionary<string, JsonElement>()));
        Assert.Equal(string.Empty, ToolArguments.Summarize(null));
    }
}

public sealed class ToolPolicyTests
{
    private static PolicyOptions Defaults()
    {
        var options = new ServerMcpOptions();
        ServerMcpOptionsDefaults.Apply(options);
        return options.Policy;
    }

    [Theory]
    [InlineData(RiskTier.Read, PolicyVerdict.Allow)]
    [InlineData(RiskTier.Operate, PolicyVerdict.Allow)]
    [InlineData(RiskTier.Write, PolicyVerdict.RequiresApproval)]
    [InlineData(RiskTier.Destructive, PolicyVerdict.RequiresApproval)]
    public void Default_policy_by_tier(RiskTier tier, PolicyVerdict expected) =>
        Assert.Equal(expected, ToolPolicy.Evaluate("some_tool", tier, Defaults()).Verdict);

    [Fact]
    public void Read_only_mode_blocks_everything_above_read()
    {
        var policy = Defaults();
        policy.ReadOnlyMode = true;

        Assert.Equal(PolicyVerdict.Allow, ToolPolicy.Evaluate("t", RiskTier.Read, policy).Verdict);
        Assert.Equal(PolicyVerdict.Block, ToolPolicy.Evaluate("t", RiskTier.Operate, policy).Verdict);
        Assert.Equal(PolicyVerdict.Block, ToolPolicy.Evaluate("t", RiskTier.Destructive, policy).Verdict);
    }

    [Fact]
    public void Disabled_tools_are_blocked_case_insensitively()
    {
        var policy = Defaults();
        policy.DisabledTools.Add("Service_Stop");

        Assert.Equal(PolicyVerdict.Block, ToolPolicy.Evaluate("service_stop", RiskTier.Operate, policy).Verdict);
    }

    [Fact]
    public void Overrides_win_and_unknown_tools_are_destructive()
    {
        var policy = Defaults();
        policy.TierOverrides["service_restart"] = RiskTier.Write;

        Assert.Equal(RiskTier.Write, ToolPolicy.ResolveTier("service_restart", null, policy));
        Assert.Equal(RiskTier.Destructive, ToolPolicy.ResolveTier("mystery_tool", null, policy));
    }

    [Theory]
    [InlineData("GoogleUpdaterService159.0.8140.0", true)]
    [InlineData("googleupdaterservice", true)]
    [InlineData("Spooler", true)]
    [InlineData("SpoolerX", false)]
    [InlineData("W3SVC", false)]
    public void Name_patterns_support_trailing_wildcards(string name, bool expected) =>
        Assert.Equal(expected, new NamePatterns(["GoogleUpdaterService*", "Spooler", " ", ""]).Matches(name));

    [Fact]
    public void Configured_lists_replace_defaults_instead_of_appending()
    {
        var options = new ServerMcpOptions();
        options.Policy.ApprovalRequiredTiers.Add(RiskTier.Destructive);
        ServerMcpOptionsDefaults.Apply(options);

        Assert.Equal([RiskTier.Destructive], options.Policy.ApprovalRequiredTiers);
    }
}
