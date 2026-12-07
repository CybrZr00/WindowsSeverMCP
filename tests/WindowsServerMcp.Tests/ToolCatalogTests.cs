using System.Reflection;
using ModelContextProtocol.Server;
using WindowsServerMcp.Core.Policy;
using WindowsServerMcp.Tools.Iis;
using WindowsServerMcp.Tools.Windows;

namespace WindowsServerMcp.Tests;

/// <summary>Guards the tool catalog: every tool declares a tier, and the MCP annotations agree with it.</summary>
public sealed class ToolCatalogTests
{
    public static TheoryData<string> AllTools()
    {
        var data = new TheoryData<string>();
        foreach (var (method, attribute) in Tools())
        {
            data.Add(attribute.Name ?? method.Name);
        }

        return data;
    }

    private static IEnumerable<(MethodInfo Method, McpServerToolAttribute Attribute)> Tools() =>
        new[] { typeof(WindowsToolsRegistration).Assembly, typeof(IisToolsRegistration).Assembly, typeof(WindowsServerMcp.Tools.Sql.SqlToolsRegistration).Assembly, typeof(WindowsServerMcp.Tools.Browser.BrowserToolsRegistration).Assembly, typeof(WindowsServerMcp.Tools.Desktop.DesktopToolsRegistration).Assembly, typeof(WindowsServerMcp.Core.Pairing.DeviceTools).Assembly }
            .SelectMany(a => a.GetTypes())
            .Where(t => t.GetCustomAttribute<McpServerToolTypeAttribute>() is not null)
            .SelectMany(t => t.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly))
            .Select(m => (Method: m, Attribute: m.GetCustomAttribute<McpServerToolAttribute>()!))
            .Where(x => x.Attribute is not null);

    private static (MethodInfo Method, McpServerToolAttribute Attribute) Find(string name) =>
        Tools().Single(t => (t.Attribute.Name ?? t.Method.Name) == name);

    [Theory]
    [MemberData(nameof(AllTools))]
    public void Every_tool_declares_a_risk_tier_and_consistent_annotations(string toolName)
    {
        var (method, attribute) = Find(toolName);
        var tier = method.GetCustomAttribute<RiskTierAttribute>();

        Assert.True(tier is not null, $"{toolName} must declare [RiskTier].");
        Assert.True(attribute.ReadOnly == (tier!.Tier == RiskTier.Read), $"{toolName}: ReadOnly annotation must match tier {tier.Tier}.");
        if (tier.Tier == RiskTier.Destructive)
        {
            Assert.True(attribute.Destructive, $"{toolName}: Destructive tier needs Destructive = true.");
        }

        Assert.Matches("^[a-z][a-z0-9_]*$", toolName);
        Assert.False(string.IsNullOrWhiteSpace(method.GetCustomAttribute<System.ComponentModel.DescriptionAttribute>()?.Description), $"{toolName} needs a [Description].");
    }

    [Theory]
    [MemberData(nameof(AllTools))]
    public void Dry_run_tools_are_ones_that_can_need_approval(string toolName)
    {
        var (method, _) = Find(toolName);
        if (method.GetCustomAttribute<WindowsServerMcp.Core.Approvals.ApprovalPreviewAttribute>() is null)
        {
            return;
        }

        var tier = method.GetCustomAttribute<RiskTierAttribute>()!.Tier;
        Assert.True(tier >= RiskTier.Write || method.GetCustomAttributes<EscalateTierAttribute>().Any(),
            $"{toolName} is marked [ApprovalPreview] but can never require approval.");
    }

    [Theory]
    [MemberData(nameof(AllTools))]
    public void Tier_modifiers_point_at_real_arguments_and_resolvers(string toolName)
    {
        var (method, _) = Find(toolName);

        // A misspelt argument would silently drop the approval the escalation exists for.
        foreach (var escalation in method.GetCustomAttributes<EscalateTierAttribute>())
        {
            var parameter = method.GetParameters().SingleOrDefault(p => p.Name == escalation.Argument);
            Assert.True(parameter is not null, $"{toolName}: [EscalateTier(\"{escalation.Argument}\")] names no parameter.");
            Assert.True(parameter!.ParameterType == typeof(bool), $"{toolName}: [EscalateTier(\"{escalation.Argument}\")] must name a bool parameter.");
        }

        if (method.GetCustomAttribute<DynamicTierAttribute>() is { } dynamic)
        {
            Assert.True(typeof(IToolTierResolver).IsAssignableFrom(dynamic.ResolverType), $"{toolName}: {dynamic.ResolverType.Name} must implement IToolTierResolver.");
        }
    }

    [Theory]
    [InlineData("config_edit_json", RiskTier.Write, true)]
    [InlineData("appsettings_set", RiskTier.Write, true)]
    [InlineData("iis_app_pool_set", RiskTier.Write, true)]
    [InlineData("iis_site_binding_add", RiskTier.Write, true)]
    [InlineData("iis_site_binding_remove", RiskTier.Destructive, true)]
    [InlineData("iis_site_binding_set_certificate", RiskTier.Write, true)]
    [InlineData("iis_aspnetcore_set", RiskTier.Write, true)]
    [InlineData("iis_app_offline", RiskTier.Operate, false)]
    [InlineData("iis_httperr_log", RiskTier.Read, false)]
    [InlineData("service_set_config", RiskTier.Write, true)]
    [InlineData("service_set_recovery", RiskTier.Write, true)]
    [InlineData("service_kill", RiskTier.Write, true)]
    [InlineData("service_create", RiskTier.Destructive, true)]
    [InlineData("service_delete", RiskTier.Destructive, true)]
    public void Configuration_tools_have_their_planned_tier(string toolName, RiskTier tier, bool previews)
    {
        var (method, _) = Find(toolName);
        Assert.Equal(tier, method.GetCustomAttribute<RiskTierAttribute>()!.Tier);
        Assert.Equal(previews, method.GetCustomAttribute<WindowsServerMcp.Core.Approvals.ApprovalPreviewAttribute>() is not null);
    }

    [Fact]
    public void Tool_names_are_unique() =>
        Assert.Equal(Tools().Count(), Tools().Select(t => t.Attribute.Name ?? t.Method.Name).Distinct().Count());
}
