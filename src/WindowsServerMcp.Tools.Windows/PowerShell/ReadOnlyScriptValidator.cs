using System.Collections.Frozen;
using System.Management.Automation.Language;

namespace WindowsServerMcp.Tools.Windows.PowerShell;

public sealed record ScriptCheck(bool IsReadOnly, IReadOnlyList<string> Problems, IReadOnlyList<string> Commands, IReadOnlyList<string> ParseErrors)
{
    public bool Parses => ParseErrors.Count == 0;
}

/// <summary>
/// Decides whether a PowerShell script only reads, by walking its syntax tree (PowerShell's own
/// parser). It is an allow list: every command must be a known read-only cmdlet or a pipeline
/// helper, every syntax element must be a known-harmless kind, methods may only be pure ones
/// (string, date and maths helpers), and anything it does not recognise is refused. The script then
/// runs in ConstrainedLanguage mode as a second line of defence.
/// </summary>
public static class ReadOnlyScriptValidator
{
    /// <summary>Cmdlets that only read. Deliberately excludes Get-Content, Get-Item*, Get-ChildItem, Get-Credential and Get-Clipboard (they reach files, the registry, the environment or secrets).</summary>
    public static readonly FrozenSet<string> ReadCommands = new[]
    {
        // Services, processes, events, performance
        "Get-Service", "Get-Process", "Get-WinEvent", "Get-EventLog", "Get-Counter", "Get-HotFix", "Get-ComputerInfo", "Get-Uptime",
        "Get-CimInstance", "Get-CimClass", "Get-WmiObject", "Get-TimeZone", "Get-Date", "Get-Culture", "Get-Host",
        // Storage
        "Get-Volume", "Get-Disk", "Get-Partition", "Get-PhysicalDisk", "Get-PSDrive", "Get-SmbShare", "Get-SmbSession", "Get-SmbOpenFile",
        // Network
        "Get-NetTCPConnection", "Get-NetUDPEndpoint", "Get-NetIPAddress", "Get-NetIPConfiguration", "Get-NetIPInterface", "Get-NetAdapter",
        "Get-NetAdapterStatistics", "Get-NetRoute", "Get-NetNeighbor", "Get-NetConnectionProfile", "Get-DnsClientServerAddress", "Get-DnsClientCache",
        "Get-DnsClient", "Resolve-DnsName", "Test-Connection", "Test-NetConnection",
        // Firewall
        "Get-NetFirewallRule", "Get-NetFirewallProfile", "Get-NetFirewallPortFilter", "Get-NetFirewallAddressFilter",
        "Get-NetFirewallApplicationFilter", "Get-NetFirewallServiceFilter", "Get-NetFirewallSetting",
        // Scheduled tasks, accounts, features
        "Get-ScheduledTask", "Get-ScheduledTaskInfo", "Get-LocalUser", "Get-LocalGroup", "Get-LocalGroupMember",
        "Get-WindowsFeature", "Get-WindowsOptionalFeature", "Get-WindowsCapability",
        // IIS
        "Get-IISSite", "Get-IISAppPool", "Get-IISSiteBinding", "Get-Website", "Get-WebBinding", "Get-WebAppPoolState", "Get-WebSite",
        // Discovery
        "Get-Command", "Get-Help", "Get-Member", "Get-Module", "Get-Verb", "Get-Alias", "Test-Path",
        // Pipeline helpers
        "Where-Object", "Select-Object", "Sort-Object", "Group-Object", "Measure-Object", "ForEach-Object", "Compare-Object", "Get-Unique",
        "Format-Table", "Format-List", "Format-Wide", "Format-Custom", "Out-String", "Out-Null", "ConvertTo-Json", "ConvertTo-Csv",
        "ConvertFrom-Json", "ConvertFrom-Csv", "ConvertTo-Xml", "Select-String", "Write-Output", "Write-Host", "New-TimeSpan", "Join-String",
        "Start-Sleep",
    }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    /// <summary>Console programs that only read. ipconfig is allowed only without arguments or with /all.</summary>
    public static readonly FrozenSet<string> ReadPrograms = new[]
    {
        "whoami", "hostname", "systeminfo", "tasklist", "netstat", "nslookup", "ping", "tracert", "pathping", "quser", "driverquery", "ipconfig",
    }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    private static readonly FrozenDictionary<string, string> Aliases = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["?"] = "Where-Object", ["where"] = "Where-Object", ["%"] = "ForEach-Object", ["foreach"] = "ForEach-Object",
        ["select"] = "Select-Object", ["sort"] = "Sort-Object", ["group"] = "Group-Object", ["measure"] = "Measure-Object",
        ["ft"] = "Format-Table", ["fl"] = "Format-List", ["fw"] = "Format-Wide", ["fc"] = "Format-Custom", ["sls"] = "Select-String",
        ["echo"] = "Write-Output", ["write"] = "Write-Output", ["gsv"] = "Get-Service", ["gps"] = "Get-Process", ["ps"] = "Get-Process",
        ["gcim"] = "Get-CimInstance", ["gwmi"] = "Get-WmiObject", ["gcm"] = "Get-Command", ["gm"] = "Get-Member", ["gmo"] = "Get-Module",
        ["gal"] = "Get-Alias", ["compare"] = "Compare-Object", ["diff"] = "Compare-Object", ["sleep"] = "Start-Sleep", ["help"] = "Get-Help",
    }.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);

    /// <summary>Parameters refused on every command: remoting, other credentials, background jobs, output files.</summary>
    private static readonly string[] DeniedParameters = ["ComputerName", "CimSession", "Session", "Credential", "AsJob", "FilePath", "OutFile", "PSComputerName"];

    private static readonly FrozenDictionary<string, string[]> DeniedParametersByCommand = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase)
    {
        ["Select-String"] = ["Path", "LiteralPath"], // only filter pipeline input, never read files
        ["Get-WinEvent"] = ["Path"],
        ["Get-Help"] = ["Online"],
        ["ForEach-Object"] = ["MemberName"],
    }.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);

    private static readonly FrozenSet<string> SafeTypes = new[]
    {
        "int", "int32", "int64", "long", "short", "byte", "double", "float", "single", "decimal", "string", "char", "bool", "boolean",
        "datetime", "timespan", "array", "hashtable", "ordered", "pscustomobject", "psobject", "object", "version", "guid", "regex",
        "ipaddress", "math", "convert", "uri", "void", "datetimeoffset", "System.Int32", "System.Int64", "System.String", "System.DateTime",
        "System.TimeSpan", "System.Math", "System.Convert", "System.Double", "System.Decimal", "System.Boolean", "System.Version", "System.Guid",
        "System.Text.RegularExpressions.Regex", "System.Net.IPAddress", "System.Uri", "System.DateTimeOffset", "System.Object",
        "System.Collections.Hashtable", "System.Management.Automation.PSCustomObject", "System.Management.Automation.PSObject",
    }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    /// <summary>Types whose static properties may be read (Environment: names only, e.g. MachineName; no methods).</summary>
    private static readonly FrozenSet<string> StaticPropertyTypes = new[] { "environment", "System.Environment" }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    private static readonly FrozenSet<string> SafeInstanceMethods = new[]
    {
        "ToString", "ToUpper", "ToLower", "ToUpperInvariant", "ToLowerInvariant", "Trim", "TrimStart", "TrimEnd", "Split", "Replace",
        "Substring", "Contains", "StartsWith", "EndsWith", "IndexOf", "LastIndexOf", "PadLeft", "PadRight", "Equals", "CompareTo", "GetType",
        "ToShortDateString", "ToShortTimeString", "ToLongDateString", "ToLongTimeString", "ToLocalTime", "ToUniversalTime", "AddDays",
        "AddHours", "AddMinutes", "AddSeconds", "AddMilliseconds", "AddMonths", "AddYears", "Subtract", "IsMatch", "Match", "Matches",
        "ToCharArray", "Normalize", "ContainsKey", "ContainsValue", "Where", "ForEach",
    }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    private static readonly FrozenSet<string> ReadableEnvironment = new[]
    {
        "COMPUTERNAME", "USERNAME", "USERDOMAIN", "USERDNSDOMAIN", "OS", "PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER", "NUMBER_OF_PROCESSORS",
        "SystemRoot", "SystemDrive", "windir", "ProgramFiles", "ProgramFiles(x86)", "ProgramData", "TEMP", "TMP", "PATHEXT",
    }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    private static readonly FrozenSet<string> ProtectedVariables = new[]
    {
        "PSDefaultParameterValues", "PSModuleAutoLoadingPreference", "ExecutionContext", "Host", "PSSessionOption", "PSSessionConfigurationName",
        "PSModulePath", "__smcpScript",
    }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    private static readonly FrozenSet<Type> AllowedNodes = new[]
    {
        typeof(ScriptBlockAst), typeof(NamedBlockAst), typeof(StatementBlockAst), typeof(PipelineAst), typeof(PipelineChainAst),
        typeof(CommandAst), typeof(CommandExpressionAst), typeof(CommandParameterAst), typeof(StringConstantExpressionAst),
        typeof(ExpandableStringExpressionAst), typeof(ConstantExpressionAst), typeof(VariableExpressionAst), typeof(ArrayLiteralAst),
        typeof(ArrayExpressionAst), typeof(HashtableAst), typeof(ScriptBlockExpressionAst), typeof(MemberExpressionAst),
        typeof(InvokeMemberExpressionAst), typeof(BinaryExpressionAst), typeof(UnaryExpressionAst), typeof(ParenExpressionAst),
        typeof(SubExpressionAst), typeof(IndexExpressionAst), typeof(ConvertExpressionAst), typeof(TypeExpressionAst),
        typeof(TypeConstraintAst), typeof(IfStatementAst), typeof(ForEachStatementAst), typeof(ForStatementAst), typeof(WhileStatementAst),
        typeof(DoWhileStatementAst), typeof(DoUntilStatementAst), typeof(SwitchStatementAst), typeof(TryStatementAst), typeof(CatchClauseAst),
        typeof(AssignmentStatementAst), typeof(MergingRedirectionAst), typeof(FileRedirectionAst), typeof(BreakStatementAst),
        typeof(ContinueStatementAst), typeof(ReturnStatementAst), typeof(ExitStatementAst), typeof(ThrowStatementAst), typeof(TernaryExpressionAst),
    }.ToFrozenSet();

    public static ScriptCheck Check(string script, IEnumerable<string>? extraCommands = null)
    {
        var ast = Parser.ParseInput(script ?? string.Empty, out _, out var errors);
        var parseErrors = errors.Select(e => $"line {e.Extent.StartLineNumber}: {e.Message}").ToList();
        var problems = new List<string>();
        var commands = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var allowed = extraCommands is null ? ReadCommands : ReadCommands.Union(extraCommands, StringComparer.OrdinalIgnoreCase).ToFrozenSet(StringComparer.OrdinalIgnoreCase);

        if (parseErrors.Count > 0)
        {
            return new ScriptCheck(false, ["The script does not parse."], [], parseErrors);
        }

        foreach (var node in ast.FindAll(_ => true, searchNestedScriptBlocks: true))
        {
            var where = $"line {node.Extent.StartLineNumber}";
            if (!AllowedNodes.Contains(node.GetType()))
            {
                problems.Add($"{where}: {Describe(node)} is not allowed in a read-only script.");
                continue;
            }

            switch (node)
            {
                case CommandAst command:
                    CheckCommand(command, allowed, commands, problems, where);
                    break;
                case VariableExpressionAst variable:
                    CheckVariable(variable, problems, where);
                    break;
                case AssignmentStatementAst assignment:
                    CheckAssignment(assignment, problems, where);
                    break;
                case InvokeMemberExpressionAst invoke:
                    CheckInvoke(invoke, problems, where);
                    break;
                case MemberExpressionAst member when member.Static:
                    if (member.Expression is not TypeExpressionAst staticType || !(IsSafeType(staticType.TypeName) || StaticPropertyTypes.Contains(staticType.TypeName.FullName)))
                    {
                        problems.Add($"{where}: static member '{member.Extent.Text}' is not allowed.");
                    }

                    break;
                case MemberExpressionAst member when member.Member is not StringConstantExpressionAst:
                    problems.Add($"{where}: dynamic member names ('{member.Extent.Text}') are not allowed.");
                    break;
                case TypeExpressionAst type when !IsSafeType(type.TypeName) && !StaticPropertyTypes.Contains(type.TypeName.FullName):
                    problems.Add($"{where}: type [{type.TypeName.FullName}] is not allowed.");
                    break;
                case ConvertExpressionAst convert when !IsSafeType(convert.Type.TypeName):
                    problems.Add($"{where}: conversion to [{convert.Type.TypeName.FullName}] is not allowed.");
                    break;
                case TypeConstraintAst constraint when !IsSafeType(constraint.TypeName):
                    problems.Add($"{where}: type [{constraint.TypeName.FullName}] is not allowed.");
                    break;
                case FileRedirectionAst redirection when !IsNullTarget(redirection.Location):
                    problems.Add($"{where}: redirecting output to a file is not allowed (only > $null).");
                    break;
            }
        }

        return new ScriptCheck(problems.Count == 0, problems.Distinct().ToList(), commands.ToList(), []);
    }

    /// <summary>Command names a script uses (for the approval preview of a full script).</summary>
    public static IReadOnlyList<string> CommandNames(string script)
    {
        var ast = Parser.ParseInput(script ?? string.Empty, out _, out _);
        return ast.FindAll(n => n is CommandAst, searchNestedScriptBlocks: true)
            .Select(n => ((CommandAst)n).GetCommandName())
            .OfType<string>()
            .Select(Normalize)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Order(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    internal static string Normalize(string name)
    {
        var bare = name;
        var slash = bare.LastIndexOf('\\');
        if (slash >= 0 && !bare.Contains(':', StringComparison.Ordinal))
        {
            bare = bare[(slash + 1)..]; // Module\Cmdlet
        }

        return Aliases.TryGetValue(bare, out var full) ? full : bare;
    }

    private static void CheckCommand(CommandAst command, FrozenSet<string> allowed, SortedSet<string> commands, List<string> problems, string where)
    {
        if (command.InvocationOperator == TokenKind.Dot)
        {
            problems.Add($"{where}: dot-sourcing is not allowed.");
            return;
        }

        var raw = command.GetCommandName();
        if (raw is null)
        {
            problems.Add($"{where}: commands must be called by name ('{Shorten(command.Extent.Text)}').");
            return;
        }

        var name = Normalize(raw);
        var program = name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? name[..^4] : name;
        if (ReadPrograms.Contains(program) && !raw.Contains('\\', StringComparison.Ordinal) && !raw.Contains('/', StringComparison.Ordinal))
        {
            commands.Add(program);
            var arguments = command.CommandElements.Skip(1).Select(e => e.Extent.Text.Trim('"', '\'')).ToList();
            if (program.Equals("ipconfig", StringComparison.OrdinalIgnoreCase) && !(arguments.Count == 0 || (arguments.Count == 1 && arguments[0].Equals("/all", StringComparison.OrdinalIgnoreCase))))
            {
                problems.Add($"{where}: ipconfig is only allowed on its own or with /all.");
            }

            return;
        }

        if (!allowed.Contains(name))
        {
            problems.Add($"{where}: '{raw}' is not on the read-only command list. Use powershell_run (needs the user's approval) for anything else.");
            return;
        }

        commands.Add(name);
        var denied = DeniedParametersByCommand.TryGetValue(name, out var specific) ? DeniedParameters.Concat(specific).ToArray() : DeniedParameters;
        foreach (var parameter in command.CommandElements.OfType<CommandParameterAst>())
        {
            var match = denied.FirstOrDefault(d => d.StartsWith(parameter.ParameterName, StringComparison.OrdinalIgnoreCase));
            if (match is not null)
            {
                problems.Add($"{where}: -{match} is not allowed on {name} in a read-only script.");
            }
        }

        if (name.Equals("ForEach-Object", StringComparison.OrdinalIgnoreCase))
        {
            // ForEach-Object Stop would call a method by name: only script blocks are allowed.
            var values = command.CommandElements.Skip(1).Where(e => e is not CommandParameterAst).ToList();
            if (values.Any(v => v is not ScriptBlockExpressionAst))
            {
                problems.Add($"{where}: ForEach-Object only takes script blocks in a read-only script.");
            }
        }

        if (command.CommandElements.OfType<VariableExpressionAst>().Any(v => v.Splatted))
        {
            problems.Add($"{where}: splatting (@params) is not allowed.");
        }
    }

    private static void CheckVariable(VariableExpressionAst variable, List<string> problems, string where)
    {
        var path = variable.VariablePath;
        if (variable.Splatted)
        {
            problems.Add($"{where}: splatting (@{path.UserPath}) is not allowed.");
            return;
        }

        if (!path.IsDriveQualified)
        {
            return;
        }

        var drive = path.DriveName;
        var name = path.UserPath[(drive.Length + 1)..];
        if (!(drive.Equals("env", StringComparison.OrdinalIgnoreCase) && ReadableEnvironment.Contains(name)))
        {
            problems.Add($"{where}: ${path.UserPath} is not allowed (only a few harmless environment variables such as $env:COMPUTERNAME).");
        }
    }

    private static void CheckAssignment(AssignmentStatementAst assignment, List<string> problems, string where)
    {
        var target = assignment.Left is ConvertExpressionAst convert ? convert.Child : assignment.Left;
        if (target is not VariableExpressionAst variable || variable.VariablePath.IsDriveQualified)
        {
            problems.Add($"{where}: only plain variables can be assigned ('{Shorten(assignment.Left.Extent.Text)}').");
            return;
        }

        if (ProtectedVariables.Contains(variable.VariablePath.UserPath))
        {
            problems.Add($"{where}: ${variable.VariablePath.UserPath} cannot be changed.");
        }
    }

    private static void CheckInvoke(InvokeMemberExpressionAst invoke, List<string> problems, string where)
    {
        if (invoke.Member is not StringConstantExpressionAst member)
        {
            problems.Add($"{where}: dynamic method names are not allowed.");
            return;
        }

        if (invoke.Static)
        {
            if (invoke.Expression is not TypeExpressionAst type || !IsSafeType(type.TypeName))
            {
                problems.Add($"{where}: static method '{Shorten(invoke.Extent.Text)}' is not allowed (only string, maths, date and conversion helpers).");
            }

            return;
        }

        if (!SafeInstanceMethods.Contains(member.Value))
        {
            problems.Add($"{where}: method .{member.Value}() is not allowed in a read-only script.");
            return;
        }

        if (member.Value is "Where" or "ForEach" && (invoke.Arguments ?? []).Any(a => a is not ScriptBlockExpressionAst))
        {
            problems.Add($"{where}: .{member.Value}() only takes a script block in a read-only script.");
        }
    }

    private static bool IsSafeType(ITypeName typeName) => typeName switch
    {
        ArrayTypeName array => IsSafeType(array.ElementType),
        GenericTypeName => false,
        _ => SafeTypes.Contains(typeName.FullName),
    };

    private static bool IsNullTarget(ExpressionAst location) =>
        location is VariableExpressionAst { VariablePath.UserPath: var name } && name.Equals("null", StringComparison.OrdinalIgnoreCase);

    private static string Describe(Ast node) => node switch
    {
        FunctionDefinitionAst => "defining a function",
        UsingExpressionAst => "$using:",
        ParamBlockAst => "a param() block",
        AttributeAst => "an attribute",
        DataStatementAst => "a data section",
        TrapStatementAst => "trap",
        _ => node.GetType().Name.Replace("Ast", string.Empty, StringComparison.Ordinal),
    };

    private static string Shorten(string text) => text.Length > 60 ? text[..60] + "…" : text;
}
