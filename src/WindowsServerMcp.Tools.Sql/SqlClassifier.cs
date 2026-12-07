using System.Text.Json;
using Microsoft.SqlServer.TransactSql.ScriptDom;
using WindowsServerMcp.Core.Policy;

namespace WindowsServerMcp.Tools.Sql;

/// <summary>One statement as the classifier saw it.</summary>
/// <param name="Transactional">False for statements SQL Server refuses inside a user transaction (BACKUP, ALTER DATABASE, …).</param>
/// <param name="DryRunSafe">
/// False when running the statement and rolling back would not undo everything it did: stored procedures
/// (which may call xp_cmdshell, send mail, start jobs), dynamic SQL, other servers, unknown statements.
/// Those are never run before approval.
/// </param>
public sealed record SqlStatementInfo(string Kind, RiskTier Tier, string Text, int Line, bool Transactional, string? Warning, bool DryRunSafe = true);

public sealed record SqlBatch(string Text, int StartLine);

public sealed record SqlClassification(
    IReadOnlyList<SqlBatch> Batches,
    IReadOnlyList<SqlStatementInfo> Statements,
    IReadOnlyList<string> Errors)
{
    public bool IsValid => Errors.Count == 0;

    /// <summary>The highest tier of any statement; Destructive when the SQL could not be parsed.</summary>
    public RiskTier Tier => !IsValid ? RiskTier.Destructive : Statements.Count == 0 ? RiskTier.Read : Statements.Max(s => s.Tier);

    public bool IsReadOnly => IsValid && Statements.All(s => s.Tier == RiskTier.Read);

    public bool HasTransactionControl => Statements.Any(s => s.Kind == "TRANSACTION CONTROL");

    public bool HasNonTransactional => Statements.Any(s => !s.Transactional);

    /// <summary>Every statement can be run and rolled back with nothing left behind, so a dry run is safe.</summary>
    public bool IsDryRunSafe => Statements.All(s => s.DryRunSafe);
}

/// <summary>
/// Classifies T-SQL with Microsoft's own parser (ScriptDom), statement by statement, including
/// statements nested in BEGIN/END, IF, WHILE and TRY blocks. Unrecognised statements are
/// Destructive, and SQL that does not parse is rejected, so the classification fails closed.
/// </summary>
public static class SqlClassifier
{
    private static readonly string[] DestructiveProcedureWords = ["drop", "delete", "truncate", "purge", "kill", "remove", "shrink"];

    public static SqlClassification Classify(string sql)
    {
        if (string.IsNullOrWhiteSpace(sql))
        {
            return new SqlClassification([], [], ["No SQL was given."]);
        }

        var parser = new TSql170Parser(initialQuotedIdentifiers: true);
        var fragment = parser.Parse(new StringReader(sql), out var parseErrors);
        if (parseErrors.Count > 0)
        {
            return new SqlClassification([], [], parseErrors.Select(e => $"Line {e.Line}, column {e.Column}: {e.Message}").ToList());
        }

        var script = (TSqlScript)fragment;
        var batches = script.Batches
            .Select(b => new SqlBatch(sql.Substring(b.StartOffset, b.FragmentLength), b.StartLine))
            .Where(b => !string.IsNullOrWhiteSpace(b.Text))
            .ToList();

        var visitor = new StatementVisitor(sql);
        script.Accept(visitor);

        // Remote access inside an IF/WHILE condition belongs to no visited statement; still count it.
        var remote = new RemoteAccessFinder();
        script.Accept(remote);
        if (remote.Found is { } how && !visitor.Statements.Any(s => s.Warning?.StartsWith("Uses OPEN", StringComparison.Ordinal) == true))
        {
            visitor.Statements.Add(new SqlStatementInfo($"REMOTE ACCESS ({how})", RiskTier.Destructive, how, 1, true,
                $"Uses {how}, which runs on another server and cannot be checked or rolled back.", DryRunSafe: false));
        }

        return new SqlClassification(batches, visitor.Statements, []);
    }

    /// <summary>Resolver for sql_execute's dynamic tier (the <c>sql</c> argument).</summary>
    public sealed class TierResolver : IToolTierResolver
    {
        public RiskTier? Resolve(IReadOnlyDictionary<string, JsonElement> arguments)
        {
            if (!arguments.TryGetValue("sql", out var value) || value.ValueKind != JsonValueKind.String)
            {
                return null;
            }

            var classification = Classify(value.GetString()!);
            return classification.IsValid ? classification.Tier : null;
        }
    }

    private sealed class StatementVisitor(string sql) : TSqlFragmentVisitor
    {
        public List<SqlStatementInfo> Statements { get; } = [];

        public override void Visit(TSqlStatement node)
        {
            if (node is BeginEndBlockStatement or BeginEndAtomicBlockStatement or IfStatement or WhileStatement or TryCatchStatement)
            {
                return; // control flow: the statements inside are visited on their own
            }

            var (kind, tier, transactional, warning) = Describe(node);
            var dryRunSafe = !NotDryRunSafe(node, kind, warning);
            var remote = new RemoteAccessFinder();
            node.Accept(remote);
            if (remote.Found is { } how)
            {
                // OPENQUERY / OPENROWSET / OPENDATASOURCE run SQL on another server: no rollback reaches it.
                tier = RiskTier.Destructive;
                dryRunSafe = false;
                warning = $"Uses {how}, which runs on another server and cannot be checked or rolled back.";
            }

            var text = sql.Substring(node.StartOffset, node.FragmentLength).Trim();
            Statements.Add(new SqlStatementInfo(kind, tier, text.Length > 300 ? text[..300] + "..." : text, node.StartLine, transactional, warning, dryRunSafe));
        }

        /// <summary>Procedures, dynamic SQL, INSERT ... EXEC and statements this classifier does not know.</summary>
        private static bool NotDryRunSafe(TSqlStatement node, string kind, string? warning) =>
            node is ExecuteStatement
            || (node is InsertStatement { InsertSpecification.InsertSource: ExecuteInsertSource })
            || (warning?.StartsWith("Statement type not recognised", StringComparison.Ordinal) ?? false)
            || kind.StartsWith("EXEC", StringComparison.Ordinal);

        private static (string Kind, RiskTier Tier, bool Transactional, string? Warning) Describe(TSqlStatement node)
        {
            switch (node)
            {
                case SelectStatement select:
                    return select.Into is not null
                        ? ($"SELECT INTO {Name(select.Into)}", RiskTier.Write, true, null)
                        : ("SELECT", RiskTier.Read, true, null);

                case DeclareVariableStatement or DeclareTableVariableStatement or SetVariableStatement or PrintStatement
                    or PredicateSetStatement or SetRowCountStatement or SetTransactionIsolationLevelStatement or SetStatisticsStatement
                    or SetIdentityInsertStatement or SetCommandStatement or UseStatement or ReturnStatement or BreakStatement
                    or ContinueStatement or WaitForStatement or ThrowStatement or RaiseErrorStatement or GoToStatement or LabelStatement
                    or DeclareCursorStatement or OpenCursorStatement or FetchCursorStatement or CloseCursorStatement or DeallocateCursorStatement:
                    return (Label(node), RiskTier.Read, true, null);

                case InsertStatement { InsertSpecification.InsertSource: ExecuteInsertSource source } insert:
                    var (_, procedureTier, _, procedureWarning) = DescribeExecute(source.Execute);
                    return ($"INSERT {Target(insert.InsertSpecification.Target)} EXEC", procedureTier > RiskTier.Write ? procedureTier : RiskTier.Write, true, procedureWarning);

                case InsertStatement insert:
                    return ($"INSERT {Target(insert.InsertSpecification.Target)}", RiskTier.Write, true, null);

                case UpdateStatement update when update.UpdateSpecification.WhereClause is null:
                    return ($"UPDATE {Target(update.UpdateSpecification.Target)}", RiskTier.Destructive, true, "No WHERE clause: every row in the table is updated.");

                case UpdateStatement update:
                    return ($"UPDATE {Target(update.UpdateSpecification.Target)}", RiskTier.Write, true, null);

                case DeleteStatement delete:
                    return ($"DELETE {Target(delete.DeleteSpecification.Target)}", RiskTier.Destructive, true,
                        delete.DeleteSpecification.WhereClause is null ? "No WHERE clause: every row in the table is deleted." : null);

                case MergeStatement merge:
                    var deletes = merge.MergeSpecification.ActionClauses.Any(a => a.Action is DeleteMergeAction);
                    return ($"MERGE {Target(merge.MergeSpecification.Target)}", deletes ? RiskTier.Destructive : RiskTier.Write, true,
                        deletes ? "This MERGE deletes rows." : null);

                case TruncateTableStatement truncate:
                    return ($"TRUNCATE {Name(truncate.TableName)}", RiskTier.Destructive, true, "TRUNCATE removes every row.");

                case ExecuteStatement execute:
                    return DescribeExecute(execute.ExecuteSpecification);

                case BeginTransactionStatement or CommitTransactionStatement or RollbackTransactionStatement or SaveTransactionStatement:
                    return ("TRANSACTION CONTROL", RiskTier.Write, true, null);

                case BackupStatement:
                    return ("BACKUP", RiskTier.Write, false, null);

                case RestoreStatement:
                    return ("RESTORE", RiskTier.Destructive, false, "RESTORE replaces a database.");

                case KillStatement or ShutdownStatement:
                    return (Label(node), RiskTier.Destructive, false, null);

                case DbccStatement dbcc:
                    return ($"DBCC {dbcc.Command}", RiskTier.Write, false, null);

                case GrantStatement or RevokeStatement or DenyStatement or GrantStatement80 or RevokeStatement80 or DenyStatement80:
                    return (Label(node), RiskTier.Destructive, true, "This changes permissions.");

                case BulkInsertStatement:
                    return ("BULK INSERT", RiskTier.Write, true, null);

                case UpdateStatisticsStatement:
                    return ("UPDATE STATISTICS", RiskTier.Write, true, null);

                case EnableDisableTriggerStatement:
                    return (Label(node), RiskTier.Destructive, true, null);
            }

            var typeName = node.GetType().Name;
            var databaseLevel = typeName.Contains("Database", StringComparison.Ordinal) || typeName.Contains("FullText", StringComparison.Ordinal);
            if (typeName.StartsWith("CreateOrAlter", StringComparison.Ordinal) || typeName.StartsWith("Alter", StringComparison.Ordinal))
            {
                return (Label(node), RiskTier.Destructive, !databaseLevel, null);
            }

            if (typeName.StartsWith("Drop", StringComparison.Ordinal))
            {
                return (Label(node), RiskTier.Destructive, !databaseLevel, null);
            }

            if (typeName.StartsWith("Create", StringComparison.Ordinal))
            {
                return (Label(node), RiskTier.Write, !databaseLevel, null);
            }

            // Anything this classifier does not know is treated as Destructive.
            return (Label(node), RiskTier.Destructive, true, "Statement type not recognised; treated as destructive.");
        }

        private static (string, RiskTier, bool, string?) DescribeExecute(ExecuteSpecification spec)
        {
            if (spec.LinkedServer is not null)
            {
                return ("EXEC AT linked server", RiskTier.Destructive, true, "Runs SQL on another server; it cannot be checked.");
            }

            if (spec.ExecutableEntity is ExecutableStringList)
            {
                return ("EXEC (dynamic SQL)", RiskTier.Destructive, true, "Dynamic SQL cannot be checked; treated as destructive.");
            }

            var name = (spec.ExecutableEntity as ExecutableProcedureReference)?.ProcedureReference?.ProcedureReference?.Name;
            var procedure = name?.BaseIdentifier?.Value ?? "(procedure)";
            var full = name is null ? procedure : Name(name);

            if (procedure.Equals("sp_executesql", StringComparison.OrdinalIgnoreCase))
            {
                return ("EXEC sp_executesql", RiskTier.Destructive, true, "Dynamic SQL cannot be checked; treated as destructive.");
            }

            if (procedure.StartsWith("xp_", StringComparison.OrdinalIgnoreCase))
            {
                return ($"EXEC {full}", RiskTier.Destructive, true, "Extended stored procedures can run anything, including OS commands.");
            }

            if (DestructiveProcedureWords.Any(w => procedure.Contains(w, StringComparison.OrdinalIgnoreCase)))
            {
                return ($"EXEC {full}", RiskTier.Destructive, true, "The procedure name suggests it removes things.");
            }

            return ($"EXEC {full}", RiskTier.Write, true, "A stored procedure's effects cannot be checked from the call.");
        }

        private static string Target(TableReference? target) => target switch
        {
            NamedTableReference named => Name(named.SchemaObject),
            _ => "(table)",
        };

        private static string Name(SchemaObjectName? name) =>
            name is null ? "(object)" : string.Join('.', name.Identifiers.Select(i => i.Value));

        private static string Label(TSqlStatement node)
        {
            // CreateTableStatement -> CREATE TABLE, AlterDatabaseSetStatement -> ALTER DATABASE SET
            var typeName = node.GetType().Name;
            if (typeName.EndsWith("Statement", StringComparison.Ordinal))
            {
                typeName = typeName[..^"Statement".Length];
            }

            var words = System.Text.RegularExpressions.Regex.Replace(typeName, "(?<=[a-z0-9])(?=[A-Z])", " ");
            return words.ToUpperInvariant();
        }
    }

    /// <summary>Finds OPENQUERY, OPENROWSET (to another server) and OPENDATASOURCE anywhere inside a statement.</summary>
    private sealed class RemoteAccessFinder : TSqlFragmentVisitor
    {
        public string? Found { get; private set; }

        public override void Visit(OpenQueryTableReference node) => Found ??= "OPENQUERY";

        public override void Visit(OpenRowsetTableReference node) => Found ??= "OPENROWSET";

        public override void Visit(AdHocTableReference node) => Found ??= "OPENDATASOURCE";
    }
}
