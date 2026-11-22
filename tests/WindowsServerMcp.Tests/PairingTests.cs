using System.Net;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using WindowsServerMcp.Core.Audit;
using WindowsServerMcp.Core.Configuration;
using WindowsServerMcp.Core.Hosting;
using WindowsServerMcp.Core.Pairing;
using WindowsServerMcp.Core.Secrets;
using WindowsServerMcp.Core.Security;
using WindowsServerMcp.Core.Storage;
using WindowsServerMcp.Core.Sts;

namespace WindowsServerMcp.Tests;

/// <summary>A temp data directory with a database, stores and a fake STS.</summary>
public sealed class PairingHarness : IDisposable
{
    public PairingHarness(Action<ServerMcpOptions>? configure = null)
    {
        Directory = System.IO.Directory.CreateTempSubdirectory("smcp-pairing-").FullName;
        Options = TestOptions.Create(configure);
        Monitor = new StaticOptionsMonitor<ServerMcpOptions>(Options);
        Database = new ServerMcpDatabase(Path.Combine(Directory, ServerMcpDatabase.FileName));
        Devices = new DeviceStore(Database);
        Pairings = new PairingStore(Database);
        Pairing = new PairingService(Sts, Pairings, Devices, DataProtection, Monitor, Time, new SecurityEventLog(NullLoggerFactory.Instance), NullLogger<PairingService>.Instance);
        Revalidation = new DeviceRevalidationService(Devices, Pairings, Sts, DataProtection, Monitor, Time, new SecurityEventLog(NullLoggerFactory.Instance), NullLogger<DeviceRevalidationService>.Instance);
        Validator = new StoreDeviceKeyValidator(Devices, new DevKeyValidator(Monitor), Monitor, Time);
    }

    public string Directory { get; }

    public ServerMcpOptions Options { get; }

    public StaticOptionsMonitor<ServerMcpOptions> Monitor { get; }

    public ManualTime Time { get; } = new(new DateTimeOffset(2026, 11, 22, 12, 0, 0, TimeSpan.Zero));

    public FakeStsClient Sts { get; } = new();

    public IDataProtectionProvider DataProtection { get; } = new EphemeralDataProtectionProvider();

    public ServerMcpDatabase Database { get; }

    public DeviceStore Devices { get; }

    public PairingStore Pairings { get; }

    public PairingService Pairing { get; }

    public DeviceRevalidationService Revalidation { get; }

    public StoreDeviceKeyValidator Validator { get; }

    public static readonly IPAddress Laptop = IPAddress.Parse("192.168.1.20");

    /// <summary>Runs a full successful pairing and returns the issued key.</summary>
    public async Task<(string Key, string DeviceId)> PairAsync(string name = "mark-laptop")
    {
        var start = await Pairing.StartAsync(name, Laptop, CancellationToken.None);
        Sts.PollResults.Enqueue(FakeStsClient.Tokens());
        Time.Advance(TimeSpan.FromSeconds(start.IntervalSeconds));
        var done = await Pairing.PollAsync(start.PairingId, Laptop, CancellationToken.None);
        Assert.Equal(PairingStatus.Completed, done.Status);
        return (done.Key!, done.DeviceId!);
    }

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        System.IO.Directory.Delete(Directory, recursive: true);
    }
}

public sealed class PairingServiceTests : IDisposable
{
    private readonly PairingHarness _h = new();

    public void Dispose() => _h.Dispose();

    [Fact]
    public async Task Happy_path_issues_a_key_exactly_once_and_stores_only_its_hash()
    {
        var start = await _h.Pairing.StartAsync("mark-laptop", PairingHarness.Laptop, CancellationToken.None);
        Assert.Equal("ABCD-EFGH", start.UserCode);

        // Polling before the STS interval has passed must not hit the STS.
        var early = await _h.Pairing.PollAsync(start.PairingId, PairingHarness.Laptop, CancellationToken.None);
        Assert.Equal(PairingStatus.Pending, early.Status);
        Assert.Equal(0, _h.Sts.PollCalls);

        _h.Time.Advance(TimeSpan.FromSeconds(5));
        var pending = await _h.Pairing.PollAsync(start.PairingId, PairingHarness.Laptop, CancellationToken.None);
        Assert.Equal(PairingStatus.Pending, pending.Status);
        Assert.Equal(1, _h.Sts.PollCalls);

        _h.Sts.PollResults.Enqueue(FakeStsClient.Tokens());
        _h.Time.Advance(TimeSpan.FromSeconds(5));
        var done = await _h.Pairing.PollAsync(start.PairingId, PairingHarness.Laptop, CancellationToken.None);

        Assert.Equal(PairingStatus.Completed, done.Status);
        Assert.True(DeviceKeys.LooksLikeKey(done.Key));
        Assert.Equal("Mark", done.OwnerName);

        var device = _h.Devices.Get(done.DeviceId!)!;
        Assert.Equal(DeviceKeys.Hash(done.Key!), device.KeyHash);
        Assert.Equal("192.168.1.20", device.PairedFromIp);
        Assert.NotEqual("refresh-1", device.ProtectedRefreshToken); // stored protected
        Assert.Equal(_h.Time.Now.AddDays(90), device.ExpiresUtc);

        var again = await _h.Pairing.PollAsync(start.PairingId, PairingHarness.Laptop, CancellationToken.None);
        Assert.Equal(PairingStatus.Completed, again.Status);
        Assert.Null(again.Key);
        Assert.True(again.KeyAlreadyDelivered);
    }

    [Fact]
    public async Task Only_the_machine_that_started_pairing_can_collect_the_key()
    {
        var start = await _h.Pairing.StartAsync("mark-laptop", PairingHarness.Laptop, CancellationToken.None);

        var ex = await Assert.ThrowsAsync<PairingException>(() => _h.Pairing.PollAsync(start.PairingId, IPAddress.Parse("192.168.1.99"), CancellationToken.None));
        Assert.Equal(403, ex.StatusCode);

        var unknown = await Assert.ThrowsAsync<PairingException>(() => _h.Pairing.PollAsync("nope", PairingHarness.Laptop, CancellationToken.None));
        Assert.Equal(404, unknown.StatusCode);
    }

    [Fact]
    public async Task Approver_without_the_role_is_refused_and_their_grant_revoked()
    {
        _h.Sts.Identity = _h.Sts.Identity with { Roles = ["SomethingElse"] };
        var start = await _h.Pairing.StartAsync("mark-laptop", PairingHarness.Laptop, CancellationToken.None);
        _h.Sts.PollResults.Enqueue(FakeStsClient.Tokens("unwanted-refresh"));
        _h.Time.Advance(TimeSpan.FromSeconds(5));

        var result = await _h.Pairing.PollAsync(start.PairingId, PairingHarness.Laptop, CancellationToken.None);

        Assert.Equal(PairingStatus.Denied, result.Status);
        Assert.Contains("ServerMcpAdmin", result.Message, StringComparison.Ordinal);
        Assert.Equal(["unwanted-refresh"], _h.Sts.Revoked);
        Assert.Empty(_h.Devices.List(includeRevoked: true));
    }

    [Theory]
    [InlineData("access_denied", PairingStatus.Denied)]
    [InlineData("expired_token", PairingStatus.Expired)]
    [InlineData("invalid_grant", PairingStatus.Failed)]
    public async Task Sts_errors_end_the_pairing(string error, PairingStatus expected)
    {
        var start = await _h.Pairing.StartAsync("mark-laptop", PairingHarness.Laptop, CancellationToken.None);
        _h.Sts.PollResults.Enqueue(StsTokenResult.Failure(error));
        _h.Time.Advance(TimeSpan.FromSeconds(5));

        Assert.Equal(expected, (await _h.Pairing.PollAsync(start.PairingId, PairingHarness.Laptop, CancellationToken.None)).Status);

        // Terminal: later polls report the same outcome without asking the STS again.
        _h.Time.Advance(TimeSpan.FromSeconds(30));
        Assert.Equal(expected, (await _h.Pairing.PollAsync(start.PairingId, PairingHarness.Laptop, CancellationToken.None)).Status);
        Assert.Equal(1, _h.Sts.PollCalls);
    }

    [Fact]
    public async Task Slow_down_backs_off_and_a_lapsed_code_expires()
    {
        var start = await _h.Pairing.StartAsync("mark-laptop", PairingHarness.Laptop, CancellationToken.None);
        _h.Sts.PollResults.Enqueue(StsTokenResult.Failure("slow_down"));
        _h.Time.Advance(TimeSpan.FromSeconds(5));

        var slowed = await _h.Pairing.PollAsync(start.PairingId, PairingHarness.Laptop, CancellationToken.None);
        Assert.Equal(PairingStatus.Pending, slowed.Status);
        Assert.Equal(10, slowed.RetryAfterSeconds);

        _h.Time.Advance(TimeSpan.FromMinutes(6));
        Assert.Equal(PairingStatus.Expired, (await _h.Pairing.PollAsync(start.PairingId, PairingHarness.Laptop, CancellationToken.None)).Status);
    }

    [Fact]
    public async Task No_refresh_token_means_no_pairing()
    {
        var start = await _h.Pairing.StartAsync("mark-laptop", PairingHarness.Laptop, CancellationToken.None);
        _h.Sts.PollResults.Enqueue(StsTokenResult.Success(new StsTokens("access", "id", null, 3600)));
        _h.Time.Advance(TimeSpan.FromSeconds(5));

        var result = await _h.Pairing.PollAsync(start.PairingId, PairingHarness.Laptop, CancellationToken.None);

        Assert.Equal(PairingStatus.Failed, result.Status);
        Assert.Contains("offline_access", result.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("name\"with-quote")]
    [InlineData("<script>")]
    public async Task Invalid_device_names_are_rejected(string name)
    {
        var ex = await Assert.ThrowsAsync<PairingException>(() => _h.Pairing.StartAsync(name, PairingHarness.Laptop, CancellationToken.None));
        Assert.Equal(400, ex.StatusCode);
        Assert.Equal(0, _h.Sts.StartCalls);
    }

    [Fact]
    public async Task Pairing_can_be_switched_off()
    {
        using var harness = new PairingHarness(o => o.Pairing.Enabled = false);
        var ex = await Assert.ThrowsAsync<PairingException>(() => harness.Pairing.StartAsync("laptop", PairingHarness.Laptop, CancellationToken.None));
        Assert.Equal(403, ex.StatusCode);
    }
}

public sealed class DeviceValidationTests : IDisposable
{
    private readonly PairingHarness _h = new();

    public void Dispose() => _h.Dispose();

    [Fact]
    public async Task Paired_key_authenticates_until_revoked()
    {
        var (key, deviceId) = await _h.PairAsync();

        var ok = await _h.Validator.ValidateAsync(key, IPAddress.Parse("10.0.0.5"), CancellationToken.None);
        Assert.True(ok.Succeeded);
        Assert.Equal(deviceId, ok.Identity!.DeviceId);
        Assert.Equal("10.0.0.5", _h.Devices.Get(deviceId)!.LastIp);

        _h.Devices.Revoke(deviceId, "test", _h.Time.Now);
        var revoked = await _h.Validator.ValidateAsync(key, IPAddress.Parse("10.0.0.5"), CancellationToken.None);
        Assert.False(revoked.Succeeded);
        Assert.Contains("revoked", revoked.FailureReason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Use_slides_the_expiry_and_an_unused_key_expires()
    {
        var (key, deviceId) = await _h.PairAsync();
        var lan = IPAddress.Parse("10.0.0.5");

        _h.Time.Advance(TimeSpan.FromDays(60));
        Assert.True((await _h.Validator.ValidateAsync(key, lan, CancellationToken.None)).Succeeded);
        Assert.Equal(_h.Time.Now.AddDays(90), _h.Devices.Get(deviceId)!.ExpiresUtc);

        _h.Time.Advance(TimeSpan.FromDays(91));
        var expired = await _h.Validator.ValidateAsync(key, lan, CancellationToken.None);
        Assert.False(expired.Succeeded);
        Assert.Contains("expired", expired.FailureReason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Touch_is_throttled_but_an_ip_change_is_always_recorded()
    {
        var (key, deviceId) = await _h.PairAsync();
        await _h.Validator.ValidateAsync(key, IPAddress.Parse("10.0.0.5"), CancellationToken.None);
        var first = _h.Devices.Get(deviceId)!.LastUsedUtc;

        _h.Time.Advance(TimeSpan.FromMinutes(1));
        await _h.Validator.ValidateAsync(key, IPAddress.Parse("10.0.0.5"), CancellationToken.None);
        Assert.Equal(first, _h.Devices.Get(deviceId)!.LastUsedUtc);

        await _h.Validator.ValidateAsync(key, IPAddress.Parse("10.0.0.6"), CancellationToken.None);
        Assert.Equal("10.0.0.6", _h.Devices.Get(deviceId)!.LastIp);
    }

    [Fact]
    public async Task Unknown_keys_fall_back_to_loopback_only_dev_keys()
    {
        var devKey = DeviceKeys.Generate();
        using var harness = new PairingHarness(o => o.Auth.DevKeyHashes.Add(DeviceKeys.Hash(devKey)));

        Assert.True((await harness.Validator.ValidateAsync(devKey, IPAddress.Loopback, CancellationToken.None)).Succeeded);
        Assert.False((await harness.Validator.ValidateAsync(devKey, IPAddress.Parse("10.0.0.5"), CancellationToken.None)).Succeeded);
        Assert.False((await harness.Validator.ValidateAsync(DeviceKeys.Generate(), IPAddress.Loopback, CancellationToken.None)).Succeeded);
    }
}

public sealed class RevalidationTests : IDisposable
{
    private readonly PairingHarness _h = new();

    public void Dispose() => _h.Dispose();

    [Fact]
    public async Task Nothing_is_due_until_the_interval_passes()
    {
        await _h.PairAsync();
        Assert.Equal(0, (await _h.Revalidation.RevalidateDueAsync(CancellationToken.None)).Checked);
    }

    [Fact]
    public async Task Successful_refresh_rotates_the_stored_token()
    {
        var (_, deviceId) = await _h.PairAsync();
        _h.Time.Advance(TimeSpan.FromHours(25));
        _h.Sts.RefreshResults.Enqueue(() => FakeStsClient.Tokens("refresh-2"));
        _h.Sts.RefreshResults.Enqueue(() => FakeStsClient.Tokens("refresh-3"));

        var outcome = await _h.Revalidation.RevalidateDueAsync(CancellationToken.None);
        Assert.Equal(new RevalidationOutcome(1, 0, 0), outcome);
        Assert.Equal(["refresh-1"], _h.Sts.RefreshedWith);
        Assert.Equal(_h.Time.Now, _h.Devices.Get(deviceId)!.RevalidatedUtc);

        _h.Time.Advance(TimeSpan.FromHours(25));
        await _h.Revalidation.RevalidateDueAsync(CancellationToken.None);
        Assert.Equal(["refresh-1", "refresh-2"], _h.Sts.RefreshedWith); // the rotated token was used next time
    }

    [Fact]
    public async Task Invalid_grant_revokes_the_device()
    {
        var (key, deviceId) = await _h.PairAsync();
        _h.Time.Advance(TimeSpan.FromHours(25));
        _h.Sts.RefreshResults.Enqueue(() => StsTokenResult.Failure("invalid_grant"));

        Assert.Equal(1, (await _h.Revalidation.RevalidateDueAsync(CancellationToken.None)).Revoked);
        var device = _h.Devices.Get(deviceId)!;
        Assert.NotNull(device.RevokedUtc);
        Assert.Contains("invalid_grant", device.RevokedReason, StringComparison.Ordinal);
        Assert.False((await _h.Validator.ValidateAsync(key, IPAddress.Parse("10.0.0.5"), CancellationToken.None)).Succeeded);
    }

    [Fact]
    public async Task Removing_the_role_revokes_the_device()
    {
        var (_, deviceId) = await _h.PairAsync();
        _h.Time.Advance(TimeSpan.FromHours(25));
        _h.Sts.RefreshResults.Enqueue(() => FakeStsClient.Tokens("refresh-2"));
        _h.Sts.Identity = _h.Sts.Identity with { Roles = [] };

        await _h.Revalidation.RevalidateDueAsync(CancellationToken.None);

        Assert.Contains("no longer has", _h.Devices.Get(deviceId)!.RevokedReason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_different_user_behind_the_grant_revokes_the_device()
    {
        var (_, deviceId) = await _h.PairAsync();
        _h.Time.Advance(TimeSpan.FromHours(25));
        _h.Sts.RefreshResults.Enqueue(() => FakeStsClient.Tokens("refresh-2"));
        _h.Sts.Identity = _h.Sts.Identity with { Subject = "someone-else" };

        await _h.Revalidation.RevalidateDueAsync(CancellationToken.None);

        Assert.NotNull(_h.Devices.Get(deviceId)!.RevokedUtc);
    }

    [Fact]
    public async Task Sts_outages_defer_without_revoking_and_release_the_lease()
    {
        var (_, deviceId) = await _h.PairAsync();
        _h.Time.Advance(TimeSpan.FromHours(25));
        _h.Sts.RefreshResults.Enqueue(() => throw new StsException("network down"));
        _h.Sts.RefreshResults.Enqueue(() => StsTokenResult.Failure("temporarily_unavailable"));

        Assert.Equal(new RevalidationOutcome(1, 0, 1), await _h.Revalidation.RevalidateDueAsync(CancellationToken.None));
        Assert.Equal(new RevalidationOutcome(1, 0, 1), await _h.Revalidation.RevalidateDueAsync(CancellationToken.None)); // lease was released

        Assert.Null(_h.Devices.Get(deviceId)!.RevokedUtc);
    }

    [Fact]
    public async Task A_leased_device_is_skipped_by_a_second_worker()
    {
        var (_, deviceId) = await _h.PairAsync();
        _h.Time.Advance(TimeSpan.FromHours(25));

        Assert.True(_h.Devices.TryLeaseRevalidation(deviceId, _h.Time.Now, _h.Time.Now.AddMinutes(5))); // "another worker"
        Assert.Equal(0, (await _h.Revalidation.RevalidateDueAsync(CancellationToken.None)).Checked);
        Assert.Empty(_h.Sts.RefreshedWith);
    }
}

public sealed class PairingStoreTests : IDisposable
{
    private readonly PairingHarness _h = new();

    public void Dispose() => _h.Dispose();

    [Fact]
    public async Task Only_one_caller_wins_each_poll_slot()
    {
        var start = await _h.Pairing.StartAsync("laptop", PairingHarness.Laptop, CancellationToken.None);
        _h.Time.Advance(TimeSpan.FromSeconds(5));

        var winners = Enumerable.Range(0, 8)
            .AsParallel()
            .Count(_ => _h.Pairings.TryClaimPoll(start.PairingId, _h.Time.Now, TimeSpan.FromSeconds(5)));

        Assert.Equal(1, winners);
    }
}

public sealed class SecretStoreTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("smcp-secrets-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    [Fact]
    public void Values_round_trip_encrypted_and_are_bound_to_their_names()
    {
        var path = Path.Combine(_directory, "secrets.json");
        var file = new DpapiSecretFile(path);
        file.Set("sts-client-secret", "s3cr3t-value");
        file.Set("sql-main", "other");

        Assert.Equal("s3cr3t-value", file.Get("sts-client-secret"));
        Assert.Equal(["sql-main", "sts-client-secret"], file.Names());
        Assert.DoesNotContain("s3cr3t-value", File.ReadAllText(path), StringComparison.Ordinal);

        // Swap the two ciphertexts: the entropy binding must make them undecryptable.
        var root = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(path))!;
        var secrets = root["secrets"]!.AsObject();
        var a = secrets["sts-client-secret"]!.GetValue<string>();
        var b = secrets["sql-main"]!.GetValue<string>();
        secrets["sts-client-secret"] = b;
        secrets["sql-main"] = a;
        File.WriteAllText(path, root.ToJsonString());
        Assert.ThrowsAny<System.Security.Cryptography.CryptographicException>(() => file.Get("sts-client-secret"));
        Assert.ThrowsAny<System.Security.Cryptography.CryptographicException>(() => file.Get("sql-main"));
    }

    [Fact]
    public void Remove_and_name_validation()
    {
        var file = new DpapiSecretFile(Path.Combine(_directory, "secrets.json"));
        file.Set("a", "1");

        Assert.True(file.Remove("a"));
        Assert.False(file.Remove("a"));
        Assert.Null(file.Get("a"));
        Assert.Throws<ArgumentException>(() => file.Set("Bad Name", "x"));
        Assert.Throws<ArgumentException>(() => file.Set("../escape", "x"));
    }

    [Fact]
    public void Store_prefers_the_encrypted_file_then_configuration()
    {
        var host = new ServerMcpHostInfo(HostingMode.Console, null, null, 1, "x", false, _directory, _directory, "1", DateTimeOffset.UtcNow);
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["ServerMcp:Secrets:sts-client-secret"] = "from-config",
            ["ServerMcp:Secrets:only-config"] = "config-value",
        }).Build();
        var store = new SecretStore(host, configuration);

        Assert.Equal("from-config", store.Find("sts-client-secret"));
        new DpapiSecretFile(Path.Combine(_directory, SecretStore.FileName)).Set("sts-client-secret", "from-file");
        Assert.Equal("from-file", store.Find("sts-client-secret"));
        Assert.Equal("config-value", store.Find("only-config"));
        Assert.Null(store.Find("missing"));
        Assert.Equal(["only-config", "sts-client-secret"], store.Names());
    }

    [Fact]
    public void Client_secret_comes_from_options_first_then_the_store()
    {
        var host = new ServerMcpHostInfo(HostingMode.Console, null, null, 1, "x", false, _directory, _directory, "1", DateTimeOffset.UtcNow);
        var store = new SecretStore(host, new ConfigurationBuilder().Build());
        new DpapiSecretFile(Path.Combine(_directory, SecretStore.FileName)).Set(SecretNames.StsClientSecret, "stored");

        Assert.Equal("stored", StsClient.ResolveClientSecret(new StsOptions(), store));
        Assert.Equal("configured", StsClient.ResolveClientSecret(new StsOptions { ClientSecret = "configured" }, store));
    }
}
