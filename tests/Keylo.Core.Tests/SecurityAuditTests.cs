using Keylo.Core;
using Keylo.Core.Providers;
using Keylo.Core.Security;

namespace Keylo.Core.Tests;

public sealed class SecurityAuditTests
{
    private static PostureInputs Inputs(KeyloConfig config, Action<InputBuilder>? tweak = null)
    {
        var b = new InputBuilder { Config = config };
        tweak?.Invoke(b);
        return new PostureInputs
        {
            Config = config,
            PlatformName = b.PlatformName,
            StoreName = b.StoreName,
            VerifierName = b.VerifierName,
            IsFileVault = b.IsFileVault,
            VaultKdfIterations = b.VaultKdfIterations,
            PassphraseInEnvironment = b.PassphraseInEnvironment,
            VaultCacheMinutes = b.VaultCacheMinutes,
            DataDirRelocated = b.DataDirRelocated,
            Now = b.Now,
        };
    }

    private sealed class InputBuilder
    {
        public required KeyloConfig Config { get; init; }
        public string PlatformName = "Windows";
        public string StoreName = "Windows Credential Manager";
        public string VerifierName = "Windows Hello";
        public bool IsFileVault;
        public int? VaultKdfIterations;
        public bool PassphraseInEnvironment;
        public int? VaultCacheMinutes;
        public bool DataDirRelocated;
        public DateTimeOffset Now = DateTimeOffset.Now;
    }

    private static KeyloConfig Hardened() => new()
    {
        Hello = HelloMode.Always,
        SessionMinutes = 15,
        ClipboardSeconds = 30,
        AuditRetentionDays = 90,
    };

    private static PostureCheck Check(PostureReport report, string id) =>
        report.Checks.Single(c => c.Id == id);

    [Fact]
    public void A_locked_down_windows_install_scores_at_the_top_and_is_hardened()
    {
        var report = SecurityAudit.Evaluate(Inputs(Hardened()));

        Assert.Equal(100, report.Score);
        Assert.Equal("Hardened", report.Band);
        Assert.All(report.Checks, c => Assert.Equal(PostureLevel.Strong, c.Level));
    }

    [Fact]
    public void Turning_the_presence_gate_off_is_flagged_and_lowers_the_score()
    {
        var config = Hardened();
        config.Hello = HelloMode.Never;

        var report = SecurityAudit.Evaluate(Inputs(config));
        var gate = Check(report, "presence-gate");

        Assert.Equal(PostureLevel.Consider, gate.Level);
        Assert.NotNull(gate.Suggestion);
        Assert.True(report.Score < 80, $"score was {report.Score}");
    }

    [Fact]
    public void The_session_window_check_only_applies_in_session_mode()
    {
        Assert.DoesNotContain(SecurityAudit.Evaluate(Inputs(Hardened())).Checks, c => c.Id == "session-window");

        var session = Hardened();
        session.Hello = HelloMode.Session;
        session.SessionMinutes = 240;
        var report = SecurityAudit.Evaluate(Inputs(session));

        Assert.Equal(PostureLevel.Consider, Check(report, "session-window").Level);
    }

    [Fact]
    public void A_broad_access_key_is_a_consider_and_names_the_key()
    {
        var (key, _) = AccessKeys.Create("agents");
        key.Scope = KeyScope.All;
        var config = Hardened();
        config.AccessKeys = [key];

        var check = Check(SecurityAudit.Evaluate(Inputs(config)), "access-keys");
        Assert.Equal(PostureLevel.Consider, check.Level);
        Assert.Contains("agents", check.Finding);
    }

    [Fact]
    public void A_scoped_key_with_no_expiry_is_only_a_reasonable_note()
    {
        var (key, _) = AccessKeys.Create("ci");
        key.Categories = ["dev"]; // scoped, not all
        key.Expires = null;
        var config = Hardened();
        config.AccessKeys = [key];

        Assert.Equal(PostureLevel.Reasonable, Check(SecurityAudit.Evaluate(Inputs(config)), "access-keys").Level);
    }

    [Fact]
    public void Expired_keys_are_ignored_and_read_as_no_keys()
    {
        var (key, _) = AccessKeys.Create("old", expires: DateTimeOffset.Now.AddDays(-1));
        key.Scope = KeyScope.All;
        var config = Hardened();
        config.AccessKeys = [key];

        var check = Check(SecurityAudit.Evaluate(Inputs(config)), "access-keys");
        Assert.Equal(PostureLevel.Strong, check.Level);
        Assert.Contains("No access keys", check.Finding);
    }

    [Fact]
    public void A_file_vault_below_the_current_kdf_is_flagged_for_an_upgrade()
    {
        var config = Hardened();

        var weak = Check(SecurityAudit.Evaluate(Inputs(config, b =>
        {
            b.PlatformName = "Linux";
            b.StoreName = "Keylo's encrypted vault";
            b.IsFileVault = true;
            b.VaultKdfIterations = 100_000;
        })), "at-rest");
        Assert.Equal(PostureLevel.Consider, weak.Level);

        var current = Check(SecurityAudit.Evaluate(Inputs(config, b =>
        {
            b.PlatformName = "Linux";
            b.StoreName = "Keylo's encrypted vault";
            b.IsFileVault = true;
            b.VaultKdfIterations = PostureInputs.CurrentVaultKdfIterations;
        })), "at-rest");
        Assert.Equal(PostureLevel.Reasonable, current.Level);
    }

    [Fact]
    public void A_passphrase_in_the_environment_is_flagged()
    {
        var check = Check(SecurityAudit.Evaluate(Inputs(Hardened(), b =>
        {
            b.PlatformName = "Linux";
            b.IsFileVault = true;
            b.PassphraseInEnvironment = true;
        })), "environment");

        Assert.Equal(PostureLevel.Consider, check.Level);
    }

    [Fact]
    public void A_long_vault_key_cache_is_a_reasonable_note_and_relocation_is_recorded()
    {
        var check = Check(SecurityAudit.Evaluate(Inputs(Hardened(), b =>
        {
            b.PlatformName = "Linux";
            b.IsFileVault = true;
            b.VaultCacheMinutes = 240;
            b.DataDirRelocated = true;
        })), "environment");

        Assert.Equal(PostureLevel.Reasonable, check.Level);
        Assert.Contains("240 min", check.Finding);
        Assert.Contains("KEYLO_HOME", check.Finding);
    }

    [Fact]
    public void The_environment_check_is_absent_when_nothing_sensitive_is_set()
    {
        Assert.DoesNotContain(SecurityAudit.Evaluate(Inputs(Hardened())).Checks, c => c.Id == "environment");
    }

    [Fact]
    public void A_production_environment_without_always_ask_is_flagged()
    {
        var config = Hardened();
        var settings = new Dictionary<string, string>();
        VaultEnvironments.Write(settings,
            [new VaultEnvironment("prod", "prod-profile", "us-east-1", AlwaysAsk: false)], defaultEnvironment: null);
        config.Providers["aws"] = settings;

        var check = Check(SecurityAudit.Evaluate(Inputs(config)), "prod-guard");
        Assert.Equal(PostureLevel.Consider, check.Level);
        Assert.Contains("prod", check.Finding);
    }

    [Fact]
    public void A_production_environment_set_to_always_ask_is_a_strength()
    {
        var config = Hardened();
        var settings = new Dictionary<string, string>();
        VaultEnvironments.Write(settings,
            [new VaultEnvironment("prod", "prod-profile", "us-east-1", AlwaysAsk: true)], defaultEnvironment: null);
        config.Providers["aws"] = settings;

        Assert.Equal(PostureLevel.Strong, Check(SecurityAudit.Evaluate(Inputs(config)), "prod-guard").Level);
    }

    [Fact]
    public void The_prod_guard_is_absent_without_configured_environments()
    {
        Assert.DoesNotContain(SecurityAudit.Evaluate(Inputs(Hardened())).Checks, c => c.Id == "prod-guard");
    }

    [Fact]
    public void Checks_are_ordered_most_pressing_first()
    {
        var config = Hardened();
        config.Hello = HelloMode.Never; // one Consider among Strongs

        var levels = SecurityAudit.Evaluate(Inputs(config)).Checks.Select(c => (int)c.Level).ToList();
        Assert.Equal(levels.OrderByDescending(l => l), levels);
        Assert.Equal(PostureLevel.Consider, SecurityAudit.Evaluate(Inputs(config)).Checks[0].Level);
    }

    [Fact]
    public void Band_thresholds_follow_the_score()
    {
        Assert.Equal("Hardened", PostureReport.BandFor(80));
        Assert.Equal("Balanced", PostureReport.BandFor(79));
        Assert.Equal("Balanced", PostureReport.BandFor(55));
        Assert.Equal("Minimal", PostureReport.BandFor(54));
    }

    [Fact]
    public void FromEnvironment_reads_the_installed_platform()
    {
        var dir = Directory.CreateTempSubdirectory("keylo-audit-").FullName;
        try
        {
            var inputs = PostureInputs.FromEnvironment(new KeyloConfig(), dir);
            Assert.Equal("Windows", inputs.PlatformName);
            Assert.False(inputs.IsFileVault); // no vault.json in a fresh temp dir
            Assert.NotNull(SecurityAudit.Evaluate(inputs));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }
}
