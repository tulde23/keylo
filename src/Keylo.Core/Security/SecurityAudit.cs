using System.Text.Json;
using Keylo.Core.Platform;
using Keylo.Core.Providers;

namespace Keylo.Core.Security;

/// <summary>How a <see cref="PostureCheck"/> reads: a strength, a reasonable choice, or something to weigh.</summary>
public enum PostureLevel
{
    /// <summary>A clear strength — nothing to change.</summary>
    Strong = 0,

    /// <summary>A sound, common choice; a stronger option exists if the threat model calls for it.</summary>
    Reasonable = 1,

    /// <summary>Worth a look: a deliberate tradeoff that widens the attack surface.</summary>
    Consider = 2,
}

/// <summary>
/// One item in a <see cref="PostureReport"/>. Advisory, not a verdict: Keylo's choices (the two-store
/// split, Windows Hello vs a passphrase) are legitimate, so a check explains the tradeoff rather than
/// marking a config "wrong". <see cref="HelpTopic"/> names the docs/security topic that goes deeper.
/// </summary>
public sealed record PostureCheck(
    string Id,
    string Title,
    PostureLevel Level,
    string Finding,
    string Tradeoff,
    string? Suggestion,
    string HelpTopic);

/// <summary>A security-posture read of one install: a 0–100 score, a band, and the checks behind it.</summary>
public sealed record PostureReport(int Score, string Band, IReadOnlyList<PostureCheck> Checks)
{
    public static string BandFor(int score) => score switch
    {
        >= 80 => "Hardened",
        >= 55 => "Balanced",
        _ => "Minimal",
    };
}

/// <summary>
/// The configuration the scorer reads, as a platform-neutral snapshot so the logic is testable without
/// a live OS. Build it from the running install with <see cref="FromEnvironment"/>, or by hand in tests.
/// </summary>
public sealed record PostureInputs
{
    public required KeyloConfig Config { get; init; }

    /// <summary>"Windows", "macOS", "Linux"…</summary>
    public required string PlatformName { get; init; }

    /// <summary>Where secrets live, for the finding text: "Windows Credential Manager"…</summary>
    public required string StoreName { get; init; }

    /// <summary>The presence verifier's name: "Windows Hello", "Touch ID"…</summary>
    public required string VerifierName { get; init; }

    /// <summary>Linux only: secrets are in Keylo's passphrase vault rather than the desktop keyring.</summary>
    public bool IsFileVault { get; init; }

    /// <summary>The file vault's PBKDF2 iteration count, when there is one.</summary>
    public int? VaultKdfIterations { get; init; }

    /// <summary>KEYLO_PASSPHRASE / KEYLO_PASSPHRASE_FILE is set: the vault auto-unlocks non-interactively.</summary>
    public bool PassphraseInEnvironment { get; init; }

    /// <summary>KEYLO_HOME relocates the data directory.</summary>
    public bool DataDirRelocated { get; init; }

    /// <summary>KEYLO_VAULT_CACHE_MINUTES, when set: how long the unlocked vault key is cached.</summary>
    public int? VaultCacheMinutes { get; init; }

    public DateTimeOffset Now { get; init; } = DateTimeOffset.Now;

    /// <summary>The PBKDF2 iteration count Keylo seals new vaults with, so older vaults can be flagged for an upgrade.</summary>
    public const int CurrentVaultKdfIterations = 600_000;

    /// <summary>Reads the current install: config, the installed platform, and the relevant environment.</summary>
    public static PostureInputs FromEnvironment(KeyloConfig config, string? dataDirectory = null)
    {
        var dir = dataDirectory ?? KeyloPaths.DefaultDataDirectory;
        var platform = KeyloPlatform.Current;

        // The Linux passphrase vault lives in vault.json next to config.json; its presence means the
        // file store is active. Read the KDF iterations straight from the envelope (format is stable).
        var vaultPath = Path.Combine(dir, "vault.json");
        var isFileVault = platform.Name == "Linux" && File.Exists(vaultPath);

        return new PostureInputs
        {
            Config = config,
            PlatformName = platform.Name,
            StoreName = platform.StoreName,
            VerifierName = platform.VerifierName,
            IsFileVault = isFileVault,
            VaultKdfIterations = isFileVault ? ReadVaultKdfIterations(vaultPath) : null,
            PassphraseInEnvironment =
                !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("KEYLO_PASSPHRASE")) ||
                !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("KEYLO_PASSPHRASE_FILE")),
            DataDirRelocated = !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("KEYLO_HOME")),
            VaultCacheMinutes = int.TryParse(Environment.GetEnvironmentVariable("KEYLO_VAULT_CACHE_MINUTES"), out var m) ? m : null,
        };
    }

    private static int? ReadVaultKdfIterations(string vaultPath)
    {
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(vaultPath));
            if (doc.RootElement.TryGetProperty("kdf", out var kdf) &&
                kdf.TryGetProperty("iterations", out var iter) &&
                iter.TryGetInt32(out var value))
                return value;
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            // A locked or unreadable vault just leaves the KDF check with nothing to say.
        }
        return null;
    }
}

/// <summary>
/// Grades how an install is configured against security tradeoffs, as advice rather than a verdict.
/// Each applicable check carries a weight; the score is the weighted share of checks that are a clear
/// strength, so a deliberate "Consider" choice lowers it without failing. Checks that don't apply to a
/// platform or setup are left out of both the score and the list.
/// </summary>
public static class SecurityAudit
{
    private sealed record Weighted(PostureCheck Check, double Weight);

    public static PostureReport Evaluate(PostureInputs input)
    {
        var checks = new List<Weighted?>
        {
            PresenceGate(input),
            SessionWindow(input),
            AtRest(input),
            AccessKeys(input),
            ClipboardClear(input),
            AuditRetention(input),
            Environment(input),
            ProductionGuard(input),
            ScreenLock(input),
        }
        .OfType<Weighted>()
        .ToList();

        var totalWeight = checks.Sum(c => c.Weight);
        var penalty = checks.Sum(c => c.Weight * PenaltyFactor(c.Check.Level));
        var score = totalWeight <= 0 ? 100 : (int)Math.Round(100 * (1 - penalty / totalWeight));
        score = Math.Clamp(score, 0, 100);

        // Most pressing first (Consider before Reasonable before Strong), heavier checks ahead of lighter.
        var ordered = checks
            .OrderByDescending(c => (int)c.Check.Level)
            .ThenByDescending(c => c.Weight)
            .Select(c => c.Check)
            .ToList();

        return new PostureReport(score, PostureReport.BandFor(score), ordered);
    }

    private static double PenaltyFactor(PostureLevel level) => level switch
    {
        PostureLevel.Strong => 0.0,
        PostureLevel.Reasonable => 0.4,
        _ => 1.0,
    };

    private static Weighted PresenceGate(PostureInputs i)
    {
        var verifier = i.VerifierName;
        return new(i.Config.Hello switch
        {
            HelloMode.Always => new PostureCheck("presence-gate", "Presence gate", PostureLevel.Strong,
                $"{verifier} is required on every value access.",
                "Maximum friction, maximum protection: every reveal, copy or run needs a fresh presence check.",
                null, "presence-gate"),
            HelloMode.Session => new PostureCheck("presence-gate", "Presence gate", PostureLevel.Strong,
                $"{verifier} unlocks a session, then trusts it for {i.Config.SessionMinutes} min.",
                "A balance of safety and convenience — the recommended default. See also the session-window check.",
                null, "presence-gate"),
            _ => new PostureCheck("presence-gate", "Presence gate", PostureLevel.Consider,
                $"No {verifier} prompt (hello = never).",
                "Secrets are protected only by your OS login. Any process running as you can use them with no approval.",
                "Turn the presence gate on: keylo config hello session", "presence-gate"),
        }, 25);
    }

    private static Weighted? SessionWindow(PostureInputs i)
    {
        if (i.Config.Hello != HelloMode.Session) return null; // only a session has a window

        var minutes = i.Config.SessionMinutes;
        var (level, tradeoff, suggestion) = minutes switch
        {
            <= 15 => (PostureLevel.Strong, "A short window: a walk-up or an in-session process has little time to reuse the unlock.", (string?)null),
            <= 60 => (PostureLevel.Reasonable, "A moderate window. Shorten it on a shared or higher-risk machine.", null),
            _ => (PostureLevel.Consider, $"Anything running as you can use secrets without re-auth for up to {minutes} min after one unlock.",
                  "Shorten the unlocked window: keylo config session-minutes 15"),
        };
        return new(new PostureCheck("session-window", "Session window", level,
            $"One unlock lasts {minutes} min.", tradeoff, suggestion, "session-window"), 10);
    }

    private static Weighted AtRest(PostureInputs i)
    {
        // Linux passphrase vault: a valid headless choice, but at-rest safety rides on the passphrase.
        if (i.IsFileVault)
        {
            if (i.VaultKdfIterations is { } iters && iters < PostureInputs.CurrentVaultKdfIterations)
                return new(new PostureCheck("at-rest", "At-rest protection", PostureLevel.Consider,
                    $"Sealed by {i.StoreName}; the vault uses {iters:N0} PBKDF2 iterations.",
                    $"Fewer than the current {PostureInputs.CurrentVaultKdfIterations:N0}, so a stolen vault is cheaper to brute-force.",
                    "Re-save any secret (or change the passphrase) to re-wrap the vault at the current strength.", "at-rest"), 15);

            return new(new PostureCheck("at-rest", "At-rest protection", PostureLevel.Reasonable,
                $"Sealed by {i.StoreName} (AES-256-GCM under a passphrase).",
                "Portable and headless-friendly, but offline-theft resistance depends on the passphrase's strength — unlike an OS-key-sealed store, the passphrase alone unlocks it.",
                null, "at-rest"), 15);
        }

        // Windows DPAPI, macOS Keychain, Linux keyring: the key is held by the OS and tied to your login.
        return new(new PostureCheck("at-rest", "At-rest protection", PostureLevel.Strong,
            $"Sealed by {i.StoreName}, tied to your OS login.",
            "The sealing key never leaves the OS keystore, so a stolen disk alone can't open the vault without your account.",
            null, "at-rest"), 15);
    }

    private static Weighted AccessKeys(PostureInputs i)
    {
        var active = i.Config.AccessKeys.Where(k => !k.IsExpired(i.Now)).ToList();
        if (active.Count == 0)
            return new(new PostureCheck("access-keys", "Agent access keys", PostureLevel.Strong,
                "No access keys.",
                "No tool or agent can use a secret without a presence check. Keys are run-only even when present (they never read values).",
                null, "access-keys"), 20);

        var broad = active.Where(k => k.Scope == KeyScope.All).Select(k => k.Name).ToList();
        var neverExpire = active.Where(k => k.Expires is null).Select(k => k.Name).ToList();

        if (broad.Count > 0)
            return new(new PostureCheck("access-keys", "Agent access keys", PostureLevel.Consider,
                $"{Count(active.Count, "access key")}; {Join(broad)} can run every secret (scope: all).",
                "A broad key means a compromised agent could run any secret without prompting. Scope keys to only what each tool needs.",
                "Re-create the key scoped: keylo keys create <name> --category <c>... --expires-days 30", "access-keys"), 20);

        if (neverExpire.Count > 0)
            return new(new PostureCheck("access-keys", "Agent access keys", PostureLevel.Reasonable,
                $"{Count(active.Count, "access key")}; {Join(neverExpire)} never expire.",
                "Scoped, but an un-expiring key lingers if a tool is retired. An expiry bounds the exposure.",
                "Set an expiry by re-creating the key: keylo keys create <name> ... --expires-days 30", "access-keys"), 20);

        return new(new PostureCheck("access-keys", "Agent access keys", PostureLevel.Strong,
            $"{Count(active.Count, "access key")}, all scoped and time-limited.",
            "Each key covers only named categories/secrets and expires, so agent access is least-privilege and bounded.",
            null, "access-keys"), 20);
    }

    private static Weighted ClipboardClear(PostureInputs i)
    {
        var seconds = i.Config.ClipboardSeconds;
        var (level, tradeoff, suggestion) = seconds switch
        {
            <= 30 => (PostureLevel.Strong, "A copied secret is wiped quickly, limiting the window another app can read the clipboard.", (string?)null),
            <= 90 => (PostureLevel.Reasonable, "A moderate window before the clipboard clears.", null),
            _ => (PostureLevel.Consider, $"A copied secret lingers on the clipboard for {seconds}s, where other apps can read it.",
                  "Clear sooner: keylo config clipboard-seconds 30"),
        };
        return new(new PostureCheck("clipboard", "Clipboard auto-clear", level,
            $"Copied values clear after {seconds}s.", tradeoff, suggestion, "clipboard"), 8);
    }

    private static Weighted AuditRetention(PostureInputs i)
    {
        var days = i.Config.AuditRetentionDays;
        const string tradeoffBase = "The audit log records access that skipped the presence check (access-key and approval use); it isn't a full keystroke trail.";

        var (level, finding, suggestion) = days switch
        {
            0 => (PostureLevel.Strong, "Audit log kept forever.", (string?)null),
            >= 90 => (PostureLevel.Strong, $"Audit log kept {days} days.", null),
            >= 30 => (PostureLevel.Reasonable, $"Audit log kept {days} days.", null),
            _ => (PostureLevel.Consider, $"Audit log kept only {days} days.",
                  "Keep more history for investigations: keylo config audit-days 90"),
        };
        return new(new PostureCheck("audit-log", "Audit retention", level, finding, tradeoffBase, suggestion, "audit-log"), 7);
    }

    private static Weighted? Environment(PostureInputs i)
    {
        // Only meaningful where a passphrase vault or its caching can be exposed through the environment.
        if (!i.IsFileVault && !i.PassphraseInEnvironment && i.VaultCacheMinutes is null && !i.DataDirRelocated)
            return null;

        var notes = new List<string>();
        var level = PostureLevel.Strong;
        string? suggestion = null;

        if (i.PassphraseInEnvironment)
        {
            notes.Add("the vault passphrase is in the environment (auto-unlock)");
            level = PostureLevel.Consider;
            suggestion = "For interactive use, unset KEYLO_PASSPHRASE / KEYLO_PASSPHRASE_FILE and let Keylo prompt.";
        }

        if (i.VaultCacheMinutes is { } cache && cache > 60)
        {
            notes.Add($"the unlocked vault key is cached for {cache} min (KEYLO_VAULT_CACHE_MINUTES)");
            if (level < PostureLevel.Reasonable) level = PostureLevel.Reasonable;
        }

        if (i.DataDirRelocated)
            notes.Add("the data directory is relocated (KEYLO_HOME)");

        var finding = notes.Count > 0
            ? "Environment: " + string.Join("; ", notes) + "."
            : "No sensitive settings in the environment.";

        var tradeoff = i.PassphraseInEnvironment
            ? "Auto-unlock trades the passphrase prompt for convenience — fine for CI/automation, weaker for an interactive session, since any process sharing the environment sees it."
            : "Environment settings change how the vault unlocks and where data lives; keep them intentional.";

        return new(new PostureCheck("environment", "Environment exposure", level, finding, tradeoff, suggestion, "environment"), 12);
    }

    private static Weighted? ProductionGuard(PostureInputs i)
    {
        var environments = i.Config.Providers.Values
            .SelectMany(settings => VaultEnvironments.Read(settings))
            .ToList();
        if (environments.Count == 0) return null; // no per-environment links configured

        var unguarded = environments
            .Where(e => VaultEnvironments.LooksLikeProduction(e.Name) && !e.AlwaysAsk)
            .Select(e => e.Name)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (unguarded.Count > 0)
            return new(new PostureCheck("prod-guard", "Production guard", PostureLevel.Consider,
                $"{Join(unguarded)} isn't set to always-ask.",
                "A production-named environment that isn't always-ask can have its live secrets released to a tool by a covering access key, with no prompt.",
                "Require a prompt for it: keylo provider env <provider> set <env> <profile> <region> --ask", "prod-guard"), 10);

        return new(new PostureCheck("prod-guard", "Production guard", PostureLevel.Strong,
            "Production-named environments require a prompt (always-ask).",
            "Even a broad access key can't release production secrets without a presence check.",
            null, "prod-guard"), 10);
    }

    private static Weighted ScreenLock(PostureInputs i) =>
        new(new PostureCheck("screen-lock", "Screen lock", PostureLevel.Strong,
            "Keylo locks when your OS screen locks.",
            "Walking away re-locks Keylo automatically, so an unlocked session doesn't outlive your presence. This is always on.",
            null, "screen-lock"), 5);

    private static string Count(int n, string noun) => $"{n} {noun}{(n == 1 ? "" : "s")}";

    private static string Join(IReadOnlyList<string> names) => names.Count switch
    {
        1 => $"'{names[0]}'",
        2 => $"'{names[0]}' and '{names[1]}'",
        _ => "'" + string.Join("', '", names.Take(names.Count - 1)) + $"' and '{names[^1]}'",
    };
}
