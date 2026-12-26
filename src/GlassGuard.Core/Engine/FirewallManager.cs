using System.Net;
using System.Runtime.InteropServices;
using GlassGuard.Core.Models;
using GlassGuard.Core.Native;
using GlassGuard.Core.Storage;
using GlassGuard.Core.Utilities;

namespace GlassGuard.Core.Engine;

public sealed class FirewallManager
{
    private const string RulePrefix = "GlassGuard Block - ";
    private const string PortRulePrefix = "GlassGuard Port - ";
    private const string RuleGrouping = "GlassGuard Firewall";
    private const string LockdownOutboundRuleName = "GlassGuard Lockdown - Outbound";
    private const string LockdownInboundRuleName = "GlassGuard Lockdown - Inbound";
    private const int NetFwRuleDirIn = 1;
    private const int NetFwRuleDirOut = 2;
    private const int NetFwActionBlock = 0;
    private const int NetFwActionAllow = 1;
    private const int NetFwProtocolTcp = 6;
    private const int NetFwProtocolUdp = 17;
    private const int NetFwProtocolAny = 256;
    private const int NetFwProfileAll = 0x7FFFFFFF;

    private readonly SqliteHistoryStore _store;
    private readonly object _sync = new();
    private FirewallMode _mode;
    private string _activeProfile;

    private string? _cachedRulesProfile;
    private List<FirewallRuleRecord>? _cachedRules;
    private HashSet<string>? _cachedBlockedKeys;
    private List<CustomPortRuleRecord>? _cachedPortRules;
    private long _rulesVersion;

    public long RulesVersion => Interlocked.Read(ref _rulesVersion);

    public FirewallManager(SqliteHistoryStore store)
    {
        _store = store;
        var settings = store.GetSettings();
        _mode = settings.FirewallMode;
        _activeProfile = string.IsNullOrWhiteSpace(settings.ActiveFirewallProfile) ? "Default" : settings.ActiveFirewallProfile;
    }

    public FirewallMode CurrentMode
    {
        get { lock (_sync) return _mode; }
    }

    public string ActiveProfile
    {
        get { lock (_sync) return _activeProfile; }
    }

    public bool IsAppBlocked(string appKey)
    {
        lock (_sync)
        {
            EnsureRuleCacheLocked();
            return _cachedBlockedKeys!.Contains(appKey);
        }
    }

    public IReadOnlyList<FirewallRuleRecord> GetRules()
    {
        lock (_sync)
        {
            EnsureRuleCacheLocked();
            return _cachedRules!.ToList();
        }
    }

    public IReadOnlyList<CustomPortRuleRecord> GetCustomPortRules()
    {
        lock (_sync)
        {
            EnsureRuleCacheLocked();
            return _cachedPortRules!.ToList();
        }
    }

    public void ReloadFromStore()
    {
        var settings = _store.GetSettings();
        lock (_sync)
        {
            _mode = settings.FirewallMode;
            _activeProfile = string.IsNullOrWhiteSpace(settings.ActiveFirewallProfile) ? "Default" : settings.ActiveFirewallProfile;
            InvalidateRuleCacheLocked();
        }
    }

    private void InvalidateRuleCacheLocked()
    {
        _cachedRulesProfile = null;
        _cachedRules = null;
        _cachedBlockedKeys = null;
        _cachedPortRules = null;
        Interlocked.Increment(ref _rulesVersion);
    }

    private void EnsureRuleCacheLocked()
    {
        if (_cachedRules is not null &&
            _cachedPortRules is not null &&
            _cachedBlockedKeys is not null &&
            string.Equals(_cachedRulesProfile, _activeProfile, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        string prof = _activeProfile;
        var rules = _store.GetFirewallRules(prof);
        var portRules = _store.GetCustomPortRules(prof);
        _cachedRulesProfile = prof;
        _cachedRules = rules;
        _cachedPortRules = portRules;
        _cachedBlockedKeys = new HashSet<string>(
            rules.Where(r => r.IsBlocked).Select(r => r.AppKey),
            StringComparer.OrdinalIgnoreCase);
    }

    public FirewallActionResult SwitchProfile(string profileName)
    {
        if (!IsValidProfileName(profileName))
            return new FirewallActionResult(false, false, "Profile name contains invalid characters or is empty.");

        string oldProfile;
        lock (_sync)
        {
            oldProfile = _activeProfile;
            if (string.Equals(oldProfile, profileName, StringComparison.OrdinalIgnoreCase))
                return new FirewallActionResult(true, false, $"Already on {profileName} profile.");
        }

        if (!ElevationHelper.IsElevated())
        {
            return new FirewallActionResult(
                false,
                true,
                "Administrator privileges (or GlassGuardService) are required to switch Windows Firewall profiles.");
        }

        var oldRules = _store.GetFirewallRules(oldProfile);
        var oldPortRules = _store.GetCustomPortRules(oldProfile);
        WithFirewallPolicy(policy =>
        {
            foreach (var r in oldRules)
            {
                string safeId = SanitizeRuleId(r.AppKey);
                RemoveOsRule(policy, $"{RulePrefix}{r.DisplayName} [{oldProfile}:{safeId}] (Out)");
                RemoveOsRule(policy, $"{RulePrefix}{r.DisplayName} [{oldProfile}:{safeId}] (In)");
                RemoveOsRule(policy, $"{RulePrefix}{r.DisplayName} [{safeId}] (Out)");
                RemoveOsRule(policy, $"{RulePrefix}{r.DisplayName} [{safeId}] (In)");
            }
            foreach (var pr in oldPortRules)
                RemoveCustomPortOsRules(policy, pr.Id, oldProfile);
        });

        lock (_sync)
        {
            _activeProfile = profileName;
            InvalidateRuleCacheLocked();
        }
        var current = _store.GetSettings();
        _store.SaveSettings(current with { ActiveFirewallProfile = profileName });
        ReconcilePersistedRulesIfElevated();

        _store.AddAlert(
            AlertSeverity.Low,
            AlertKind.FirewallAction,
            $"Switched firewall profile to {profileName}",
            RuleGrouping,
            $"Active firewall profile changed from {oldProfile} to {profileName}.");

        return new FirewallActionResult(true, false, $"Switched to {profileName} firewall profile.");
    }

    public FirewallActionResult SetFirewallMode(FirewallMode mode)
    {
        if (mode == FirewallMode.LockdownAll && !ElevationHelper.IsElevated())
        {
            return new FirewallActionResult(
                false,
                true,
                "Administrator privileges are required to engage OS-wide Lockdown mode.");
        }

        if (mode != FirewallMode.LockdownAll && CurrentMode == FirewallMode.LockdownAll && !ElevationHelper.IsElevated())
        {
            return new FirewallActionResult(
                false,
                true,
                "Administrator privileges are required to lift OS-wide Lockdown rules.");
        }

        if (ElevationHelper.IsElevated())
        {
            WithFirewallPolicy(policy =>
            {
                if (mode == FirewallMode.LockdownAll)
                {
                    ApplyOsBlockRule(policy, LockdownOutboundRuleName, null, NetFwRuleDirOut, "GlassGuard Emergency Lockdown (Outbound)");
                    ApplyOsBlockRule(policy, LockdownInboundRuleName, null, NetFwRuleDirIn, "GlassGuard Emergency Lockdown (Inbound)");
                }
                else
                {
                    RemoveOsRule(policy, LockdownOutboundRuleName);
                    RemoveOsRule(policy, LockdownInboundRuleName);
                }
            });
        }

        lock (_sync) _mode = mode;
        var current = _store.GetSettings();
        _store.SaveSettings(current with { FirewallMode = mode });
        _store.AddAlert(
            mode == FirewallMode.LockdownAll ? AlertSeverity.High : AlertSeverity.Low,
            AlertKind.FirewallAction,
            $"Firewall mode changed to {mode}",
            RuleGrouping,
            mode == FirewallMode.LockdownAll
                ? "All non-loopback network traffic is blocked by Windows Defender Firewall."
                : $"Firewall is operating in {mode} mode.");

        return new FirewallActionResult(true, false, $"Firewall mode set to {mode}.");
    }

    public FirewallActionResult SetAppBlocked(string appKey, string displayName, string executablePath, bool blocked)
    {
        if (!IsValidLocalExecutablePath(executablePath) || !File.Exists(executablePath))
        {
            return new FirewallActionResult(false, false, $"Local executable path is unavailable for {displayName}.");
        }

        string fullPath = Path.GetFullPath(executablePath);
        string safeName = SanitizeRuleDisplayName(displayName, Path.GetFileNameWithoutExtension(fullPath));

        if (!ElevationHelper.IsElevated())
        {
            return new FirewallActionResult(
                false,
                true,
                "Administrator privileges are required to create or remove Windows Defender Firewall rules. Click 'Elevate' in the top bar.");
        }

        string profile = ActiveProfile;
        string safeId = SanitizeRuleId(appKey);
        string outName = $"{RulePrefix}{safeName} [{profile}:{safeId}] (Out)";
        string inName = $"{RulePrefix}{safeName} [{profile}:{safeId}] (In)";
        string? storedName = _store.GetFirewallRules(profile)
            .FirstOrDefault(r => string.Equals(r.AppKey, appKey, StringComparison.OrdinalIgnoreCase))
            ?.DisplayName;

        try
        {
            WithFirewallPolicy(policy =>
            {
                if (blocked)
                {
                    if (!string.IsNullOrWhiteSpace(storedName) && !string.Equals(storedName, safeName, StringComparison.Ordinal))
                    {
                        RemoveOsRule(policy, $"{RulePrefix}{storedName} [{profile}:{safeId}] (Out)");
                        RemoveOsRule(policy, $"{RulePrefix}{storedName} [{profile}:{safeId}] (In)");
                    }
                    ApplyOsBlockRule(policy, outName, fullPath, NetFwRuleDirOut, $"Blocked outbound traffic for {safeName}");
                    ApplyOsBlockRule(policy, inName, fullPath, NetFwRuleDirIn, $"Blocked inbound traffic for {safeName}");
                }
                else
                {
                    RemoveOsRule(policy, outName);
                    RemoveOsRule(policy, inName);
                    if (!string.IsNullOrWhiteSpace(displayName) && !string.Equals(displayName, safeName, StringComparison.Ordinal))
                    {
                        RemoveOsRule(policy, $"{RulePrefix}{displayName} [{profile}:{safeId}] (Out)");
                        RemoveOsRule(policy, $"{RulePrefix}{displayName} [{profile}:{safeId}] (In)");
                    }
                    if (!string.IsNullOrWhiteSpace(storedName))
                    {
                        RemoveOsRule(policy, $"{RulePrefix}{storedName} [{profile}:{safeId}] (Out)");
                        RemoveOsRule(policy, $"{RulePrefix}{storedName} [{profile}:{safeId}] (In)");
                    }
                }
            });

            _store.UpsertFirewallRule(new FirewallRuleRecord
            {
                AppKey = appKey,
                ProfileName = profile,
                DisplayName = safeName,
                ExecutablePath = fullPath,
                IsBlocked = blocked,
                IsActiveInWindowsFirewall = blocked,
                UpdatedAtUtc = DateTimeOffset.UtcNow,
                Notes = blocked ? $"Enforced ({profile})" : "Allowed"
            });

            lock (_sync)
                InvalidateRuleCacheLocked();

            _store.AddAlert(
                AlertSeverity.Low,
                AlertKind.FirewallAction,
                blocked ? $"Blocked {safeName}" : $"Allowed {safeName}",
                safeName,
                $"{(blocked ? "Added" : "Removed")} Windows Firewall rule in {profile} profile for {fullPath}",
                appKey,
                fullPath);

            return new FirewallActionResult(true, false, blocked ? $"{safeName} blocked ({profile})." : $"{safeName} allowed ({profile}).");
        }
        catch (UnauthorizedAccessException)
        {
            return new FirewallActionResult(false, true, "Windows Defender Firewall rejected access without elevation.");
        }
        catch (Exception ex)
        {
            AppLogger.LogError("FirewallManager.SetAppBlocked", ex);
            return new FirewallActionResult(false, false, $"Firewall update failed: {ex.Message}");
        }
    }

    public FirewallActionResult AddCustomPortRule(string name, string remoteIp, string remotePort, string protocol, bool isBlocked)
    {
        if (!IsValidIpSpec(remoteIp))
            return new FirewallActionResult(false, false, "Invalid IP/CIDR filter. Use 'Any', an IP address, IP/prefix, or IP-IP range.");
        if (!IsValidPortSpec(remotePort))
            return new FirewallActionResult(false, false, "Invalid port filter. Use 'Any' or comma-separated ports/ranges (1-65535).");
        if (!IsValidProtocol(protocol))
            return new FirewallActionResult(false, false, "Invalid protocol. Use TCP, UDP, or ANY.");

        if (!ElevationHelper.IsElevated())
            return new FirewallActionResult(false, true, "Administrator privileges are required to create custom Windows Firewall port/IP rules.");

        string profile = ActiveProfile;
        string safeName = SanitizeRuleDisplayName(name, "Custom Rule");
        var saved = _store.AddCustomPortRule(profile, safeName, remoteIp, remotePort, protocol, isBlocked);
        try
        {
            WithFirewallPolicy(policy => ApplyCustomPortOsRule(policy, saved));
            lock (_sync)
                InvalidateRuleCacheLocked();
            _store.AddAlert(AlertSeverity.Low, AlertKind.FirewallAction, $"Added custom rule: {saved.Name}", "Custom Rule", $"{saved.Protocol} {saved.RemoteIp}:{saved.RemotePort} ({profile})");
            return new FirewallActionResult(true, false, $"Added custom rule '{saved.Name}'.");
        }
        catch (Exception ex)
        {
            AppLogger.LogError("FirewallManager.AddCustomPortRule", ex);
            try { WithFirewallPolicy(policy => RemoveCustomPortOsRules(policy, saved.Id, profile)); } catch { }
            _store.DeleteCustomPortRule(saved.Id);
            lock (_sync)
                InvalidateRuleCacheLocked();
            return new FirewallActionResult(false, false, $"Custom rule failed: {ex.Message}");
        }
    }

    public FirewallActionResult RemoveCustomPortRule(long id)
    {
        if (!ElevationHelper.IsElevated())
            return new FirewallActionResult(false, true, "Administrator privileges are required to remove custom Windows Firewall rules.");

        string prof = ActiveProfile;
        WithFirewallPolicy(policy => RemoveCustomPortOsRules(policy, id, prof));
        _store.DeleteCustomPortRule(id);
        lock (_sync)
            InvalidateRuleCacheLocked();
        return new FirewallActionResult(true, false, "Custom port/IP rule removed.");
    }

    public FirewallActionResult RemoveRule(string appKey, string displayName)
    {
        if (!ElevationHelper.IsElevated())
            return new FirewallActionResult(false, true, "Administrator privileges are required to remove Windows Defender Firewall rules.");

        string profile = ActiveProfile;
        string safeId = SanitizeRuleId(appKey);
        string safeName = SanitizeRuleDisplayName(displayName, "Application");
        string? storedName = _store.GetFirewallRules(profile)
            .FirstOrDefault(r => string.Equals(r.AppKey, appKey, StringComparison.OrdinalIgnoreCase))
            ?.DisplayName;

        WithFirewallPolicy(policy =>
        {
            RemoveOsRule(policy, $"{RulePrefix}{safeName} [{profile}:{safeId}] (Out)");
            RemoveOsRule(policy, $"{RulePrefix}{safeName} [{profile}:{safeId}] (In)");
            if (!string.IsNullOrWhiteSpace(displayName) && !string.Equals(displayName, safeName, StringComparison.Ordinal))
            {
                RemoveOsRule(policy, $"{RulePrefix}{displayName} [{profile}:{safeId}] (Out)");
                RemoveOsRule(policy, $"{RulePrefix}{displayName} [{profile}:{safeId}] (In)");
            }
            if (!string.IsNullOrWhiteSpace(storedName))
            {
                RemoveOsRule(policy, $"{RulePrefix}{storedName} [{profile}:{safeId}] (Out)");
                RemoveOsRule(policy, $"{RulePrefix}{storedName} [{profile}:{safeId}] (In)");
                RemoveOsRule(policy, $"{RulePrefix}{storedName} [{safeId}] (Out)");
                RemoveOsRule(policy, $"{RulePrefix}{storedName} [{safeId}] (In)");
            }
            RemoveOsRule(policy, $"{RulePrefix}{safeName} [{safeId}] (Out)");
            RemoveOsRule(policy, $"{RulePrefix}{safeName} [{safeId}] (In)");
        });
        _store.DeleteFirewallRule(appKey, profile);
        lock (_sync)
            InvalidateRuleCacheLocked();
        return new FirewallActionResult(true, false, $"Removed rule for {safeName}.");
    }

    public void ReconcilePersistedRulesIfElevated()
    {
        if (!ElevationHelper.IsElevated())
            return;

        string profile = ActiveProfile;
        var appRules = _store.GetFirewallRules(profile);
        var portRules = _store.GetCustomPortRules(profile);
        bool lockdown = CurrentMode == FirewallMode.LockdownAll;

        WithFirewallPolicy(policy =>
        {
            if (lockdown)
            {
                ApplyOsBlockRule(policy, LockdownOutboundRuleName, null, NetFwRuleDirOut, "GlassGuard Emergency Lockdown (Outbound)");
                ApplyOsBlockRule(policy, LockdownInboundRuleName, null, NetFwRuleDirIn, "GlassGuard Emergency Lockdown (Inbound)");
            }
            else
            {
                RemoveOsRule(policy, LockdownOutboundRuleName);
                RemoveOsRule(policy, LockdownInboundRuleName);
            }

            foreach (var rule in appRules)
            {
                if (rule.IsBlocked && IsValidLocalExecutablePath(rule.ExecutablePath) && File.Exists(rule.ExecutablePath))
                {
                    string safeId = SanitizeRuleId(rule.AppKey);
                    ApplyOsBlockRule(policy, $"{RulePrefix}{rule.DisplayName} [{profile}:{safeId}] (Out)", rule.ExecutablePath, NetFwRuleDirOut, $"Blocked outbound traffic for {rule.DisplayName}");
                    ApplyOsBlockRule(policy, $"{RulePrefix}{rule.DisplayName} [{profile}:{safeId}] (In)", rule.ExecutablePath, NetFwRuleDirIn, $"Blocked inbound traffic for {rule.DisplayName}");
                }
            }

            foreach (var pr in portRules)
            {
                try { ApplyCustomPortOsRule(policy, pr); }
                catch (Exception ex) { AppLogger.LogError("FirewallManager.ReconcileCustomPort", ex); }
            }
        });
    }

    public static void RemoveAllGlassGuardOsRules()
    {
        if (!ElevationHelper.IsElevated()) return;
        try
        {
            WithFirewallPolicy(policy =>
            {
                var names = new List<string>();
                foreach (dynamic rule in policy.Rules)
                {
                    try
                    {
                        if (string.Equals((string?)rule.Grouping, RuleGrouping, StringComparison.Ordinal))
                            names.Add((string)rule.Name);
                    }
                    catch { }
                    finally
                    {
                        try { Marshal.FinalReleaseComObject(rule); } catch { }
                    }
                }
                foreach (string name in names)
                {
                    try { policy.Rules.Remove(name); } catch { }
                }
            });
        }
        catch (Exception ex)
        {
            AppLogger.LogError("FirewallManager.RemoveAllGlassGuardOsRules", ex);
        }
    }

    public static bool IsValidLocalExecutablePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        string trimmed = path.Trim();
        if (string.Equals(trimmed, "System", StringComparison.OrdinalIgnoreCase)) return false;
        if (trimmed.StartsWith(@"\\", StringComparison.Ordinal)) return false;
        if (!Path.IsPathFullyQualified(trimmed)) return false;
        return !trimmed.Contains('\0');
    }

    public static bool IsValidProfileName(string? profile)
    {
        if (string.IsNullOrWhiteSpace(profile)) return false;
        string trimmed = profile.Trim();
        if (trimmed.Length > 32) return false;
        foreach (char c in trimmed)
        {
            if (!(char.IsLetterOrDigit(c) || c is ' ' or '-' or '_'))
                return false;
        }
        return true;
    }

    public static bool IsValidProtocol(string? protocol)
    {
        if (string.IsNullOrWhiteSpace(protocol)) return true;
        return protocol.Trim().ToUpperInvariant() is "ANY" or "TCP" or "UDP";
    }

    public static bool IsValidIpSpec(string? spec)
    {
        if (string.IsNullOrWhiteSpace(spec)) return true;
        string s = spec.Trim();
        if (string.Equals(s, "Any", StringComparison.OrdinalIgnoreCase)) return true;

        foreach (string token in s.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (token.Contains('/'))
            {
                string[] parts = token.Split('/');
                if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out var ip) || !int.TryParse(parts[1], out int prefix))
                    return false;
                int max = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128;
                if (prefix < 0 || prefix > max) return false;
            }
            else if (token.Contains('-'))
            {
                string[] parts = token.Split('-');
                if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out _) || !IPAddress.TryParse(parts[1], out _))
                    return false;
            }
            else if (!IPAddress.TryParse(token, out _))
            {
                return false;
            }
        }
        return true;
    }

    public static bool IsValidPortSpec(string? spec)
    {
        if (string.IsNullOrWhiteSpace(spec)) return true;
        string s = spec.Trim();
        if (string.Equals(s, "Any", StringComparison.OrdinalIgnoreCase)) return true;

        foreach (string token in s.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (token.Contains('-'))
            {
                string[] parts = token.Split('-');
                if (parts.Length != 2 ||
                    !int.TryParse(parts[0], out int a) ||
                    !int.TryParse(parts[1], out int b) ||
                    a < 1 || b > 65535 || a > b)
                    return false;
            }
            else if (!int.TryParse(token, out int p) || p < 1 || p > 65535)
            {
                return false;
            }
        }
        return true;
    }

    private static void WithFirewallPolicy(Action<dynamic> action)
    {
        Type? policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
        if (policyType is null)
            throw new InvalidOperationException("Windows Firewall COM API (HNetCfg.FwPolicy2) is unavailable.");

        dynamic policy = Activator.CreateInstance(policyType)!;
        try
        {
            action(policy);
        }
        finally
        {
            Marshal.FinalReleaseComObject(policy);
        }
    }

    private static void RemoveCustomPortOsRules(dynamic policy, long id, string profile)
    {
        RemoveOsRule(policy, $"{PortRulePrefix}{id} ({profile}) (Out)");
        RemoveOsRule(policy, $"{PortRulePrefix}{id} ({profile}) (In)");
        RemoveOsRule(policy, $"{PortRulePrefix}{id} ({profile})");
        RemoveOsRule(policy, $"{PortRulePrefix}{id} ({profile}) (TCP Out)");
        RemoveOsRule(policy, $"{PortRulePrefix}{id} ({profile}) (TCP In)");
        RemoveOsRule(policy, $"{PortRulePrefix}{id} ({profile}) (UDP Out)");
        RemoveOsRule(policy, $"{PortRulePrefix}{id} ({profile}) (UDP In)");
    }

    private static void ApplyCustomPortOsRule(dynamic policy, CustomPortRuleRecord pr)
    {
        RemoveCustomPortOsRules(policy, pr.Id, pr.ProfileName);
        if (string.Equals(pr.Protocol, "ANY", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(pr.RemotePort, "Any", StringComparison.OrdinalIgnoreCase))
        {
            var tcpRule = pr with { Protocol = "TCP" };
            var udpRule = pr with { Protocol = "UDP" };
            ApplySinglePortOsRule(policy, tcpRule, $"{PortRulePrefix}{pr.Id} ({pr.ProfileName}) (TCP Out)", NetFwRuleDirOut);
            ApplySinglePortOsRule(policy, tcpRule, $"{PortRulePrefix}{pr.Id} ({pr.ProfileName}) (TCP In)", NetFwRuleDirIn);
            ApplySinglePortOsRule(policy, udpRule, $"{PortRulePrefix}{pr.Id} ({pr.ProfileName}) (UDP Out)", NetFwRuleDirOut);
            ApplySinglePortOsRule(policy, udpRule, $"{PortRulePrefix}{pr.Id} ({pr.ProfileName}) (UDP In)", NetFwRuleDirIn);
            return;
        }
        ApplySinglePortOsRule(policy, pr, $"{PortRulePrefix}{pr.Id} ({pr.ProfileName}) (Out)", NetFwRuleDirOut);
        ApplySinglePortOsRule(policy, pr, $"{PortRulePrefix}{pr.Id} ({pr.ProfileName}) (In)", NetFwRuleDirIn);
    }

    private static void ApplySinglePortOsRule(dynamic policy, CustomPortRuleRecord pr, string ruleName, int direction)
    {
        Type? ruleType = Type.GetTypeFromProgID("HNetCfg.FWRule");
        if (ruleType is null)
            throw new InvalidOperationException("Windows Firewall COM API is unavailable.");

        dynamic rule = Activator.CreateInstance(ruleType)!;
        try
        {
            rule.Name = ruleName;
            rule.Description = $"GlassGuard custom rule: {pr.Name}";
            rule.Grouping = RuleGrouping;
            rule.Protocol = pr.Protocol.ToUpperInvariant() switch
            {
                "TCP" => NetFwProtocolTcp,
                "UDP" => NetFwProtocolUdp,
                _ => NetFwProtocolAny
            };
            if (!string.Equals(pr.RemoteIp, "Any", StringComparison.OrdinalIgnoreCase))
                rule.RemoteAddresses = pr.RemoteIp;
            if (!string.Equals(pr.RemotePort, "Any", StringComparison.OrdinalIgnoreCase) && rule.Protocol != NetFwProtocolAny)
                rule.RemotePorts = pr.RemotePort;

            rule.Direction = direction;
            rule.Action = pr.IsBlocked ? NetFwActionBlock : NetFwActionAllow;
            rule.Profiles = NetFwProfileAll;
            rule.Enabled = true;

            policy.Rules.Add(rule);
        }
        finally
        {
            Marshal.FinalReleaseComObject(rule);
        }
    }

    private static void ApplyOsBlockRule(dynamic policy, string ruleName, string? executablePath, int direction, string description)
    {
        RemoveOsRule(policy, ruleName);

        Type? ruleType = Type.GetTypeFromProgID("HNetCfg.FWRule");
        if (ruleType is null)
            throw new InvalidOperationException("Windows Firewall COM API (HNetCfg.FWRule) is unavailable.");

        dynamic rule = Activator.CreateInstance(ruleType)!;
        try
        {
            rule.Name = ruleName;
            rule.Description = description;
            rule.Grouping = RuleGrouping;
            if (!string.IsNullOrWhiteSpace(executablePath))
                rule.ApplicationName = executablePath;
            rule.Protocol = NetFwProtocolAny;
            rule.Direction = direction;
            rule.Action = NetFwActionBlock;
            rule.Profiles = NetFwProfileAll;
            rule.Enabled = true;

            policy.Rules.Add(rule);
        }
        finally
        {
            Marshal.FinalReleaseComObject(rule);
        }
    }

    private static void RemoveOsRule(dynamic policy, string ruleName)
    {
        try
        {
            policy.Rules.Remove(ruleName);
        }
        catch (FileNotFoundException) { }
        catch (COMException) { }
    }

    private static string SanitizeRuleId(string appKey)
    {
        Span<char> buf = stackalloc char[Math.Min(12, appKey.Length)];
        int idx = 0;
        foreach (char c in appKey)
        {
            if (idx >= buf.Length) break;
            buf[idx++] = char.IsLetterOrDigit(c) ? c : '_';
        }
        return idx > 0 ? new string(buf[..idx]) : "app";
    }

    public static string SanitizeRuleDisplayName(string? name, string fallback = "Application")
    {
        if (string.IsNullOrWhiteSpace(name))
            return fallback;

        Span<char> buf = stackalloc char[64];
        int idx = 0;
        bool lastSpace = true;
        foreach (char c in name)
        {
            if (idx >= buf.Length) break;
            if (char.IsControl(c) || c == '\r' || c == '\n' || c == '[' || c == ']')
            {
                if (!lastSpace && idx < buf.Length)
                {
                    buf[idx++] = ' ';
                    lastSpace = true;
                }
                continue;
            }
            if (char.IsWhiteSpace(c))
            {
                if (!lastSpace)
                {
                    buf[idx++] = ' ';
                    lastSpace = true;
                }
                continue;
            }
            buf[idx++] = c;
            lastSpace = false;
        }
        while (idx > 0 && buf[idx - 1] == ' ')
            idx--;
        return idx > 0 ? new string(buf[..idx]) : fallback;
    }
}
