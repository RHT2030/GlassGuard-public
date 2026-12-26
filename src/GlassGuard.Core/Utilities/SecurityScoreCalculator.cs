using GlassGuard.Core.Models;

namespace GlassGuard.Core.Utilities;

public static class SecurityScoreCalculator
{
    public static (int Score, string Label) Compute(
        FirewallMode mode,
        int unsignedActiveApps,
        int unreadHighAlerts,
        int unreadMediumAlerts,
        bool isElevated)
    {
        int score = 96;
        if (mode == FirewallMode.LockdownAll)
            score = 100;
        else if (mode == FirewallMode.AskToConnect)
            score += 2;

        score -= Math.Min(25, unsignedActiveApps * 6);
        score -= Math.Min(30, unreadHighAlerts * 12);
        score -= Math.Min(15, unreadMediumAlerts * 5);

        if (!isElevated && mode != FirewallMode.LockdownAll)
            score -= 3;

        score = Math.Clamp(score, 15, 100);
        string label = mode == FirewallMode.LockdownAll
            ? "Lockdown"
            : score >= 85
                ? "Protected"
                : score >= 65
                    ? "Review"
                    : "Attention";

        return (score, label);
    }
}
