using System;
using System.Collections.Generic;

namespace Echoes.Helpers;

/// <summary>
/// The two lists the launcher keeps for itself: the tools pinned to the top of the page, in the order they were pinned,
/// and the ones opened last, most recent first. Both are saved as the tools' tags joined with '|' (a tag holds spaces,
/// never that), and both are read back through <see cref="Read"/>, which drops anything the catalog doesn't know any
/// more (a tool that was renamed or removed) and anything saved twice.
/// </summary>
public static class LauncherPrefs
{
    /// <summary>How many tools the Recent row shows, and keeps.</summary>
    public const int RecentCap = 6;

    /// <summary>How many tools may be pinned: one row of chips on a narrow window.</summary>
    public const int PinCap = 8;

    /// <summary>The saved list, known tags only, in order, without repeats and at most <paramref name="cap"/> long.</summary>
    public static List<string> Read(string? saved, int cap, Func<string, bool> known)
    {
        var tags = new List<string>();
        if (string.IsNullOrEmpty(saved)) return tags;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (string tag in saved.Split('|', StringSplitOptions.RemoveEmptyEntries))
        {
            if (tags.Count >= cap) break;
            if (seen.Add(tag) && known(tag)) tags.Add(tag);
        }
        return tags;
    }

    /// <summary>The list as it is saved.</summary>
    public static string Write(IEnumerable<string> tags) => string.Join('|', tags);

    /// <summary>The recently used list with this tool at its front, the rest in order, capped (a tool already in the list
    /// moves up rather than appearing twice).</summary>
    public static List<string> Touch(IReadOnlyList<string> recent, string tag, int cap = RecentCap)
    {
        var next = new List<string>(Math.Min(recent.Count + 1, cap)) { tag };
        foreach (string other in recent)
        {
            if (next.Count >= cap) break;
            if (!string.Equals(other, tag, StringComparison.Ordinal)) next.Add(other);
        }
        return next;
    }

    /// <summary>The pinned list with this tool added at its end, or taken out when it was there. Adding to a full list
    /// does nothing (<paramref name="added"/> says whether anything changed).</summary>
    public static List<string> TogglePin(IReadOnlyList<string> pinned, string tag, out bool added, int cap = PinCap)
    {
        var next = new List<string>(pinned.Count + 1);
        bool had = false;
        foreach (string other in pinned)
        {
            if (string.Equals(other, tag, StringComparison.Ordinal)) { had = true; continue; }
            next.Add(other);
        }
        added = false;
        if (had) return next;
        if (next.Count >= cap) return new List<string>(pinned);   // full: leave it as it was
        next.Add(tag);
        added = true;
        return next;
    }
}
