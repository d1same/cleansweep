using System.Text.RegularExpressions;

namespace CleanSweep.Core.Safety;

/// <summary>
/// Normalizes app &amp; publisher names into safe, high-specificity match tokens
/// while rejecting generic words, OS/vendor names, and short tokens that could cause false positives.
/// </summary>
public static partial class TokenNormalizer
{
    private static readonly HashSet<string> GenericStopWords = new(StringComparer.OrdinalIgnoreCase)
    {
        "app", "apps", "application", "applications", "program", "programs", "software",
        "tool", "tools", "utility", "utilities", "helper", "service", "services", "client",
        "server", "agent", "host", "runtime", "framework", "sdk", "kit", "pack", "package",
        "driver", "drivers", "setup", "installer", "uninstall", "uninstaller", "update",
        "updater", "launcher", "manager", "studio", "editor", "viewer", "player", "reader",
        "desktop", "windows", "win", "win32", "win64", "x64", "x86", "amd64", "arm64",
        "pro", "plus", "lite", "free", "home", "edition", "enterprise", "community",
        "personal", "standard", "professional", "ultimate", "beta", "alpha", "preview",
        "dev", "canary", "nightly", "stable", "release", "version", "ver", "build",
        "inc", "llc", "ltd", "corp", "corporation", "company", "co", "gmbh", "sa", "sas",
        "bv", "plc", "technologies", "technology", "systems", "solutions", "labs", "lab",
        "interactive", "digital", "media", "games", "gaming", "group", "foundation",
        "project", "open", "source", "common", "shared", "files", "data", "cache", "temp",
        "tmp", "bin", "lib", "libs", "config", "settings", "logs", "log", "backup", "local",
        "roaming", "user", "users", "default", "public", "system", "core", "base", "main",
        "microsoft", "google", "apple", "adobe", "intel", "nvidia", "amd", "realtek",
        "oracle", "mozilla", "meta", "amazon", "valve", "steam", "epic", "jet", "jetbrains",
        "autodesk", "vmware", "citrix", "cisco", "dell", "hp", "lenovo", "asus", "acer",
        "logitech", "razer", "corsair", "steelseries", "samsung", "sony", "broadcom",
        "qualcomm", "mediatek", "synaptics", "displaylink", "elgato", "obs"
    };

    [GeneratedRegex(@"\s*\([^)]*\)\s*", RegexOptions.Compiled)]
    private static partial Regex ParentheticalRegex();

    // Matches dotted versions (e.g. 24.08, 3.12.4-rc1) or explicit v/ver-prefixed versions (v2, ver 4.1),
    // without stripping brand names that start with digits like "7-Zip" or "1Password".
    [GeneratedRegex(@"(?:\b(?:v(?:er(?:sion)?)?\.?\s*)\d+(?:\.\d+){0,3}(?:-[a-z0-9]+)?\b|\b\d+(?:\.\d+){1,3}(?:-[a-z0-9]+)?\b)", RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex VersionTokenRegex();

    [GeneratedRegex(@"\b(?:64-?bit|32-?bit|x64|x86|amd64|arm64)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex ArchTokenRegex();

    [GeneratedRegex(@"[^a-zA-Z0-9]+", RegexOptions.Compiled)]
    private static partial Regex NonAlphaNumRegex();

    [GeneratedRegex(@"\s+", RegexOptions.Compiled)]
    private static partial Regex MultiSpaceRegex();

    /// <summary>
    /// Strips version numbers, architecture tags, and parentheticals to get a clean base app name.
    /// Example: "7-Zip 24.08 (x64 edition)" -> "7-Zip"
    /// </summary>
    public static string StripVersionAndArch(string name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return string.Empty;
        }

        var cleaned = ParentheticalRegex().Replace(name, " ");
        cleaned = ArchTokenRegex().Replace(cleaned, " ");
        cleaned = VersionTokenRegex().Replace(cleaned, " ");
        cleaned = MultiSpaceRegex().Replace(cleaned, " ").Trim(' ', '-', '_', '.');
        return cleaned;
    }

    /// <summary>
    /// Normalizes a name into compact alphanumeric lowercase form for strict equality matching.
    /// Example: "Visual Studio Code" -> "visualstudiocode"
    /// </summary>
    public static string NormalizeCompact(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return string.Empty;
        }

        return NonAlphaNumRegex().Replace(value, string.Empty).ToLowerInvariant();
    }

    /// <summary>
    /// Extracts clean publisher folder/key names (e.g. "Acme Corp." -> "Acme").
    /// Returns empty if publisher is a generic or protected OS/multi-app mega-vendor alone.
    /// </summary>
    public static IReadOnlyList<string> GetPublisherCandidates(string publisher)
    {
        if (string.IsNullOrWhiteSpace(publisher))
        {
            return [];
        }

        var results = new List<string>();
        var raw = publisher.Trim().TrimEnd('.', ',');
        AddIfSpecific(results, raw);

        // Strip trailing corporate suffixes (Inc, LLC, Corp, Ltd, GmbH, etc.)
        var words = raw.Split([' ', ',', '.'], StringSplitOptions.RemoveEmptyEntries);
        var trimmedWords = words.Where(w => !IsCorporateSuffix(w)).ToArray();
        if (trimmedWords.Length > 0)
        {
            AddIfSpecific(results, string.Join(" ", trimmedWords));
            AddIfSpecific(results, string.Concat(trimmedWords));
        }

        return results;
    }

    /// <summary>
    /// Returns high-specificity normalized candidate names for matching an app's own folders or registry keys.
    /// Never emits generic single words or tokens shorter than 4 characters (unless exact multi-char brand like "7-Zip").
    /// </summary>
    public static IReadOnlyList<string> GetAppNameCandidates(string displayName, string publisher)
    {
        var results = new List<string>();
        if (string.IsNullOrWhiteSpace(displayName))
        {
            return results;
        }

        var stripped = StripVersionAndArch(displayName);
        AddAppCandidate(results, displayName.Trim());
        AddAppCandidate(results, stripped);

        // If display name starts with publisher (e.g., "Mozilla Firefox" with publisher "Mozilla Corporation"),
        // also include the product portion ("Firefox") if it is specific enough!
        if (!string.IsNullOrWhiteSpace(publisher) && !string.IsNullOrWhiteSpace(stripped))
        {
            var pubFirstWord = publisher.Split([' ', ',', '.'], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
            if (!string.IsNullOrWhiteSpace(pubFirstWord)
                && stripped.StartsWith(pubFirstWord + " ", StringComparison.OrdinalIgnoreCase))
            {
                var productOnly = stripped[(pubFirstWord.Length + 1)..].Trim();
                AddAppCandidate(results, productOnly);
            }
        }

        return results;
    }

    /// <summary>
    /// Extracts product-name tokens specifically for cross-app collision protection under a known publisher
    /// (intentionally retains common product words like "Studio", "Reader", "Editor", "Player").
    /// </summary>
    public static IReadOnlyList<string> GetCollisionTokens(string displayName, string publisher)
    {
        var results = new List<string>();
        if (string.IsNullOrWhiteSpace(displayName))
        {
            return results;
        }

        void AddRaw(string value)
        {
            var compact = NormalizeCompact(value);
            if (compact.Length >= 3 && !results.Contains(compact, StringComparer.OrdinalIgnoreCase))
            {
                results.Add(compact);
            }
        }

        var stripped = StripVersionAndArch(displayName);
        AddRaw(displayName);
        AddRaw(stripped);

        if (!string.IsNullOrWhiteSpace(publisher) && !string.IsNullOrWhiteSpace(stripped))
        {
            var pubFirstWord = publisher.Split([' ', ',', '.'], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
            if (!string.IsNullOrWhiteSpace(pubFirstWord)
                && stripped.StartsWith(pubFirstWord + " ", StringComparison.OrdinalIgnoreCase))
            {
                AddRaw(stripped[(pubFirstWord.Length + 1)..].Trim());
            }
        }

        return results;
    }

    public static bool IsSpecificEnoughForStandaloneMatch(string candidate)
    {
        if (string.IsNullOrWhiteSpace(candidate))
        {
            return false;
        }

        var compact = NormalizeCompact(candidate);
        if (compact.Length < 4)
        {
            return false;
        }

        if (GenericStopWords.Contains(candidate.Trim()) || GenericStopWords.Contains(compact))
        {
            return false;
        }

        // Reject if ALL words in the candidate are generic stop words (e.g. "App Helper", "Windows Tool")
        var words = candidate.Split([' ', '-', '_', '.'], StringSplitOptions.RemoveEmptyEntries);
        if (words.Length == 0 || words.All(w => GenericStopWords.Contains(w)))
        {
            return false;
        }

        return true;
    }

    private static void AddAppCandidate(List<string> list, string raw)
    {
        if (!IsSpecificEnoughForStandaloneMatch(raw))
        {
            return;
        }

        var compact = NormalizeCompact(raw);
        if (!list.Contains(compact, StringComparer.OrdinalIgnoreCase))
        {
            list.Add(compact);
        }
    }

    private static void AddIfSpecific(List<string> list, string raw)
    {
        var cleaned = raw.Trim();
        if (cleaned.Length < 3)
        {
            return;
        }

        if (!list.Contains(cleaned, StringComparer.OrdinalIgnoreCase))
        {
            list.Add(cleaned);
        }
    }

    private static bool IsCorporateSuffix(string word) =>
        word.Equals("inc", StringComparison.OrdinalIgnoreCase)
        || word.Equals("llc", StringComparison.OrdinalIgnoreCase)
        || word.Equals("ltd", StringComparison.OrdinalIgnoreCase)
        || word.Equals("corp", StringComparison.OrdinalIgnoreCase)
        || word.Equals("corporation", StringComparison.OrdinalIgnoreCase)
        || word.Equals("company", StringComparison.OrdinalIgnoreCase)
        || word.Equals("co", StringComparison.OrdinalIgnoreCase)
        || word.Equals("gmbh", StringComparison.OrdinalIgnoreCase)
        || word.Equals("plc", StringComparison.OrdinalIgnoreCase)
        || word.Equals("sa", StringComparison.OrdinalIgnoreCase)
        || word.Equals("sas", StringComparison.OrdinalIgnoreCase)
        || word.Equals("bv", StringComparison.OrdinalIgnoreCase)
        || word.Equals("ab", StringComparison.OrdinalIgnoreCase)
        || word.Equals("ag", StringComparison.OrdinalIgnoreCase)
        || word.Equals("oy", StringComparison.OrdinalIgnoreCase);
}
