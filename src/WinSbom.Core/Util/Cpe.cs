using System.Text;
using System.Text.RegularExpressions;

namespace WinSbom.Core.Util;

/// <summary>Helpers for CPE 2.3 formatted strings and heuristic CPE generation.</summary>
public static class Cpe
{
    private static readonly string[] CompanySuffixes =
    {
        "corporation", "corp", "incorporated", "inc", "gmbh", "co", "kg", "ag", "se", "ltd", "limited", "llc", "plc",
        "sa", "sas", "bv", "nv", "srl", "spa", "oy", "ab", "as", "pty", "kk", "the", "company", "&", "und", "and",
        "automation", "software", "technologies", "technology", "systems", "group", "international",
    };

    private static readonly Regex ArchNoise = new(
        @"\((x64|x86|64-bit|32-bit|amd64|arm64)[^)]*\)|\b(x64|x86|64-bit|32-bit|amd64|arm64)\b",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex VersionNoise = new(@"\bv?\d+(\.\d+)+\b|\(build[^)]*\)|\bbuild\s+\d+(\.\d+)*", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    /// <summary>Normalises a publisher name into a likely NVD vendor token.</summary>
    public static string NormalizeVendor(string? publisher)
    {
        if (string.IsNullOrWhiteSpace(publisher)) return "";
        var words = Regex.Split(publisher.ToLowerInvariant(), @"[\s,./()]+")
            .Where(w => w.Length > 0 && !CompanySuffixes.Contains(w)).ToList();
        return words.Count == 0 ? "" : Escape(words[0]);
    }

    /// <summary>Normalises a product display name into a likely NVD product token.</summary>
    public static string NormalizeProduct(string name, string? vendorToken = null)
    {
        var s = ArchNoise.Replace(name, " ");
        s = VersionNoise.Replace(s, " ");
        s = Regex.Replace(s, @"[()\[\]™®©]", " ");
        s = Regex.Replace(s.Trim().ToLowerInvariant(), @"\s+", "_").Trim('_', '-', '.');
        if (!string.IsNullOrEmpty(vendorToken) && s.StartsWith(vendorToken + "_") && s.Length > vendorToken.Length + 1)
            s = s[(vendorToken.Length + 1)..];
        return Escape(s);
    }

    public static string Build(string part, string vendor, string product, string? version, string targetHw = "*")
    {
        var v = string.IsNullOrWhiteSpace(version) ? "*" : Escape(VersionComparer.Clean(version!).ToLowerInvariant());
        return $"cpe:2.3:{part}:{vendor}:{product}:{v}:*:*:*:*:*:{targetHw}:*";
    }

    /// <summary>Heuristic application CPE from publisher + display name. Returns null if not enough data.</summary>
    public static string? Guess(string? publisher, string name, string? version)
    {
        var vendor = NormalizeVendor(publisher);
        if (vendor.Length == 0 || string.IsNullOrWhiteSpace(version)) return null;
        var product = NormalizeProduct(name, vendor);
        if (product.Length == 0) return null;
        return Build("a", vendor, product, version);
    }

    /// <summary>Escapes characters per CPE 2.3 formatted string binding.</summary>
    public static string Escape(string s)
    {
        var sb = new StringBuilder(s.Length);
        foreach (var ch in s)
        {
            if (char.IsLetterOrDigit(ch) || ch == '_' || ch == '-' || ch == '.') sb.Append(ch);
            else if (ch == ' ') sb.Append('_');
            else sb.Append('\\').Append(ch);
        }
        return sb.ToString();
    }

    public static string Unescape(string s) => s.Contains('\\') ? Regex.Replace(s, @"\\(.)", "$1") : s;

    /// <summary>Splits a CPE 2.3 string into its 13 components (handles escaped colons).</summary>
    public static string[]? Parse(string? cpe)
    {
        if (string.IsNullOrEmpty(cpe) || !cpe.StartsWith("cpe:2.3:")) return null;
        var parts = new List<string>();
        var sb = new StringBuilder();
        for (var i = 0; i < cpe.Length; i++)
        {
            var ch = cpe[i];
            if (ch == '\\' && i + 1 < cpe.Length) { sb.Append(ch).Append(cpe[++i]); continue; }
            if (ch == ':') { parts.Add(sb.ToString()); sb.Clear(); continue; }
            sb.Append(ch);
        }
        parts.Add(sb.ToString());
        return parts.Count >= 13 ? parts.ToArray() : null;
    }

    /// <summary>Loose comparison key for product names: lowercase alphanumerics only.</summary>
    public static string LooseKey(string s) => Regex.Replace(Unescape(s).ToLowerInvariant(), "[^a-z0-9+]", "");
}
