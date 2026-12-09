using System.Text.RegularExpressions;

namespace WinSbom.Core.Util;

/// <summary>
/// Tolerant version comparison for Windows file versions, semver, PEP 440-ish and Maven-ish strings.
/// Numeric segments compare numerically, text segments ordinally; a pre-release suffix sorts before the release.
/// Missing trailing numeric segments are treated as 0 (so 1.2 == 1.2.0).
/// </summary>
public sealed class VersionComparer : IComparer<string?>
{
    public static readonly VersionComparer Instance = new();
    private static readonly Regex Tokenizer = new(@"\d+|[A-Za-z]+", RegexOptions.Compiled);
    private static readonly string[] PreReleaseTags = { "alpha", "a", "beta", "b", "rc", "cr", "pre", "preview", "dev", "snapshot", "m", "milestone" };

    public int Compare(string? x, string? y)
    {
        if (ReferenceEquals(x, y)) return 0;
        if (x is null) return -1;
        if (y is null) return 1;
        var (xm, xp) = Split(Clean(x));
        var (ym, yp) = Split(Clean(y));
        var c = CompareTokens(Tokenize(xm), Tokenize(ym));
        if (c != 0) return c;
        // same main part: release > pre-release
        if (xp == null && yp == null) return 0;
        if (xp == null) return 1;
        if (yp == null) return -1;
        return CompareTokens(Tokenize(xp), Tokenize(yp));
    }

    public static string Clean(string v)
    {
        v = v.Trim();
        if (v.StartsWith('v') || v.StartsWith('V')) v = v[1..];
        // "10.0.19041.1 (WinBuild.160101.0800)" -> "10.0.19041.1"
        var sp = v.IndexOf(' ');
        if (sp > 0 && char.IsDigit(v[0])) v = v[..sp];
        v = v.Replace(',', '.');
        var plus = v.IndexOf('+'); // build metadata is ignored
        if (plus > 0) v = v[..plus];
        return v;
    }

    private static (string main, string? pre) Split(string v)
    {
        var dash = v.IndexOf('-');
        if (dash > 0) return (v[..dash], v[(dash + 1)..]);
        // OpenSSL-style patch letters (1.1.1k) are releases, not pre-releases
        if (Regex.IsMatch(v, @"^\d+(\.\d+)*[a-zA-Z]$")) return (v, null);
        // PEP 440 / maven style: 1.2.3rc1, 1.2.3.beta1
        var m = Regex.Match(v, @"^([\d.]+)[._]?(" + string.Join('|', PreReleaseTags) + @")(.*)$", RegexOptions.IgnoreCase);
        if (m.Success) return (m.Groups[1].Value.TrimEnd('.'), m.Groups[2].Value + m.Groups[3].Value);
        return (v, null);
    }

    private static List<string> Tokenize(string s) => Tokenizer.Matches(s).Select(m => m.Value).ToList();

    private static int CompareTokens(List<string> a, List<string> b)
    {
        var n = Math.Max(a.Count, b.Count);
        for (var i = 0; i < n; i++)
        {
            // a missing segment is 0 against a number, and older than a letter suffix (1.1.1 < 1.1.1k)
            if (i >= a.Count && !IsNum(b[i])) return -1;
            if (i >= b.Count && !IsNum(a[i])) return 1;
            var ta = i < a.Count ? a[i] : "0";
            var tb = i < b.Count ? b[i] : "0";
            var na = IsNum(ta); var nb = IsNum(tb);
            int c;
            if (na && nb) c = CompareNumeric(ta, tb);
            else if (na) c = 1;   // number > text (1.0.1 > 1.0.beta)
            else if (nb) c = -1;
            else c = string.Compare(ta, tb, StringComparison.OrdinalIgnoreCase);
            if (c != 0) return c;
        }
        return 0;
    }

    private static bool IsNum(string s) => s.Length > 0 && char.IsDigit(s[0]);

    private static int CompareNumeric(string a, string b)
    {
        a = a.TrimStart('0'); b = b.TrimStart('0');
        if (a.Length != b.Length) return a.Length.CompareTo(b.Length);
        return string.CompareOrdinal(a, b);
    }

    public static bool IsVersionLike(string? v) => !string.IsNullOrWhiteSpace(v) && char.IsDigit(Clean(v!).FirstOrDefault());
}
