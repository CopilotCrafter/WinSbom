namespace WinSbom.Core.Util;

/// <summary>Minimal package-url builder/parser (https://github.com/package-url/purl-spec).</summary>
public static class Purl
{
    public static string Build(string type, string? ns, string name, string? version)
    {
        var s = "pkg:" + type + "/";
        if (!string.IsNullOrEmpty(ns))
            s += string.Join('/', ns.Split('/').Select(Enc)) + "/";
        s += Enc(name);
        if (!string.IsNullOrEmpty(version)) s += "@" + Enc(version);
        return s;
    }

    public static string NuGet(string id, string? version) => Build("nuget", null, id, version);
    public static string Pypi(string name, string? version) => Build("pypi", null, NormalizePypi(name), version);
    public static string Maven(string group, string artifact, string? version) => Build("maven", group, artifact, version);
    public static string Generic(string? ns, string name, string? version) => Build("generic", ns, name, version);

    public static string Npm(string name, string? version)
    {
        if (name.StartsWith('@') && name.Contains('/'))
        {
            var i = name.IndexOf('/');
            return Build("npm", name[..i], name[(i + 1)..], version);
        }
        return Build("npm", null, name, version);
    }

    public static string NormalizePypi(string name) =>
        System.Text.RegularExpressions.Regex.Replace(name.ToLowerInvariant(), "[-_.]+", "-");

    private static string Enc(string s) => Uri.EscapeDataString(s).Replace("%40", "@");

    /// <summary>Parses type, namespace, name, version. Returns null if not a purl.</summary>
    public static (string Type, string? Namespace, string Name, string? Version)? Parse(string? purl)
    {
        if (string.IsNullOrEmpty(purl) || !purl.StartsWith("pkg:")) return null;
        var s = purl[4..];
        var q = s.IndexOfAny(new[] { '?', '#' });
        if (q >= 0) s = s[..q];
        var slash = s.IndexOf('/');
        if (slash < 0) return null;
        var type = s[..slash].ToLowerInvariant();
        var rest = s[(slash + 1)..];
        string? version = null;
        var at = rest.LastIndexOf('@');
        if (at > 0) { version = Uri.UnescapeDataString(rest[(at + 1)..]); rest = rest[..at]; }
        var segs = rest.Split('/').Select(Uri.UnescapeDataString).ToArray();
        var name = segs[^1];
        var ns = segs.Length > 1 ? string.Join('/', segs[..^1]) : null;
        return (type, ns, name, version);
    }
}
