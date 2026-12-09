using System.IO.Compression;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace WinSbom.Core.Vuln;

/// <summary>
/// Compact offline vulnerability database (gzip JSON). Built once on an internet-connected PC with
/// <c>WinSbomCli vulndb update</c>, then copied to the offline machine.
/// </summary>
public sealed class VulnDb
{
    public const string CurrentFormat = "winsbom-vulndb/1";

    [JsonPropertyName("format")] public string Format { get; set; } = CurrentFormat;
    [JsonPropertyName("created")] public DateTimeOffset Created { get; set; } = DateTimeOffset.UtcNow;
    [JsonPropertyName("sources")] public List<VulnSource> Sources { get; set; } = new();
    /// <summary>CVE id -> scores/description/KEV.</summary>
    [JsonPropertyName("cves")] public Dictionary<string, CveInfo> Cves { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>"vendor:product" (unescaped, lowercase) -> CPE match rules.</summary>
    [JsonPropertyName("cpe")] public Dictionary<string, List<CpeRule>> Cpe { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>"ecosystem:name" lowercase (nuget, npm, pypi, maven group:artifact) -> OSV advisories.</summary>
    [JsonPropertyName("osv")] public Dictionary<string, List<OsvRule>> Osv { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Vendor advisories (Beckhoff via CERT@VDE and other CSAF providers).</summary>
    [JsonPropertyName("csaf")] public List<CsafAdvisory> Csaf { get; set; } = new();

    public static VulnDb Load(string path)
    {
        using var fs = File.OpenRead(path);
        Stream s = fs;
        var gz = path.EndsWith(".gz", StringComparison.OrdinalIgnoreCase);
        if (gz) s = new GZipStream(fs, CompressionMode.Decompress);
        try
        {
            var db = JsonSerializer.Deserialize<VulnDb>(s) ?? throw new InvalidDataException("empty vulnerability database");
            if (db.Format != CurrentFormat) throw new InvalidDataException($"unsupported vulnerability database format '{db.Format}'");
            // Dictionaries come back case-sensitive from the serializer; rebuild with the right comparer
            db.Cves = new Dictionary<string, CveInfo>(db.Cves, StringComparer.OrdinalIgnoreCase);
            db.Cpe = new Dictionary<string, List<CpeRule>>(db.Cpe, StringComparer.OrdinalIgnoreCase);
            db.Osv = new Dictionary<string, List<OsvRule>>(db.Osv, StringComparer.OrdinalIgnoreCase);
            return db;
        }
        finally { if (gz) s.Dispose(); }
    }

    public void Save(string path)
    {
        var tmp = path + ".tmp";
        using (var fs = File.Create(tmp))
        using (var gz = new GZipStream(fs, CompressionLevel.SmallestSize))
            JsonSerializer.Serialize(gz, this, new JsonSerializerOptions { DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull });
        File.Move(tmp, path, true);
    }

    /// <summary>Subset of the database relevant to the given SBOMs (small enough for the HTML viewer or e-mail).</summary>
    public VulnDb Extract(IEnumerable<Model.Inventory> inventories)
    {
        var sub = new VulnDb { Created = Created, Sources = Sources.ToList(), Csaf = Csaf.ToList() };
        var looseIdx = Cpe.Keys.GroupBy(k => Util.Cpe.LooseKey(k[(k.IndexOf(':') + 1)..])).ToDictionary(g => g.Key, g => g.ToList());
        foreach (var c in inventories.SelectMany(i => i.Components))
        {
            var parts = Util.Cpe.Parse(c.Cpe);
            if (parts != null)
            {
                var key = (Util.Cpe.Unescape(parts[3]) + ":" + Util.Cpe.Unescape(parts[4])).ToLowerInvariant();
                if (Cpe.TryGetValue(key, out var rules)) sub.Cpe[key] = rules;
                if (looseIdx.TryGetValue(Util.Cpe.LooseKey(parts[4]), out var keys))
                    foreach (var k in keys) sub.Cpe[k] = Cpe[k];
            }
            if (Util.Purl.Parse(c.Purl) is { } p)
            {
                var key = p.Type switch
                {
                    "nuget" => VulnDbBuilder.OsvKey("NuGet", p.Name),
                    "npm" => VulnDbBuilder.OsvKey("npm", p.Namespace != null ? p.Namespace + "/" + p.Name : p.Name),
                    "pypi" => VulnDbBuilder.OsvKey("PyPI", p.Name),
                    "maven" => p.Namespace != null ? VulnDbBuilder.OsvKey("Maven", p.Namespace + ":" + p.Name) : null,
                    _ => null,
                };
                if (key != null && Osv.TryGetValue(key, out var o)) sub.Osv[key] = o;
            }
        }
        var ids = new HashSet<string>(sub.Cpe.Values.SelectMany(r => r).Select(r => r.Cve)
            .Concat(sub.Osv.Values.SelectMany(r => r).SelectMany(r => (r.Aliases ?? new()).Append(r.Id)))
            .Concat(sub.Csaf.Select(a => a.Id)), StringComparer.OrdinalIgnoreCase);
        foreach (var id in ids) if (Cves.TryGetValue(id, out var info)) sub.Cves[id] = info;
        sub.Sources.Add(new VulnSource { Name = "extract", Records = sub.Cves.Count, Detail = "subset for specific SBOMs" });
        return sub;
    }

    public string Describe() =>
        $"created {Created:yyyy-MM-dd HH:mm} UTC; {Cves.Count:N0} CVEs, {Cpe.Count:N0} CPE products, {Osv.Count:N0} packages, {Csaf.Count:N0} vendor advisories; " +
        string.Join(", ", Sources.Select(s => $"{s.Name}: {s.Records:N0}"));
}

public sealed class VulnSource
{
    [JsonPropertyName("name")] public string Name { get; set; } = "";
    [JsonPropertyName("records")] public int Records { get; set; }
    [JsonPropertyName("detail")] public string? Detail { get; set; }
}

public sealed class CveInfo
{
    [JsonPropertyName("s")] public double? Score { get; set; }
    [JsonPropertyName("sev")] public string? Severity { get; set; }
    [JsonPropertyName("v")] public string? Vector { get; set; }
    [JsonPropertyName("d")] public string? Description { get; set; }
    [JsonPropertyName("p")] public string? Published { get; set; }
    [JsonPropertyName("kev")] public bool Kev { get; set; }
    [JsonPropertyName("kevd")] public string? KevDateAdded { get; set; }
    /// <summary>Marked as exploited in the ENISA European Vulnerability Database (EU KEV is synchronised into EUVD).</summary>
    [JsonPropertyName("euk")] public bool EuExploited { get; set; }
    [JsonPropertyName("euvd")] public string? EuvdId { get; set; }
    [JsonPropertyName("epss")] public double? Epss { get; set; }
}

public sealed class CpeRule
{
    [JsonPropertyName("c")] public string Cve { get; set; } = "";
    [JsonPropertyName("t")] public string Part { get; set; } = "a";
    /// <summary>Exact version from the criteria, or null for "*".</summary>
    [JsonPropertyName("ver")] public string? Version { get; set; }
    [JsonPropertyName("si")] public string? StartIncluding { get; set; }
    [JsonPropertyName("se")] public string? StartExcluding { get; set; }
    [JsonPropertyName("ei")] public string? EndIncluding { get; set; }
    [JsonPropertyName("ee")] public string? EndExcluding { get; set; }
    [JsonPropertyName("hw")] public string? TargetHw { get; set; }
}

public sealed class OsvRule
{
    [JsonPropertyName("id")] public string Id { get; set; } = "";
    [JsonPropertyName("a")] public List<string>? Aliases { get; set; }
    [JsonPropertyName("s")] public double? Score { get; set; }
    [JsonPropertyName("sev")] public string? Severity { get; set; }
    [JsonPropertyName("v")] public string? Vector { get; set; }
    [JsonPropertyName("d")] public string? Summary { get; set; }
    /// <summary>Intervals [introduced, fixed, lastAffected]; null = open.</summary>
    [JsonPropertyName("r")] public List<string?[]>? Ranges { get; set; }
    [JsonPropertyName("vs")] public List<string>? Versions { get; set; }
}

public sealed class CsafAdvisory
{
    [JsonPropertyName("id")] public string Id { get; set; } = "";          // vulnerability id (CVE) or tracking id
    [JsonPropertyName("adv")] public string AdvisoryId { get; set; } = ""; // CSAF document tracking id (e.g. VDE-2025-092)
    [JsonPropertyName("t")] public string? Title { get; set; }
    [JsonPropertyName("u")] public string? Url { get; set; }
    [JsonPropertyName("pub")] public string? Publisher { get; set; }
    [JsonPropertyName("s")] public double? Score { get; set; }
    [JsonPropertyName("sev")] public string? Severity { get; set; }
    [JsonPropertyName("v")] public string? Vector { get; set; }
    [JsonPropertyName("d")] public string? Summary { get; set; }
    [JsonPropertyName("p")] public string? Published { get; set; }
    [JsonPropertyName("aff")] public List<CsafProduct> Affected { get; set; } = new();
    [JsonPropertyName("fix")] public List<CsafProduct> Fixed { get; set; } = new();
}

public sealed class CsafProduct
{
    [JsonPropertyName("vn")] public string? Vendor { get; set; }
    [JsonPropertyName("n")] public string Name { get; set; } = "";
    [JsonPropertyName("ver")] public string? Version { get; set; }
    [JsonPropertyName("rng")] public string? Range { get; set; }
    [JsonPropertyName("cpe")] public string? Cpe { get; set; }
    [JsonPropertyName("purl")] public string? Purl { get; set; }
    [JsonPropertyName("full")] public string? FullName { get; set; }
}
