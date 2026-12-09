using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using WinSbom.Core.CycloneDx;
using WinSbom.Core.Model;
using WinSbom.Core.Util;
using WinSbom.Core.Vuln;

namespace WinSbom.Core.Release;

public sealed class ReleaseEntry
{
    public string Product { get; set; } = "";
    public string Version { get; set; } = "";
    public DateTimeOffset Added { get; set; }
    public string? ReleaseDate { get; set; }
    /// <summary>End of the support period (CRA Art. 13(8)); releases past it are not monitored.</summary>
    public string? SupportEnd { get; set; }
    /// <summary>Relative path of the SBOM inside the registry.</summary>
    public string Sbom { get; set; } = "";
    public string Sha512 { get; set; } = "";
    public string? SerialNumber { get; set; }
    public int Components { get; set; }
    /// <summary>Corrections (BSI: an SBOM may only be updated to add component information or correct errors).</summary>
    public List<string> Corrections { get; set; } = new();
    public string? Notes { get; set; }

    [JsonIgnore] public bool InSupport => SupportEnd == null || !DateTime.TryParse(SupportEnd, out var d) || d.Date >= DateTime.UtcNow.Date;
}

/// <summary>
/// Archive of released SBOMs: one immutable SBOM per product version (BSI TR-03183-2), with triage, VEX/CSAF next to it.
/// Supports the CRA retention period (technical documentation ≥ 10 years) and continuous monitoring of shipped versions.
/// Layout: &lt;registry&gt;/index.json, &lt;registry&gt;/&lt;product&gt;/&lt;version&gt;/sbom.cdx.json (+ triage.json, *.csaf.json).
/// The folder can live on a file share or in a git repository.
/// </summary>
public sealed class ReleaseRegistry
{
    private static readonly JsonSerializerOptions Opts = new() { WriteIndented = true, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };
    public string Root { get; }
    public List<ReleaseEntry> Releases { get; private set; } = new();

    private ReleaseRegistry(string root) { Root = root; }

    public static ReleaseRegistry Open(string root)
    {
        Directory.CreateDirectory(root);
        var r = new ReleaseRegistry(Path.GetFullPath(root));
        var idx = Path.Combine(r.Root, "index.json");
        if (File.Exists(idx)) r.Releases = JsonSerializer.Deserialize<List<ReleaseEntry>>(File.ReadAllText(idx)) ?? new();
        return r;
    }

    public void Save() => File.WriteAllText(Path.Combine(Root, "index.json"), JsonSerializer.Serialize(Releases.OrderBy(r => r.Product).ThenBy(r => r.Version, VersionComparer.Instance).ToList(), Opts));

    public string DirFor(string product, string version) =>
        Path.Combine(Root, Safe(product), Safe(version));

    public ReleaseEntry? Find(string product, string version) =>
        Releases.FirstOrDefault(r => r.Product.Equals(product, StringComparison.OrdinalIgnoreCase) && r.Version == version);

    /// <summary>Adds a release. An existing release can only be replaced with <paramref name="correction"/> (the previous file is kept).</summary>
    public ReleaseEntry Add(string sbomPath, string? product, string? version, string? supportEnd, string? releaseDate, string? correction, string? notes)
    {
        var inv = CycloneDxReader.Read(sbomPath);
        product ??= inv.Root.Name;
        version ??= inv.Root.Version ?? throw new ArgumentException("the SBOM has no product version; pass --version");
        var dir = DirFor(product, version);
        var target = Path.Combine(dir, "sbom.cdx.json");
        var existing = Find(product, version);
        if (existing != null && correction == null)
            throw new InvalidOperationException($"{product} {version} is already registered. An SBOM per version is immutable; use --correction \"<reason>\" to record a correction.");
        Directory.CreateDirectory(dir);
        if (File.Exists(target))
        {
            var n = Directory.GetFiles(dir, "sbom.cdx.json.v*").Length + 1;
            var keep = target + ".v" + n;
            File.SetAttributes(target, FileAttributes.Normal);
            File.Move(target, keep);
            File.SetAttributes(keep, FileAttributes.ReadOnly);
        }
        File.Copy(sbomPath, target, true);
        File.SetAttributes(target, FileAttributes.ReadOnly);
        foreach (var side in new[] { TriageStore.DefaultPathFor(sbomPath) })
            if (File.Exists(side)) File.Copy(side, Path.Combine(dir, "triage.json"), true);

        var entry = existing ?? new ReleaseEntry { Product = product, Version = version, Added = DateTimeOffset.UtcNow };
        entry.Sbom = Path.GetRelativePath(Root, target).Replace('\\', '/');
        entry.Sha512 = FileInspector.Sha512(target) ?? "";
        entry.SerialNumber = inv.SerialNumber;
        entry.Components = inv.Components.Count;
        entry.SupportEnd = supportEnd ?? entry.SupportEnd ?? inv.Root.GetProperty("winsbom:support-end");
        entry.ReleaseDate = releaseDate ?? entry.ReleaseDate ?? DateTime.UtcNow.ToString("yyyy-MM-dd");
        entry.Notes = notes ?? entry.Notes;
        if (correction != null) entry.Corrections.Add($"{DateTime.UtcNow:yyyy-MM-dd}: {correction}");
        if (existing == null) Releases.Add(entry);
        Save();
        return entry;
    }

    public string SbomPath(ReleaseEntry e) => Path.Combine(Root, e.Sbom.Replace('/', Path.DirectorySeparatorChar));
    public string TriagePath(ReleaseEntry e) => Path.Combine(Path.GetDirectoryName(SbomPath(e))!, "triage.json");

    public bool VerifyIntegrity(ReleaseEntry e) => File.Exists(SbomPath(e)) && FileInspector.Sha512(SbomPath(e)) == e.Sha512;

    private static string Safe(string s) => string.Join("_", s.Split(Path.GetInvalidFileNameChars().Concat(new[] { ' ' }).ToArray(), StringSplitOptions.RemoveEmptyEntries));
}

public sealed class MonitorResult
{
    public ReleaseEntry Release { get; set; } = null!;
    public List<Finding> Findings { get; set; } = new();
    public List<Finding> New { get; set; } = new();
    public List<Finding> NewExploited { get; set; } = new();
    public int Open { get; set; }
    public bool IntegrityOk { get; set; } = true;
}

/// <summary>
/// Re-checks every registered release that is still in support against the current vulnerability database and
/// reports what is new since the last run — especially actively exploited vulnerabilities, which the CRA
/// requires to be reported to ENISA's Single Reporting Platform within 24 hours (Art. 14).
/// </summary>
public static class ReleaseMonitor
{
    public static List<MonitorResult> Run(ReleaseRegistry reg, VulnDb db, bool includeOutOfSupport, Action<string>? log = null)
    {
        var statePath = Path.Combine(reg.Root, "monitor-state.json");
        var state = File.Exists(statePath)
            ? JsonSerializer.Deserialize<Dictionary<string, List<string>>>(File.ReadAllText(statePath)) ?? new()
            : new Dictionary<string, List<string>>();
        var matcher = new VulnMatcher(db);
        var results = new List<MonitorResult>();
        foreach (var e in reg.Releases.Where(r => includeOutOfSupport || r.InSupport))
        {
            var res = new MonitorResult { Release = e, IntegrityOk = reg.VerifyIntegrity(e) };
            if (!File.Exists(reg.SbomPath(e))) { log?.Invoke($"{e.Product} {e.Version}: SBOM missing!"); results.Add(res); continue; }
            var inv = CycloneDxReader.Read(reg.SbomPath(e));
            var triage = TriageStore.Load(reg.TriagePath(e));
            res.Findings = matcher.Match(inv);
            var key = $"{e.Product}|{e.Version}";
            var seen = state.TryGetValue(key, out var s) ? s.ToHashSet() : new HashSet<string>();
            res.New = res.Findings.Where(f => !seen.Contains(f.Id + "|" + f.ComponentKey + "|" + (f.Exploited ? "x" : ""))).ToList();
            res.NewExploited = res.New.Where(f => f.Exploited && (triage.Get(f)?.Status ?? TriageStatus.Open) is TriageStatus.Open or TriageStatus.Affected).ToList();
            res.Open = res.Findings.Count(f => (triage.Get(f)?.Status ?? TriageStatus.Open) is TriageStatus.Open or TriageStatus.Affected);
            state[key] = res.Findings.Select(f => f.Id + "|" + f.ComponentKey + "|" + (f.Exploited ? "x" : "")).ToList();
            results.Add(res);
            log?.Invoke($"{e.Product} {e.Version}: {res.Findings.Count} findings, {res.New.Count} new, {res.NewExploited.Count} new exploited, {res.Open} open{(res.IntegrityOk ? "" : ", INTEGRITY CHECK FAILED")}");
        }
        File.WriteAllText(statePath, JsonSerializer.Serialize(state));
        return results;
    }

    public static string ToText(List<MonitorResult> results, VulnDb db)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"WinSbom release monitor – {DateTime.Now:yyyy-MM-dd HH:mm} – database {db.Created:yyyy-MM-dd}");
        foreach (var r in results)
        {
            sb.AppendLine($"\n{r.Release.Product} {r.Release.Version}  (support until {r.Release.SupportEnd ?? "n/a"}): {r.Findings.Count} findings, {r.Open} open, {r.New.Count} new{(r.IntegrityOk ? "" : "  !! SBOM integrity check failed")}");
            foreach (var f in r.NewExploited)
                sb.AppendLine($"  !! ACTIVELY EXPLOITED {f.Id} {(f.Kev ? "[CISA KEV]" : "")}{(f.EuExploited ? "[EUVD]" : "")} in {f.ComponentName} {f.ComponentVersion} — assess now; CRA Art. 14: report to ENISA SRP within 24 h if the product is affected");
            foreach (var f in r.New.Where(f => !f.Exploited).Take(30))
                sb.AppendLine($"  new: {f.Severity,-8} {f.Id,-20} {f.ComponentName} {f.ComponentVersion} ({f.Source}/{f.Confidence})");
        }
        return sb.ToString();
    }
}
