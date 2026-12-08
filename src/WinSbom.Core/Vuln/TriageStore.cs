using System.Text.Json;
using System.Text.Json.Serialization;

namespace WinSbom.Core.Vuln;

public enum TriageStatus { Open, Affected, NotAffected, FalsePositive, Resolved }

public sealed class TriageEntry
{
    public string VulnId { get; set; } = "";
    public string ComponentKey { get; set; } = "";
    public string? ComponentName { get; set; }
    /// <summary>Component version the verdict was given for; if the version changes the verdict is flagged as stale.</summary>
    public string? ComponentVersion { get; set; }
    [JsonConverter(typeof(JsonStringEnumConverter))]
    public TriageStatus Status { get; set; }
    /// <summary>CycloneDX justification for not_affected (code_not_present, requires_configuration, ...).</summary>
    public string? Justification { get; set; }
    public string? Comment { get; set; }
    public string? By { get; set; }
    public DateTimeOffset Updated { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>
/// Persists analyst verdicts across re-scans. Keyed by vulnerability id + component identity (version independent).
/// Stored as JSON, by default next to the SBOM: machine.cdx.json -> machine.triage.json.
/// </summary>
public sealed class TriageStore
{
    public static readonly string[] Justifications =
    {
        "code_not_present", "code_not_reachable", "requires_configuration", "requires_dependency", "requires_environment",
        "protected_by_compiler", "protected_at_runtime", "protected_at_perimeter", "protected_by_mitigating_control",
    };

    private static readonly JsonSerializerOptions JsonOpts = new() { WriteIndented = true };
    private readonly Dictionary<string, TriageEntry> _entries = new(StringComparer.OrdinalIgnoreCase);

    public string? FilePath { get; private set; }
    public IReadOnlyCollection<TriageEntry> Entries => _entries.Values;

    public static string DefaultPathFor(string sbomPath)
    {
        var dir = Path.GetDirectoryName(Path.GetFullPath(sbomPath)) ?? ".";
        var name = Path.GetFileName(sbomPath);
        foreach (var suffix in new[] { ".cdx.json", ".bom.json", ".json" })
            if (name.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)) { name = name[..^suffix.Length]; break; }
        return Path.Combine(dir, name + ".triage.json");
    }

    public static TriageStore Load(string path)
    {
        var s = new TriageStore { FilePath = path };
        if (File.Exists(path))
        {
            var list = JsonSerializer.Deserialize<List<TriageEntry>>(File.ReadAllText(path), JsonOpts) ?? new();
            foreach (var e in list) s._entries[Key(e.VulnId, e.ComponentKey)] = e;
        }
        return s;
    }

    public void Save(string? path = null)
    {
        path ??= FilePath ?? throw new InvalidOperationException("No triage file path");
        FilePath = path;
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(_entries.Values.OrderBy(e => e.VulnId).ThenBy(e => e.ComponentKey).ToList(), JsonOpts));
        File.Move(tmp, path, true);
    }

    public TriageEntry? Get(Finding f) => _entries.GetValueOrDefault(Key(f.Id, f.ComponentKey))
                                          ?? f.Aliases.Select(a => _entries.GetValueOrDefault(Key(a, f.ComponentKey))).FirstOrDefault(e => e != null);

    public bool IsStale(Finding f) => Get(f) is { } e && e.ComponentVersion != f.ComponentVersion;

    public TriageEntry Set(Finding f, TriageStatus status, string? comment, string? justification = null)
    {
        var e = new TriageEntry
        {
            VulnId = f.Id, ComponentKey = f.ComponentKey, ComponentName = f.ComponentName, ComponentVersion = f.ComponentVersion,
            Status = status, Comment = string.IsNullOrWhiteSpace(comment) ? null : comment.Trim(),
            Justification = status == TriageStatus.NotAffected ? justification : null,
            By = Environment.UserName, Updated = DateTimeOffset.UtcNow,
        };
        if (status == TriageStatus.Open && e.Comment == null) _entries.Remove(Key(f.Id, f.ComponentKey));
        else _entries[Key(f.Id, f.ComponentKey)] = e;
        return e;
    }

    private static string Key(string vuln, string comp) => vuln + "||" + comp;
}
