namespace WinSbom.Core.Model;

public sealed class Party
{
    public string? Name { get; set; }
    public string? Email { get; set; }
    public string? Url { get; set; }
    public bool IsEmpty => string.IsNullOrWhiteSpace(Email) && string.IsNullOrWhiteSpace(Url) && string.IsNullOrWhiteSpace(Name);
}

public sealed class CollectorStatus
{
    public string Name { get; set; } = "";
    public string Status { get; set; } = "ok"; // ok | skipped | error
    public string? Message { get; set; }
    public int Components { get; set; }
    public double Seconds { get; set; }
}

/// <summary>The result of a scan (or an SBOM loaded from disk).</summary>
public sealed class Inventory
{
    private readonly Dictionary<string, Component> _byRef = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Component> _byKey = new(StringComparer.OrdinalIgnoreCase);

    public string SerialNumber { get; set; } = "urn:uuid:" + Guid.NewGuid();
    public DateTimeOffset Timestamp { get; set; } = DateTimeOffset.UtcNow;
    public Component Root { get; set; } = new() { BomRef = "machine", Type = ComponentTypes.Device, Name = Environment.MachineName };
    public List<Component> Components { get; } = new();
    public List<CollectorStatus> Collectors { get; } = new();
    public List<KeyValuePair<string, string>> MetadataProperties { get; } = new();
    /// <summary>SBOM creator (BSI "Creator of the SBOM": e-mail or URL).</summary>
    public Party? Creator { get; set; }
    /// <summary>Components whose dependencies or version could not be fully resolved (CycloneDX compositions "incomplete").</summary>
    public HashSet<string> Incomplete { get; } = new();
    /// <summary>CycloneDX lifecycle phases: "operations" for machine scans, "pre-build" for source scans.</summary>
    public List<string> Lifecycles { get; } = new() { "operations" };
    public string ToolVersion { get; set; } = typeof(Inventory).Assembly.GetName().Version?.ToString(3) ?? "1.0.0";

    public IEnumerable<Component> All => new[] { Root }.Concat(Components);

    public Component? FindByRef(string bomRef) =>
        bomRef == Root.BomRef ? Root : _byRef.GetValueOrDefault(bomRef);

    public Component? FindByKey(string key) => _byKey.GetValueOrDefault(key);

    /// <summary>
    /// Adds a component. If a component with the same identity key and version already exists,
    /// the existing one is returned (properties are merged) so collectors can safely overlap.
    /// </summary>
    public Component Add(Component c)
    {
        var key = c.GetProperty(Props.Key) ?? DefaultKey(c);
        c.SetProperty(Props.Key, key);
        var versionedKey = key + "@" + (c.Version ?? "");
        if (_byKey.TryGetValue(versionedKey, out var existing))
        {
            foreach (var p in c.Properties)
                if (existing.GetProperty(p.Key) == null) existing.Properties.Add(p);
            foreach (var d in c.DependsOn) existing.AddDependency(d);
            if (existing.Hashes.Count == 0) existing.Hashes.AddRange(c.Hashes);
            existing.Purl ??= c.Purl;
            existing.Cpe ??= c.Cpe;
            existing.Supplier ??= c.Supplier;
            existing.SupplierUrl ??= c.SupplierUrl;
            existing.SupplierEmail ??= c.SupplierEmail;
            foreach (var l in c.Licenses) if (!existing.Licenses.Contains(l)) existing.Licenses.Add(l);
            foreach (var r in c.ExternalReferences) existing.AddExternalRef(r.Type, r.Url, r.Comment);
            return existing;
        }
        if (string.IsNullOrEmpty(c.BomRef)) c.BomRef = MakeRef(c);
        c.BomRef = UniqueRef(c.BomRef);
        _byRef[c.BomRef] = c;
        _byKey[versionedKey] = c;
        _byKey.TryAdd(key, c);
        Components.Add(c);
        return c;
    }

    /// <summary>Re-index after loading from disk.</summary>
    public void Reindex()
    {
        _byRef.Clear(); _byKey.Clear();
        foreach (var c in Components)
        {
            _byRef[c.BomRef] = c;
            _byKey.TryAdd(c.Key + "@" + (c.Version ?? ""), c);
            _byKey.TryAdd(c.Key, c);
        }
    }

    public IEnumerable<Component> Children(Component c) =>
        c.DependsOn.Select(FindByRef).Where(x => x != null)!;

    public IEnumerable<Component> Parents(Component c) =>
        All.Where(p => p.DependsOn.Contains(c.BomRef));

    public static string DefaultKey(Component c)
    {
        var path = c.GetProperty(Props.Path);
        if (!string.IsNullOrEmpty(path)) return $"{c.Type}|file|{path}".ToLowerInvariant();
        if (!string.IsNullOrEmpty(c.Purl))
        {
            var p = c.Purl;
            var at = p.LastIndexOf('@');
            if (at > 0) p = p[..at];
            return ("purl|" + p).ToLowerInvariant();
        }
        var arch = c.GetProperty(Props.Architecture);
        return $"{c.Type}|{c.Group}|{c.Name}|{arch}".ToLowerInvariant();
    }

    private static string MakeRef(Component c)
    {
        var baseRef = $"{c.Type}:{(c.Group != null ? c.Group + "/" : "")}{c.Name}@{c.Version}";
        var sb = new System.Text.StringBuilder(baseRef.Length);
        foreach (var ch in baseRef)
            sb.Append(char.IsLetterOrDigit(ch) || "-._:@/+".Contains(ch) ? ch : '-');
        var s = sb.ToString();
        return s.Length > 180 ? s[..180] : s;
    }

    private string UniqueRef(string r)
    {
        if (!_byRef.ContainsKey(r) && r != Root.BomRef) return r;
        for (int i = 2; ; i++)
        {
            var candidate = $"{r}#{i}";
            if (!_byRef.ContainsKey(candidate)) return candidate;
        }
    }
}
