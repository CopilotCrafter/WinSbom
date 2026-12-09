using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using WinSbom.Core.Model;
using WinSbom.Core.Util;

namespace WinSbom.Core.Collectors.Source;

/// <summary>
/// C# / VB / F# / C++ (vcxproj) project files and NuGet resolution.
/// Resolution order per project: packages.lock.json → obj/project.assets.json → declared PackageReference.
/// </summary>
internal sealed class DotNetSource
{
    private const string C = "source-scan";
    private readonly SourceContext _s;
    private readonly Dictionary<string, Dictionary<string, string>> _propsCache = new(StringComparer.OrdinalIgnoreCase);

    public DotNetSource(SourceContext s) { _s = s; }

    // ================================================================ solutions

    public void Solution(string sln)
    {
        var comp = new Component { Type = ComponentTypes.Application, Name = Path.GetFileNameWithoutExtension(sln), Description = "Visual Studio solution" };
        comp.SetProperty(Props.Path, sln);
        comp = _s.Add(comp, _s.Owner);
        var dir = Path.GetDirectoryName(sln)!;
        var rx = new Regex(@"^Project\(""\{[^}]+\}""\)\s*=\s*""([^""]+)"",\s*""([^""]+)""", RegexOptions.Multiline);
        foreach (Match m in rx.Matches(File.ReadAllText(sln)))
        {
            var rel = m.Groups[2].Value.Replace('\\', Path.DirectorySeparatorChar);
            if (!Regex.IsMatch(rel, @"\.(cs|vb|fs|vcx)proj$", RegexOptions.IgnoreCase)) continue;
            var full = Path.GetFullPath(Path.Combine(dir, rel));
            if (File.Exists(full)) comp.AddDependency(_s.Project(full).BomRef);
        }
        _s.SolutionRefs.Add(comp.BomRef);
    }

    // ================================================================ projects

    public void Project(string projFile)
    {
        var proj = _s.Project(projFile);
        XDocument doc;
        try { doc = XDocument.Load(projFile); } catch (Exception ex) { _s.Log($"[{C}] {projFile}: {ex.Message}"); return; }
        var dir = Path.GetDirectoryName(projFile)!;
        var props = Properties(doc, dir);
        string? P(string n) => props.TryGetValue(n, out var v) && v.Length > 0 ? Expand(v, props) : null;

        var isCpp = projFile.EndsWith(".vcxproj", StringComparison.OrdinalIgnoreCase);
        proj.Version ??= P("Version") ?? P("VersionPrefix") ?? P("AssemblyVersion") ?? P("FileVersion");
        proj.SetProperty("winsbom:assembly-name", P("AssemblyName"));
        proj.SetProperty("winsbom:target-framework", P("TargetFramework") ?? P("TargetFrameworks") ?? P("TargetFrameworkVersion"));
        proj.SetProperty("winsbom:output-type", P("OutputType") ?? P("ConfigurationType"));
        if (isCpp)
        {
            proj.SetProperty("winsbom:platform-toolset", P("PlatformToolset"));
            proj.SetProperty("winsbom:language", "C++");
            var ct = P("ConfigurationType");
            if (ct is "DynamicLibrary" or "StaticLibrary") proj.Type = ComponentTypes.Library;
            var libs = doc.Descendants().Where(e => e.Name.LocalName == "AdditionalDependencies")
                .SelectMany(e => e.Value.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                .Where(l => !l.StartsWith("%(") && l.EndsWith(".lib", StringComparison.OrdinalIgnoreCase)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (libs.Count > 0) proj.SetProperty("winsbom:linked-libraries", string.Join(";", libs));
            foreach (var lib in libs)
            {
                var known = KnownLibraries.Find(Path.GetFileNameWithoutExtension(lib).Replace("lib", "", StringComparison.OrdinalIgnoreCase));
                if (known != null) proj.AddProperty("winsbom:links-known-library", known.Name);
            }
        }
        else
        {
            proj.SetProperty("winsbom:language", projFile.EndsWith(".vbproj", StringComparison.OrdinalIgnoreCase) ? "VB.NET" :
                projFile.EndsWith(".fsproj", StringComparison.OrdinalIgnoreCase) ? "F#" : "C#");
            if ((P("OutputType") ?? "Library").Equals("Library", StringComparison.OrdinalIgnoreCase)) proj.Type = ComponentTypes.Library;
        }

        // Project references
        foreach (var pr in doc.Descendants().Where(e => e.Name.LocalName == "ProjectReference"))
        {
            var inc = pr.Attribute("Include")?.Value;
            if (string.IsNullOrEmpty(inc)) continue;
            var full = Path.GetFullPath(Path.Combine(dir, Expand(inc, props).Replace('\\', Path.DirectorySeparatorChar)));
            if (File.Exists(full)) proj.AddDependency(_s.Project(full).BomRef);
            else proj.AddProperty("winsbom:missing-project-reference", inc);
        }

        // NuGet: lock file > assets file > declared
        var lockFile = Path.Combine(dir, "packages.lock.json");
        var assets = Path.Combine(dir, "obj", "project.assets.json");
        if (File.Exists(lockFile)) { PackagesLock(lockFile, proj); proj.SetProperty("winsbom:nuget-resolution", "packages.lock.json"); }
        else if (File.Exists(assets)) { Assets(assets, proj); proj.SetProperty("winsbom:nuget-resolution", "obj/project.assets.json"); }
        else
        {
            var central = CentralVersions(dir);
            var any = false;
            foreach (var pr in doc.Descendants().Where(e => e.Name.LocalName is "PackageReference" or "GlobalPackageReference"))
            {
                var id = pr.Attribute("Include")?.Value ?? pr.Attribute("Update")?.Value;
                if (string.IsNullOrEmpty(id)) continue;
                var ver = pr.Attribute("VersionOverride")?.Value ?? pr.Attribute("Version")?.Value
                          ?? pr.Elements().FirstOrDefault(e => e.Name.LocalName is "VersionOverride" or "Version")?.Value
                          ?? central.GetValueOrDefault(id);
                ver = ver != null ? LowerBound(Expand(ver, props)) : null;
                var c = Package(id, ver, projFile, "declared");
                var priv = pr.Attribute("PrivateAssets")?.Value ?? pr.Elements().FirstOrDefault(e => e.Name.LocalName == "PrivateAssets")?.Value;
                if (priv != null && priv.Equals("all", StringComparison.OrdinalIgnoreCase)) c.SetProperty("winsbom:dependency-scope", "build-only");
                proj.AddDependency(c.BomRef);
                any = true;
            }
            if (any) proj.SetProperty("winsbom:nuget-resolution", "declared (run dotnet restore or enable lock files for exact transitive versions)");
        }

        // Legacy: <Reference><HintPath>..\packages\Id.1.2.3\lib\...</HintPath> and native NuGet imports in vcxproj
        var legacy = new Regex(@"packages[\\/]([A-Za-z][\w.\-]*?)\.(\d+(?:\.\d+)+(?:-[\w.\-]+)?)[\\/]", RegexOptions.IgnoreCase);
        foreach (var e in doc.Descendants().Where(e => e.Name.LocalName is "HintPath" or "Import"))
        {
            var text = e.Name.LocalName == "Import" ? e.Attribute("Project")?.Value ?? "" : e.Value;
            var m = legacy.Match(text);
            if (!m.Success) continue;
            var c = Package(m.Groups[1].Value, m.Groups[2].Value, projFile, "packages folder reference");
            proj.AddDependency(c.BomRef);
        }

        // packages.config next to the project
        var pc = Path.Combine(dir, "packages.config");
        if (File.Exists(pc) && _s.Handled.Add(pc)) PackagesConfig(pc, proj);
    }

    public void PackagesConfig(string file, Component parent)
    {
        try
        {
            foreach (var p in XDocument.Load(file).Descendants("package"))
            {
                var id = p.Attribute("id")?.Value; var ver = p.Attribute("version")?.Value;
                if (string.IsNullOrEmpty(id)) continue;
                var c = Package(id, ver, file, "packages.config");
                if (p.Attribute("developmentDependency")?.Value == "true") c.SetProperty("winsbom:dependency-scope", "build-only");
                parent.AddDependency(c.BomRef);
            }
        }
        catch (Exception ex) { _s.Log($"[{C}] {file}: {ex.Message}"); }
    }

    private void PackagesLock(string file, Component proj)
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(file));
        if (!doc.RootElement.TryGetProperty("dependencies", out var tfms)) return;
        var byName = new Dictionary<string, Component>(StringComparer.OrdinalIgnoreCase);
        var edges = new List<(string From, string To)>();
        foreach (var tfm in tfms.EnumerateObject())
            foreach (var dep in tfm.Value.EnumerateObject())
            {
                var type = dep.Value.TryGetProperty("type", out var t) ? t.GetString() : null;
                if (type == "Project") continue;
                var resolved = dep.Value.TryGetProperty("resolved", out var r) ? r.GetString() : null;
                if (!byName.TryGetValue(dep.Name, out var c))
                {
                    c = Package(dep.Name, resolved, file, "packages.lock.json");
                    if (dep.Value.TryGetProperty("contentHash", out var h) && h.GetString() is { } b64) AddSha512(c, b64);
                    byName[dep.Name] = c;
                }
                if (type == "Direct") proj.AddDependency(c.BomRef);
                c.SetProperty("winsbom:dependency-kind", type == "Direct" ? "direct" : "transitive");
                if (dep.Value.TryGetProperty("dependencies", out var deps))
                    foreach (var d in deps.EnumerateObject()) edges.Add((dep.Name, d.Name));
            }
        foreach (var (from, to) in edges)
            if (byName.TryGetValue(from, out var f) && byName.TryGetValue(to, out var tt)) f.AddDependency(tt.BomRef);
    }

    private void Assets(string file, Component proj)
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(file));
        var root = doc.RootElement;
        if (!root.TryGetProperty("libraries", out var libs)) return;
        var byName = new Dictionary<string, Component>(StringComparer.OrdinalIgnoreCase);
        foreach (var lib in libs.EnumerateObject())
        {
            var slash = lib.Name.LastIndexOf('/');
            if (slash <= 0) continue;
            if ((lib.Value.TryGetProperty("type", out var t) ? t.GetString() : null) != "package") continue;
            var c = Package(lib.Name[..slash], lib.Name[(slash + 1)..], file, "project.assets.json");
            if (lib.Value.TryGetProperty("sha512", out var h) && h.GetString() is { } b64) AddSha512(c, b64);
            byName[lib.Name[..slash]] = c;
        }
        // direct dependencies = project.frameworks.*.dependencies
        var direct = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (root.TryGetProperty("project", out var p) && p.TryGetProperty("frameworks", out var fws))
            foreach (var fw in fws.EnumerateObject())
                if (fw.Value.TryGetProperty("dependencies", out var deps))
                    foreach (var d in deps.EnumerateObject()) direct.Add(d.Name);
        if (root.TryGetProperty("targets", out var targets))
            foreach (var target in targets.EnumerateObject())
                foreach (var entry in target.Value.EnumerateObject())
                {
                    var slash = entry.Name.LastIndexOf('/');
                    if (slash <= 0 || !byName.TryGetValue(entry.Name[..slash], out var from)) continue;
                    if (entry.Value.TryGetProperty("dependencies", out var deps))
                        foreach (var d in deps.EnumerateObject())
                            if (byName.TryGetValue(d.Name, out var to)) from.AddDependency(to.BomRef);
                }
        foreach (var (name, c) in byName)
        {
            c.SetProperty("winsbom:dependency-kind", direct.Contains(name) ? "direct" : "transitive");
            if (direct.Contains(name)) proj.AddDependency(c.BomRef);
        }
        if (direct.Count == 0) foreach (var c in byName.Values) proj.AddDependency(c.BomRef);
    }

    private Component Package(string id, string? version, string declaredIn, string source)
    {
        var c = new Component { Type = ComponentTypes.Library, Name = id, Version = version, Purl = Purl.NuGet(id, version) };
        c.SetProperty("winsbom:declared-in", declaredIn);
        c.SetProperty("winsbom:version-source", source);
        if (version == null) c.SetProperty(Props.Key, $"nuget-unresolved|{id}".ToLowerInvariant());
        return _s.Add(c, null);
    }

    private static void AddSha512(Component c, string b64)
    {
        if (c.Hashes.Any(h => h.Alg == "SHA-512")) return;
        try { c.Hashes.Add(new HashValue { Alg = "SHA-512", Content = Convert.ToHexString(Convert.FromBase64String(b64.Replace("sha512-", ""))).ToLowerInvariant() }); } catch { }
    }

    // ================================================================ MSBuild properties

    /// <summary>Properties from the project plus Directory.Build.props files up the tree (nearest wins).</summary>
    private Dictionary<string, string> Properties(XDocument proj, string dir)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var file in UpTree(dir, "Directory.Build.props").Reverse())
            foreach (var (k, v) in FileProps(file)) result[k] = v;
        foreach (var pg in proj.Descendants().Where(e => e.Name.LocalName == "PropertyGroup"))
        {
            // take unconditional groups and the first conditional value we see
            foreach (var e in pg.Elements())
                if (pg.Attribute("Condition") == null || !result.ContainsKey(e.Name.LocalName)) result[e.Name.LocalName] = e.Value.Trim();
        }
        return result;
    }

    private Dictionary<string, string> FileProps(string file)
    {
        if (_propsCache.TryGetValue(file, out var c)) return c;
        var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (var e in XDocument.Load(file).Descendants().Where(e => e.Parent?.Name.LocalName == "PropertyGroup"))
                d[e.Name.LocalName] = e.Value.Trim();
        }
        catch { }
        return _propsCache[file] = d;
    }

    /// <summary>Central package management: Directory.Packages.props (nearest file).</summary>
    private Dictionary<string, string> CentralVersions(string dir)
    {
        var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var file = UpTree(dir, "Directory.Packages.props").FirstOrDefault();
        if (file == null) return d;
        try
        {
            var doc = XDocument.Load(file);
            var props = FileProps(file);
            foreach (var e in doc.Descendants().Where(e => e.Name.LocalName is "PackageVersion" or "GlobalPackageReference"))
            {
                var id = e.Attribute("Include")?.Value; var v = e.Attribute("Version")?.Value;
                if (id != null && v != null) d[id] = Expand(v, props);
            }
        }
        catch { }
        return d;
    }

    private IEnumerable<string> UpTree(string dir, string fileName)
    {
        var d = new DirectoryInfo(dir);
        while (d != null)
        {
            var f = Path.Combine(d.FullName, fileName);
            if (File.Exists(f)) yield return f;
            if (string.Equals(d.FullName.TrimEnd(Path.DirectorySeparatorChar), _s.Root.TrimEnd(Path.DirectorySeparatorChar), StringComparison.OrdinalIgnoreCase)) yield break;
            d = d.Parent;
        }
    }

    private static string Expand(string value, Dictionary<string, string> props, int depth = 0) =>
        depth > 5 ? value : Regex.Replace(value, @"\$\(([\w.]+)\)", m => props.TryGetValue(m.Groups[1].Value, out var v) ? Expand(v, props, depth + 1) : m.Value);

    /// <summary>"[1.2.0, 2.0)" → "1.2.0"; "1.2.*" → "1.2.0"; unresolved $(…) → null.</summary>
    public static string? LowerBound(string v)
    {
        v = v.Trim();
        if (v.Contains("$(")) return null;
        if (v.StartsWith('[') || v.StartsWith('('))
        {
            var inner = v.Trim('[', '(', ']', ')').Split(',')[0].Trim();
            return inner.Length == 0 ? null : inner;
        }
        return v.Replace("*", "0");
    }
}
