using System.IO.Compression;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using WinSbom.Core.Model;
using WinSbom.Core.Util;

namespace WinSbom.Core.Collectors;

/// <summary>
/// Package-manager manifest parsers used by the deep scan. All are cross-platform and side-effect free:
/// they add components to the context under the given parent.
/// </summary>
public static class PackageDetectors
{
    private const string C = "deep-scan";

    // ---------------------------------------------------------------- .NET deps.json

    /// <summary>Parses a *.deps.json: NuGet packages with their dependency graph.</summary>
    public static int DepsJson(ScanContext ctx, string file, Component parent)
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(file), new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip });
        var root = doc.RootElement;
        if (!root.TryGetProperty("libraries", out var libs)) return 0;

        var refs = new Dictionary<string, Component>(StringComparer.OrdinalIgnoreCase); // "Name/Version" -> component
        var byName = new Dictionary<string, Component>(StringComparer.OrdinalIgnoreCase);
        Component? project = null;
        foreach (var lib in libs.EnumerateObject())
        {
            var slash = lib.Name.LastIndexOf('/');
            if (slash <= 0) continue;
            var name = lib.Name[..slash];
            var ver = lib.Name[(slash + 1)..];
            var type = lib.Value.TryGetProperty("type", out var t) ? t.GetString() : null;
            if (type == "project")
            {
                if (project == null)
                {
                    var p = new Component { Type = ComponentTypes.Application, Name = name, Version = ver, Description = ".NET project (from " + Path.GetFileName(file) + ")" };
                    p.SetProperty(Props.Path, file);
                    p.SetProperty(Props.Key, $"dotnet-project|{file}".ToLowerInvariant());
                    project = ctx.Add(p, C, parent);
                    refs[lib.Name] = project; byName[name] = project;
                }
                else
                {
                    var p = new Component { Type = ComponentTypes.Library, Name = name, Version = ver, Description = "project reference" };
                    p.SetProperty(Props.Key, $"dotnet-project|{file}|{name}".ToLowerInvariant());
                    var added = ctx.Add(p, C, project);
                    refs[lib.Name] = added; byName[name] = added;
                }
                continue;
            }
            if (type != "package") continue;
            var c = new Component
            {
                Type = ComponentTypes.Library, Name = name, Version = ver, Purl = Purl.NuGet(name, ver),
            };
            if (lib.Value.TryGetProperty("sha512", out var sha) && sha.GetString() is { } s && s.StartsWith("sha512-"))
            {
                try { c.Hashes.Add(new HashValue { Alg = "SHA-512", Content = Convert.ToHexString(Convert.FromBase64String(s[7..])).ToLowerInvariant() }); } catch { }
            }
            c.SetProperty("winsbom:found-in", file);
            var added2 = ctx.Inventory.Add(c);
            added2.SetProperty(Props.Collector, C);
            refs[lib.Name] = added2; byName[name] = added2;
        }

        // Dependency edges from targets
        if (root.TryGetProperty("targets", out var targets))
        {
            foreach (var target in targets.EnumerateObject())
                foreach (var entry in target.Value.EnumerateObject())
                {
                    if (!refs.TryGetValue(entry.Name, out var from)) continue;
                    if (!entry.Value.TryGetProperty("dependencies", out var deps)) continue;
                    foreach (var d in deps.EnumerateObject())
                        if (refs.TryGetValue(d.Name + "/" + d.Value.GetString(), out var to) || byName.TryGetValue(d.Name, out to))
                            from.AddDependency(to.BomRef);
                }
        }
        // Packages without a parent edge hang off the project (or the folder owner)
        var owner = project ?? parent;
        var hasParent = new HashSet<string>(refs.Values.SelectMany(r => r.DependsOn));
        foreach (var c in refs.Values.Distinct())
            if (c != owner && !hasParent.Contains(c.BomRef)) owner.AddDependency(c.BomRef);
        return refs.Count;
    }

    // ---------------------------------------------------------------- packages.config

    public static int PackagesConfig(ScanContext ctx, string file, Component parent)
    {
        var doc = XDocument.Load(file);
        var n = 0;
        foreach (var p in doc.Descendants("package"))
        {
            var id = p.Attribute("id")?.Value; var ver = p.Attribute("version")?.Value;
            if (string.IsNullOrEmpty(id)) continue;
            var c = new Component { Type = ComponentTypes.Library, Name = id, Version = ver, Purl = Purl.NuGet(id, ver) };
            c.SetProperty("winsbom:found-in", file);
            ctx.Add(c, C, parent);
            n++;
        }
        return n;
    }

    // ---------------------------------------------------------------- npm

    /// <summary>package.json directly inside node_modules/&lt;name&gt; or node_modules/@scope/&lt;name&gt;.</summary>
    public static bool IsNodeModulePackageJson(string file)
    {
        var dir = Path.GetDirectoryName(file);
        if (dir == null || !Path.GetFileName(file).Equals("package.json", StringComparison.OrdinalIgnoreCase)) return false;
        var parent = Path.GetDirectoryName(dir);
        var parentName = Path.GetFileName(parent) ?? "";
        if (parentName.Equals("node_modules", StringComparison.OrdinalIgnoreCase)) return true;
        return parentName.StartsWith('@') && (Path.GetFileName(Path.GetDirectoryName(parent)) ?? "").Equals("node_modules", StringComparison.OrdinalIgnoreCase);
    }

    public static Component? NpmPackage(ScanContext ctx, string file, Component parent)
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(file), new JsonDocumentOptions { AllowTrailingCommas = true });
        var r = doc.RootElement;
        var name = r.TryGetProperty("name", out var n) ? n.GetString() : null;
        var ver = r.TryGetProperty("version", out var v) ? v.GetString() : null;
        if (string.IsNullOrEmpty(name)) return null;
        var c = new Component { Type = ComponentTypes.Library, Name = name, Version = ver, Purl = Purl.Npm(name, ver) };
        if (name.StartsWith('@')) { c.Group = name[..name.IndexOf('/')]; c.Name = name[(name.IndexOf('/') + 1)..]; }
        if (r.TryGetProperty("license", out var lic) && lic.ValueKind == JsonValueKind.String) c.Licenses.Add(lic.GetString()!);
        if (r.TryGetProperty("author", out var au)) c.Supplier = au.ValueKind == JsonValueKind.String ? au.GetString() : au.TryGetProperty("name", out var an) ? an.GetString() : null;
        c.SetProperty(Props.Path, Path.GetDirectoryName(file));
        c.SetProperty(Props.Key, $"npm|{Path.GetDirectoryName(file)}".ToLowerInvariant());
        if (r.TryGetProperty("dependencies", out var deps) && deps.ValueKind == JsonValueKind.Object)
            c.SetProperty("winsbom:npm-dependencies", string.Join(",", deps.EnumerateObject().Select(d => d.Name)));
        return ctx.Add(c, C, parent);
    }

    /// <summary>Links npm packages to their declared dependencies (resolved by node_modules lookup rules, approximated by name).</summary>
    public static void LinkNpm(Inventory inv, IEnumerable<Component> npmPackages)
    {
        var list = npmPackages.ToList();
        foreach (var c in list)
        {
            var deps = c.GetProperty("winsbom:npm-dependencies");
            if (deps == null) continue;
            var myDir = c.GetProperty(Props.Path) ?? "";
            foreach (var depName in deps.Split(','))
            {
                // nearest node_modules first: own nested, then walk upwards
                var target = list.Where(o => FullName(o) == depName)
                    .OrderByDescending(o => CommonPrefix(myDir, o.GetProperty(Props.Path) ?? "")).FirstOrDefault();
                if (target != null) c.AddDependency(target.BomRef);
            }
        }
        static string FullName(Component o) => o.Group != null ? o.Group + "/" + o.Name : o.Name;
        static int CommonPrefix(string a, string b) { var i = 0; while (i < a.Length && i < b.Length && char.ToLowerInvariant(a[i]) == char.ToLowerInvariant(b[i])) i++; return i; }
    }

    // ---------------------------------------------------------------- Python

    public static Component? PythonDistInfo(ScanContext ctx, string metadataFile, Component parent)
    {
        string? name = null, ver = null, license = null, author = null;
        var requires = new List<string>();
        foreach (var line in File.ReadLines(metadataFile))
        {
            if (line.Length == 0) break; // headers end at first blank line
            if (line.StartsWith("Name: ")) name = line[6..].Trim();
            else if (line.StartsWith("Version: ")) ver = line[9..].Trim();
            else if (line.StartsWith("License: ")) license = line[9..].Trim();
            else if (line.StartsWith("Author: ")) author = line[8..].Trim();
            else if (line.StartsWith("Requires-Dist: "))
            {
                var spec = line[15..];
                if (spec.Contains("extra ==")) continue; // optional extras
                var m = Regex.Match(spec, @"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)");
                if (m.Success) requires.Add(Purl.NormalizePypi(m.Groups[1].Value));
            }
        }
        if (name == null) return null;
        var c = new Component { Type = ComponentTypes.Library, Name = name, Version = ver, Purl = Purl.Pypi(name, ver), Supplier = author };
        if (!string.IsNullOrEmpty(license) && license.Length < 100) c.Licenses.Add(license);
        var dir = Path.GetDirectoryName(metadataFile)!;
        c.SetProperty(Props.Path, dir);
        c.SetProperty(Props.Key, $"pypi|{dir}".ToLowerInvariant());
        if (requires.Count > 0) c.SetProperty("winsbom:pypi-requires", string.Join(",", requires));
        return ctx.Add(c, C, parent);
    }

    public static void LinkPython(IEnumerable<Component> pkgs)
    {
        var list = pkgs.ToList();
        var byName = list.GroupBy(p => Purl.NormalizePypi(p.Name)).ToDictionary(g => g.Key, g => g.First());
        foreach (var c in list)
            foreach (var r in (c.GetProperty("winsbom:pypi-requires") ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries))
                if (byName.TryGetValue(r, out var t)) c.AddDependency(t.BomRef);
    }

    // ---------------------------------------------------------------- Java

    /// <summary>Reads META-INF/maven/**/pom.properties from a JAR (fat jars yield several), or MANIFEST.MF as fallback.</summary>
    public static int Jar(ScanContext ctx, string jarFile, Component parent)
    {
        using var zip = ZipFile.OpenRead(jarFile);
        var poms = zip.Entries.Where(e => e.FullName.StartsWith("META-INF/maven/", StringComparison.OrdinalIgnoreCase)
                                          && e.Name.Equals("pom.properties", StringComparison.OrdinalIgnoreCase)).ToList();
        var jarComp = new Component { Type = ComponentTypes.Library, Name = Path.GetFileName(jarFile) };
        jarComp.SetProperty(Props.Path, jarFile);
        if (ctx.Options.Hash) FileInspector.AddHashes(jarComp, jarFile);
        var n = 0;
        var coords = new List<(string G, string A, string V)>();
        foreach (var e in poms)
        {
            using var r = new StreamReader(e.Open());
            var props = ParseProperties(r.ReadToEnd());
            if (props.TryGetValue("groupId", out var g) && props.TryGetValue("artifactId", out var a))
                coords.Add((g, a, props.GetValueOrDefault("version") ?? ""));
        }
        // Primary artifact = the one whose artifactId matches the file name
        var fileStem = Path.GetFileNameWithoutExtension(jarFile);
        var primary = coords.OrderByDescending(c => fileStem.StartsWith(c.A, StringComparison.OrdinalIgnoreCase)).FirstOrDefault();
        if (primary.A != null)
        {
            jarComp.Name = primary.A; jarComp.Group = primary.G; jarComp.Version = primary.V;
            jarComp.Purl = Purl.Maven(primary.G, primary.A, primary.V);
            foreach (var l in WinSbom.Core.Compliance.LicenceResolver.PomLicences(zip, primary.G, primary.A))
                if (!jarComp.Licenses.Contains(l)) jarComp.Licenses.Add(l);
        }
        else
        {
            var mf = zip.GetEntry("META-INF/MANIFEST.MF");
            if (mf != null)
            {
                using var r = new StreamReader(mf.Open());
                var props = ParseManifest(r.ReadToEnd());
                jarComp.Version = props.GetValueOrDefault("Implementation-Version") ?? props.GetValueOrDefault("Bundle-Version");
                var title = props.GetValueOrDefault("Implementation-Title") ?? props.GetValueOrDefault("Bundle-SymbolicName");
                if (title != null) jarComp.SetProperty(Props.ProductName, title);
                jarComp.Supplier = props.GetValueOrDefault("Implementation-Vendor");
            }
        }
        var added = ctx.Add(jarComp, C, parent);
        n++;
        foreach (var (g, a, v) in coords)
        {
            if (g == primary.G && a == primary.A) continue;
            var shaded = new Component { Type = ComponentTypes.Library, Name = a, Group = g, Version = v, Purl = Purl.Maven(g, a, v) };
            shaded.SetProperty("winsbom:found-in", jarFile);
            shaded.SetProperty("winsbom:shaded", "true");
            ctx.Add(shaded, C, added);
            n++;
        }
        return n;
    }

    private static Dictionary<string, string> ParseProperties(string text)
    {
        var d = new Dictionary<string, string>();
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;
            var i = line.IndexOf('=');
            if (i > 0) d[line[..i].Trim()] = line[(i + 1)..].Trim();
        }
        return d;
    }

    private static Dictionary<string, string> ParseManifest(string text)
    {
        var d = new Dictionary<string, string>();
        foreach (var raw in text.Replace("\r", "").Split('\n'))
        {
            var i = raw.IndexOf(": ", StringComparison.Ordinal);
            if (i > 0 && !raw.StartsWith(' ')) d[raw[..i]] = raw[(i + 2)..].Trim();
        }
        return d;
    }

    // ---------------------------------------------------------------- TwinCAT projects

    private static readonly Regex LibRef = new(@"^\s*(?<name>[^,]+?)\s*,\s*(?<ver>[^\s(]+)\s*\((?<vendor>[^)]+)\)", RegexOptions.Compiled);

    public sealed record PlcLibraryReference(string Placeholder, string Library, string Version, string Vendor, string Kind);

    /// <summary>
    /// Parses library references from a TwinCAT .plcproj (MSBuild XML):
    /// PlaceholderReference/DefaultResolution, PlaceholderResolution/Resolution and LibraryReference@Include.
    /// Version "*" means "newest installed".
    /// </summary>
    public static List<PlcLibraryReference> ParsePlcProj(string file)
    {
        var doc = XDocument.Load(file);
        var result = new Dictionary<string, PlcLibraryReference>(StringComparer.OrdinalIgnoreCase);
        foreach (var el in doc.Descendants())
        {
            var local = el.Name.LocalName;
            string? placeholder = el.Attribute("Include")?.Value;
            string? spec = null; string kind;
            switch (local)
            {
                case "PlaceholderReference":
                    spec = el.Elements().FirstOrDefault(e => e.Name.LocalName == "DefaultResolution")?.Value; kind = "placeholder-default"; break;
                case "PlaceholderResolution":
                    spec = el.Elements().FirstOrDefault(e => e.Name.LocalName == "Resolution")?.Value; kind = "placeholder-pinned"; break;
                case "LibraryReference":
                    spec = placeholder; kind = "library"; break;
                default: continue;
            }
            if (spec == null) continue;
            var m = LibRef.Match(spec);
            if (!m.Success) continue;
            var key = placeholder ?? m.Groups["name"].Value;
            var r = new PlcLibraryReference(key, m.Groups["name"].Value.Trim(), m.Groups["ver"].Value.Trim(), m.Groups["vendor"].Value.Trim(), kind);
            // pinned resolution wins over default resolution
            if (!result.TryGetValue(key, out var existing) || kind == "placeholder-pinned" || existing.Kind == "placeholder-default" && kind == "library")
                result[key] = r;
        }
        return result.Values.ToList();
    }

    public static int PlcProject(ScanContext ctx, string file, Component parent)
    {
        var refs = ParsePlcProj(file);
        var proj = new Component
        {
            Type = ComponentTypes.Application,
            Name = Path.GetFileNameWithoutExtension(file),
            Description = "TwinCAT PLC project",
        };
        proj.SetProperty(Props.Path, file);
        proj.SetProperty(Props.VendorFamily, "beckhoff");
        try
        {
            var doc = XDocument.Load(file);
            var ver = doc.Descendants().FirstOrDefault(e => e.Name.LocalName == "ProjectVersion" || e.Name.LocalName == "Version")?.Value;
            if (!string.IsNullOrWhiteSpace(ver)) proj.Version = ver.Trim();
        }
        catch { }
        proj = ctx.Add(proj, C, parent);

        var installed = ctx.Shared.TryGetValue(TwinCatCollector.SharedLibrariesKey, out var o) ? (List<Component>)o : new List<Component>();
        foreach (var r in refs)
        {
            var ver = r.Version;
            string resolution = "declared";
            if (ver == "*")
            {
                var newest = installed.Where(l => l.Name.Equals(r.Library, StringComparison.OrdinalIgnoreCase)
                                                   && (l.Group ?? "").Equals(r.Vendor, StringComparison.OrdinalIgnoreCase))
                    .OrderByDescending(l => l.Version, VersionComparer.Instance).FirstOrDefault();
                if (newest != null) { proj.AddDependency(newest.BomRef); continue; }
                resolution = "newest-installed (unresolved on this machine)";
            }
            var c = new Component
            {
                Type = ComponentTypes.Library, Name = r.Library, Version = ver == "*" ? null : ver, Group = r.Vendor, Supplier = r.Vendor,
                Purl = ver == "*" ? null : Purl.Generic("twincat-plc/" + r.Vendor, r.Library, ver),
                Description = "TwinCAT PLC library reference",
            };
            c.SetProperty(Props.Key, $"plclib|{r.Vendor}|{r.Library}|{ver}".ToLowerInvariant());
            c.SetProperty("beckhoff:placeholder", r.Placeholder);
            c.SetProperty("beckhoff:reference-kind", r.Kind);
            c.SetProperty("beckhoff:resolution", resolution);
            if (r.Vendor.Contains("Beckhoff", StringComparison.OrdinalIgnoreCase)) c.SetProperty(Props.VendorFamily, "beckhoff");
            ctx.Add(c, C, proj);
        }
        return refs.Count;
    }

    public static void TsProject(ScanContext ctx, string file, Component parent)
    {
        var tc = TwinCatCollector.ReadBootConfigVersion(file); // .tsproj root carries TcVersion too
        var c = new Component { Type = ComponentTypes.Application, Name = Path.GetFileNameWithoutExtension(file), Description = "TwinCAT solution project (.tsproj)" };
        c.SetProperty(Props.Path, file);
        c.SetProperty("beckhoff:tsproj-tcversion", tc);
        c.SetProperty(Props.VendorFamily, "beckhoff");
        if (ctx.Options.Hash) FileInspector.AddHashes(c, file);
        ctx.Add(c, C, parent);
    }
}
