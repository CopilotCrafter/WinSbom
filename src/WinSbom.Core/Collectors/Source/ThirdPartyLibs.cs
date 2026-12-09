using System.Text.RegularExpressions;
using WinSbom.Core.Model;
using WinSbom.Core.Util;

namespace WinSbom.Core.Collectors.Source;

/// <summary>
/// Turns a third-party folder (an include/lib directory, or a child of ThirdParty/, external/, ...) into one
/// library component: name and version from the folder name, known version headers, generic *_VERSION macros,
/// VERSION files, CMake project() or bundled DLL version resources.
/// </summary>
internal sealed class ThirdPartyLibs
{
    /// <summary>Folder names that hold third-party code.</summary>
    public static readonly HashSet<string> Containers = new(StringComparer.OrdinalIgnoreCase)
    {
        "third_party", "thirdparty", "third-party", "3rdparty", "3rd_party", "3rd-party", "external", "externals", "extern",
        "vendor", "vendors", "deps", "dependencies", "contrib", "ext", "libraries", "packages_native", "sdk", "sdks",
    };

    /// <summary>Folder names that are layout, not a library name (walk up past them).</summary>
    private static readonly HashSet<string> Generic = new(StringComparer.OrdinalIgnoreCase)
    {
        "include", "includes", "inc", "lib", "libs", "lib32", "lib64", "bin", "bin32", "bin64", "x64", "x86", "win32", "win64",
        "amd64", "arm64", "release", "debug", "relwithdebinfo", "minsizerel", "native", "src", "source", "sources", "build",
        "dist", "out", "static", "shared", "dll", "dlls", "msvc", "windows", "win", "cpp", "c++", "api", "headers", "public", "staticlib",
    };

    private static readonly Regex NameVersion = new(@"^(?<name>[A-Za-z][A-Za-z0-9+]*?(?:[-_.][A-Za-z][A-Za-z0-9+]*?)*)[-_ .]?v?(?<ver>\d+(?:[._]\d+){1,3}(?:[-.]?[A-Za-z]+\d*)?)$", RegexOptions.Compiled);
    private static readonly Regex VersionOnly = new(@"^v?\d+(?:[._]\d+){1,3}[\w.\-]*$", RegexOptions.Compiled);
    // vc15, v143, msvc2019, vs2022, lib64-msvc-14.3, lib32-msvc-14.2, msvc-14.3, x64-vc143
    private static readonly Regex ToolsetDir = new(@"^((lib|bin)(32|64)?[-_])?((x64|x86|win32|win64)[-_])?(vc|v|msvc|vs)[-_]?\d+([._]\d+)?$", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex GenericMacro = new(@"#\s*define\s+([A-Z][A-Z0-9_]*?VERSION(?:_STR(?:ING)?|_TEXT)?)\s+""v?(\d+\.\d+(?:\.\d+){0,2}[\w.\-]*)""", RegexOptions.Compiled);

    private readonly SourceContext _s;
    private readonly Dictionary<string, Component?> _byRoot = new(StringComparer.OrdinalIgnoreCase);

    public ThirdPartyLibs(SourceContext s) { _s = s; }

    /// <summary>Library roots registered so far (vendored-header detection skips files inside them).</summary>
    public IEnumerable<string> Roots => _byRoot.Where(kv => kv.Value != null).Select(kv => kv.Key);

    public Component? Lookup(string dir)
    {
        var full = Norm(dir);
        foreach (var (root, c) in _byRoot)
            if (c != null && (full.Equals(root, StringComparison.OrdinalIgnoreCase) || full.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)))
                return c;
        return null;
    }

    /// <summary>
    /// Component for the library that owns <paramref name="dir"/> (e.g. ThirdParty\opencv-4.5.1\build\include → opencv 4.5.1).
    /// Returns null for the project's own folders.
    /// </summary>
    public Component? ForDirectory(string dir, string projectDir, string how)
    {
        if (!Directory.Exists(dir)) return null;
        var (root, versionFromPath) = LibraryRoot(Norm(dir));
        if (root == null) return null;
        if (IsOwnCode(root, projectDir)) return null;
        return ForRoot(root, versionFromPath, how);
    }

    public Component? ForRoot(string root, string? versionFromPath, string how)
    {
        root = Norm(root);
        if (_byRoot.TryGetValue(root, out var cached)) { cached?.AddProperty("winsbom:referenced-as", how); return cached; }

        var folder = Path.GetFileName(root);
        string name = folder; string? version = versionFromPath; string versionSource = versionFromPath != null ? "folder name" : "";
        var m = NameVersion.Match(folder);
        if (m.Success)
        {
            name = m.Groups["name"].Value;
            version ??= NormalizeVersion(m.Groups["ver"].Value);
            versionSource = "folder name";
        }

        // Look inside for something more authoritative
        var known = KnownLibraries.Find(name);
        var (hdrLib, hdrVer, hdrFile) = ScanForVersion(root, known?.Name);
        if (hdrVer != null)
        {
            if (hdrLib != null)
            {
                // a known version header is authoritative
                known ??= KnownLibraries.Find(hdrLib);
                if (known != null && known.Name == hdrLib) { version = hdrVer; versionSource = "header " + Path.GetFileName(hdrFile); }
            }
            else if (version == null)
            {
                version = hdrVer; versionSource = "header macro in " + Path.GetFileName(hdrFile);
            }
        }
        if (version == null)
        {
            var (v, src) = VersionFiles(root);
            if (v != null) { version = v; versionSource = src!; }
        }

        var c = new Component
        {
            Type = ComponentTypes.Library,
            Name = known?.Name ?? name,
            Version = version,
            Description = "Third-party C/C++ library in " + root,
        };
        if (known != null && version != null && _s.Options.GenerateCpe)
        {
            c.Cpe = Cpe.Build("a", known.CpeVendor, known.CpeProduct, version);
            c.SetProperty(Props.CpeSource, "mapped");
            c.SetProperty("winsbom:known-library", known.Name);
        }
        c.SetProperty(Props.Path, root);
        c.SetProperty(Props.Key, $"cpp-lib|{root}".ToLowerInvariant());
        c.SetProperty("winsbom:ecosystem", "vendored");
        c.SetProperty("winsbom:language", "C/C++");
        c.SetProperty("winsbom:version-source", version != null ? versionSource : "unknown – add a VERSION file or use vcpkg/Conan");
        if (hdrFile != null) c.SetProperty("winsbom:detected-from", hdrFile);
        c.AddProperty("winsbom:referenced-as", how);
        AddBinaries(c, root);
        c = _s.Add(c, null);
        _byRoot[root] = c;
        return c;
    }

    /// <summary>Walks up from an include/lib dir past layout folders (include, lib, x64, Release, vc143, 4.5.1 …) to the library folder.</summary>
    public (string? Root, string? Version) LibraryRoot(string dir)
    {
        string? version = null;
        var d = new DirectoryInfo(dir);
        while (d != null)
        {
            var n = d.Name;
            if (Containers.Contains(n)) return (null, null); // pointed at the container itself
            if (Generic.Contains(n) || ToolsetDir.IsMatch(n)) { d = d.Parent; continue; }
            if (VersionOnly.IsMatch(n)) { version ??= NormalizeVersion(n); d = d.Parent; continue; }
            // "opencv2" / "boost" sub-folders under include are namespaces of the parent library
            if (d.Parent != null && Generic.Contains(d.Parent.Name) && d.Parent.Name.StartsWith("inc", StringComparison.OrdinalIgnoreCase)) { d = d.Parent; continue; }
            return (d.FullName, version);
        }
        return (null, null);
    }

    private bool IsOwnCode(string root, string projectDir)
    {
        var r = Norm(root); var p = Norm(projectDir);
        // the project folder itself, or one of its parents (solution folder / repo root)
        if (p.Equals(r, StringComparison.OrdinalIgnoreCase) || p.StartsWith(r + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)) return true;
        // anything under a third-party container is third-party
        if (InContainer(r)) return false;
        // folders inside the source tree that contain project files are own code (other projects of the solution)
        if (r.StartsWith(Norm(_s.Root), StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                if (Directory.EnumerateFiles(r, "*.vcxproj", SearchOption.TopDirectoryOnly).Any()
                    || Directory.EnumerateFiles(r, "*.csproj", SearchOption.TopDirectoryOnly).Any()) return true;
            }
            catch { }
            // folders with lots of own sources but no recognisable library: treat as own code unless named like a library
            return !NameVersion.IsMatch(Path.GetFileName(r)) && KnownLibraries.Find(Path.GetFileName(r)) == null && !HasBinaries(r);
        }
        return false; // outside the tree (C:\Libs\..., $(BOOST_ROOT)) = third-party
    }

    public static bool InContainer(string path)
    {
        foreach (var part in path.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar))
            if (Containers.Contains(part)) return true;
        return false;
    }

    private (string? Lib, string? Version, string? File) ScanForVersion(string root, string? expectedLib)
    {
        string? genericVer = null, genericFile = null;
        foreach (var f in Files(root, 6, 4000, new[] { ".h", ".hpp", ".hxx", ".hh", ".inc" }))
        {
            var fn = Path.GetFileName(f);
            if (KnownLibraries.HeaderFileNames.Contains(fn))
            {
                string text;
                try { if (new FileInfo(f).Length > 2_000_000) continue; text = File.ReadAllText(f); } catch { continue; }
                foreach (var rule in KnownLibraries.Headers.Where(h => h.FileName.Equals(fn, StringComparison.OrdinalIgnoreCase)))
                {
                    string? v; try { v = rule.Extract(text); } catch { v = null; }
                    if (v == null) continue;
                    if (expectedLib == null || rule.Lib == expectedLib) return (rule.Lib, v, f);
                }
            }
            if (genericVer == null && fn.Contains("version", StringComparison.OrdinalIgnoreCase) || genericVer == null && fn.Contains("config", StringComparison.OrdinalIgnoreCase))
            {
                try
                {
                    var m = GenericMacro.Match(File.ReadAllText(f));
                    if (m.Success) { genericVer = m.Groups[2].Value; genericFile = f; }
                }
                catch { }
            }
        }
        if (genericVer == null)
        {
            // last resort: any header at the top two levels with a *_VERSION "x.y" macro
            foreach (var f in Files(root, 2, 200, new[] { ".h", ".hpp" }))
            {
                try
                {
                    var m = GenericMacro.Match(File.ReadAllText(f));
                    if (m.Success) { genericVer = m.Groups[2].Value; genericFile = f; break; }
                }
                catch { }
            }
        }
        return (null, genericVer, genericFile);
    }

    private static (string? Version, string? Source) VersionFiles(string root)
    {
        foreach (var n in new[] { "VERSION", "VERSION.txt", "version.txt", "Version.txt", "VERSION.md" })
        {
            var f = Path.Combine(root, n);
            if (!File.Exists(f)) continue;
            var m = Regex.Match(File.ReadAllText(f), @"\d+\.\d+(?:\.\d+){0,2}[\w.\-]*");
            if (m.Success) return (m.Value, n);
        }
        var cm = Path.Combine(root, "CMakeLists.txt");
        if (File.Exists(cm) && Regex.Match(File.ReadAllText(cm), @"\bproject\s*\([^)]*\bVERSION\s+([\d.]+)", RegexOptions.IgnoreCase) is { Success: true } pm)
            return (pm.Groups[1].Value, "CMakeLists.txt project()");
        var ac = Path.Combine(root, "configure.ac");
        if (File.Exists(ac) && Regex.Match(File.ReadAllText(ac), @"AC_INIT\(\s*\[?[^,\]]+\]?\s*,\s*\[?([\d.]+)") is { Success: true } am)
            return (am.Groups[1].Value, "configure.ac");
        return (null, null);
    }

    private void AddBinaries(Component c, string root)
    {
        var bins = Files(root, 5, 2000, new[] { ".dll", ".lib", ".a", ".so" }).ToList();
        if (bins.Count == 0) return;
        c.SetProperty("winsbom:binaries", string.Join(";", bins.Take(40).Select(b => Path.GetRelativePath(root, b))));
        if (c.Version != null) return;
        // version resource of a bundled DLL (Windows only)
        foreach (var dll in bins.Where(b => b.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)).Take(20))
        {
            var pe = FileInspector.Inspect(dll, false);
            var v = pe.ProductVersion ?? pe.FileVersion;
            if (v != null && VersionComparer.IsVersionLike(v))
            {
                c.Version = VersionComparer.Clean(v);
                c.Supplier ??= pe.CompanyName;
                c.SetProperty("winsbom:version-source", "DLL version resource " + Path.GetFileName(dll));
                break;
            }
        }
    }

    private static bool HasBinaries(string root) => Files(root, 3, 500, new[] { ".dll", ".lib" }).Any();

    internal static IEnumerable<string> Files(string root, int maxDepth, int maxFiles, string[] exts)
    {
        var q = new Queue<(string, int)>();
        q.Enqueue((root, 0));
        var n = 0;
        while (q.Count > 0)
        {
            var (d, depth) = q.Dequeue();
            string[] files, dirs;
            try { files = Directory.GetFiles(d); dirs = Directory.GetDirectories(d); } catch { continue; }
            foreach (var f in files)
                if (exts.Any(e => f.EndsWith(e, StringComparison.OrdinalIgnoreCase)))
                {
                    if (++n > maxFiles) yield break;
                    yield return f;
                }
            if (depth < maxDepth)
                foreach (var s in dirs)
                {
                    var nm = Path.GetFileName(s);
                    if (nm.StartsWith('.') || nm is "test" or "tests" or "doc" or "docs" or "examples" or "samples") continue;
                    q.Enqueue((s, depth + 1));
                }
        }
    }

    public static string NormalizeVersion(string v)
    {
        v = v.TrimStart('v', 'V');
        // boost_1_82_0 style: only digits and underscores → dots
        if (Regex.IsMatch(v, @"^\d+(_\d+)+$")) v = v.Replace('_', '.');
        return v;
    }

    public static string Norm(string p)
    {
        try { return Path.GetFullPath(p).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar); }
        catch { return p; }
    }
}
