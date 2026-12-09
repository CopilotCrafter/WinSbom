using System.Text.Json;
using System.Text.RegularExpressions;
using WinSbom.Core.Model;
using WinSbom.Core.Util;

namespace WinSbom.Core.Collectors.Source;

/// <summary>
/// C/C++ dependency sources: vcpkg (manifest + installed status), Conan (lock, conanfile.txt/.py),
/// CMake (FetchContent, ExternalProject, CPM, find_package), git submodules and vendored libraries
/// recognised by their version headers.
/// </summary>
internal sealed class CppSource
{
    private readonly SourceContext _s;
    public CppSource(SourceContext s) { _s = s; }

    // ================================================================ vcpkg

    public void VcpkgManifest(string file)
    {
        var dir = Path.GetDirectoryName(file)!;
        using var doc = JsonDocument.Parse(File.ReadAllText(file), new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip });
        var r = doc.RootElement;
        var proj = ProjectFor(file, "C/C++ project (vcpkg manifest)", Str(r, "name"));
        proj.Version ??= Str(r, "version") ?? Str(r, "version-semver") ?? Str(r, "version-string");
        proj.SetProperty("winsbom:vcpkg-manifest", file);
        proj.SetProperty("winsbom:vcpkg-baseline", Str(r, "builtin-baseline"));

        // Installed (resolved) ports from vcpkg_installed next to the manifest or in a build folder
        var installed = new Dictionary<string, Component>(StringComparer.OrdinalIgnoreCase);
        foreach (var status in StatusFiles(dir))
            foreach (var c in VcpkgStatus(status)) installed.TryAdd(c.Name, c);

        var overrides = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (r.TryGetProperty("overrides", out var ov) && ov.ValueKind == JsonValueKind.Array)
            foreach (var o in ov.EnumerateArray())
                if (Str(o, "name") is { } on && (Str(o, "version") ?? Str(o, "version-semver") ?? Str(o, "version-string")) is { } overVer) overrides[on] = overVer;

        if (r.TryGetProperty("dependencies", out var deps) && deps.ValueKind == JsonValueKind.Array)
            foreach (var d in deps.EnumerateArray())
            {
                var dn = d.ValueKind == JsonValueKind.String ? d.GetString() : Str(d, "name");
                if (string.IsNullOrEmpty(dn)) continue;
                if (installed.TryGetValue(dn, out var inst)) { proj.AddDependency(inst.BomRef); continue; }
                var min = d.ValueKind == JsonValueKind.Object ? Str(d, "version>=") : null;
                var ver = overrides.GetValueOrDefault(dn);
                var c = Library(dn, ver, "vcpkg", file, ver != null ? "vcpkg override" : "declared");
                if (ver == null && min != null) c.SetProperty("winsbom:version-constraint", ">=" + min);
                if (d.ValueKind == JsonValueKind.Object && d.TryGetProperty("features", out var feats))
                    c.SetProperty("winsbom:vcpkg-features", string.Join(",", feats.EnumerateArray().Select(f => f.ValueKind == JsonValueKind.String ? f.GetString() : Str(f, "name"))));
                proj.AddDependency(c.BomRef);
            }
        // Transitive ports that are installed but not declared directly
        foreach (var c in installed.Values)
            if (!proj.DependsOn.Contains(c.BomRef) && !installed.Values.Any(o => o.DependsOn.Contains(c.BomRef)))
                proj.AddDependency(c.BomRef);
    }

    private IEnumerable<string> StatusFiles(string dir)
    {
        foreach (var candidate in new[] { Path.Combine(dir, "vcpkg_installed", "vcpkg", "status"), Path.Combine(dir, "installed", "vcpkg", "status") })
            if (File.Exists(candidate)) yield return candidate;
        foreach (var build in new[] { "build", "out", "cmake-build-debug", "cmake-build-release" })
        {
            var b = Path.Combine(dir, build);
            if (!Directory.Exists(b)) continue;
            IEnumerable<string> found;
            try { found = Directory.EnumerateFiles(b, "status", new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 5, IgnoreInaccessible = true }); }
            catch { continue; }
            foreach (var f in found.Where(f => f.Replace('\\', '/').EndsWith("vcpkg_installed/vcpkg/status")).Take(3)) yield return f;
        }
    }

    /// <summary>vcpkg "status" database (Debian-control style paragraphs).</summary>
    public List<Component> VcpkgStatus(string file)
    {
        var result = new Dictionary<string, Component>(StringComparer.OrdinalIgnoreCase);
        var deps = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
        foreach (var para in Regex.Split(File.ReadAllText(file).Replace("\r", ""), @"\n\s*\n"))
        {
            var f = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var line in para.Split('\n'))
            {
                var i = line.IndexOf(':');
                if (i > 0 && !line.StartsWith(' ')) f[line[..i].Trim()] = line[(i + 1)..].Trim();
            }
            if (!f.TryGetValue("Package", out var pkg) || f.ContainsKey("Feature")) continue;
            if (!f.TryGetValue("Status", out var st) || !st.EndsWith("installed") || st.Contains("not-installed")) continue;
            var ver = f.GetValueOrDefault("Version");
            var arch = f.GetValueOrDefault("Architecture");
            var key = pkg + ":" + arch;
            if (result.ContainsKey(key)) continue;
            var c = Library(pkg, ver, "vcpkg", file, "vcpkg installed");
            c.SetProperty("winsbom:vcpkg-triplet", arch);
            c.SetProperty("winsbom:vcpkg-installed-root", Path.GetDirectoryName(Path.GetDirectoryName(file)!));
            c.SetProperty("winsbom:vcpkg-port-version", f.GetValueOrDefault("Port-Version"));
            result[key] = c;
            if (f.TryGetValue("Depends", out var d))
                deps[key] = d.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .Select(x => x.Split('[')[0].Split(':')[0].Trim()).ToArray();
        }
        foreach (var (key, list) in deps)
        {
            var arch = key[(key.IndexOf(':') + 1)..];
            foreach (var dn in list)
                if (result.TryGetValue(dn + ":" + arch, out var to)) result[key].AddDependency(to.BomRef);
        }
        return result.Values.ToList();
    }

    // ================================================================ Conan

    public void ConanLock(string file)
    {
        var proj = ProjectFor(file, "Conan project");
        using var doc = JsonDocument.Parse(File.ReadAllText(file));
        var r = doc.RootElement;
        var refs = new List<(string Ref, bool Build)>();
        foreach (var (prop, build) in new[] { ("requires", false), ("build_requires", true), ("python_requires", true) })
            if (r.TryGetProperty(prop, out var arr) && arr.ValueKind == JsonValueKind.Array)
                refs.AddRange(arr.EnumerateArray().Select(e => (e.GetString() ?? "", build)));
        if (r.TryGetProperty("graph_lock", out var gl) && gl.TryGetProperty("nodes", out var nodes)) // Conan 1.x lock
            foreach (var n in nodes.EnumerateObject())
                if (Str(n.Value, "ref") is { } rf) refs.Add((rf, false));
        foreach (var (rf, build) in refs) AddConanRef(proj, rf, file, "conan.lock", build);
        _s.ConanLocked.Add(Path.GetDirectoryName(file)!);
    }

    public void ConanFileTxt(string file)
    {
        if (_s.ConanLocked.Contains(Path.GetDirectoryName(file)!)) return; // lock file is authoritative
        var proj = ProjectFor(file, "Conan project");
        string? section = null;
        foreach (var raw in File.ReadLines(file))
        {
            var line = raw.Split('#')[0].Trim();
            if (line.Length == 0) continue;
            if (line.StartsWith('[')) { section = line.Trim('[', ']').ToLowerInvariant(); continue; }
            if (section is "requires" or "tool_requires" or "build_requires" or "test_requires")
                AddConanRef(proj, line, file, "conanfile.txt", section != "requires");
        }
    }

    public void ConanFilePy(string file)
    {
        if (_s.ConanLocked.Contains(Path.GetDirectoryName(file)!)) return;
        var proj = ProjectFor(file, "Conan project");
        var text = File.ReadAllText(file);
        var rx = new Regex(@"(\w*requires)\s*(?:=|\()\s*(?:\[|\()?([^\n\]\)]*)");
        foreach (Match m in rx.Matches(text))
        {
            var build = m.Groups[1].Value is "tool_requires" or "build_requires" or "test_requires";
            foreach (Match q in Regex.Matches(m.Groups[2].Value, @"[""']([\w.+\-]+/[^""'@\s]+(?:@[^""']*)?)[""']"))
                AddConanRef(proj, q.Groups[1].Value, file, "conanfile.py", build);
        }
    }

    private void AddConanRef(Component proj, string reference, string file, string source, bool build)
    {
        // name/version[@user/channel][#rrev][%timestamp]
        var r = reference.Split('#')[0].Split('%')[0].Trim();
        var at = r.IndexOf('@');
        if (at > 0) r = r[..at];
        var slash = r.IndexOf('/');
        if (slash <= 0) return;
        var name = r[..slash];
        var ver = r[(slash + 1)..];
        if (ver.StartsWith('[')) ver = DotNetSource.LowerBound(ver.Replace(">=", "").Replace("~", "").Replace("^", "")) ?? ver;
        var c = Library(name, ver, "conan", file, source);
        if (build) c.SetProperty("winsbom:dependency-scope", "build-only");
        proj.AddDependency(c.BomRef);
    }

    // ================================================================ CMake

    public void CMake(string file)
    {
        var text = StripCMakeComments(File.ReadAllText(file));
        Component? proj = null;
        Component P()
        {
            if (proj != null) return proj;
            proj = ProjectFor(file, "CMake project", CMakeProjectName(text));
            if (Regex.Match(text, @"\bproject\s*\([^)]*\bVERSION\s+([\d.]+)", RegexOptions.IgnoreCase) is { Success: true } pv) proj.Version ??= pv.Groups[1].Value;
            return proj;
        }

        foreach (Match m in Regex.Matches(text, @"\b(FetchContent_Declare|ExternalProject_Add)\s*\(([^)]*)\)", RegexOptions.IgnoreCase))
        {
            var args = Tokens(m.Groups[2].Value);
            if (args.Count == 0) continue;
            var name = args[0];
            var url = Arg(args, "GIT_REPOSITORY") ?? Arg(args, "URL");
            var tag = Arg(args, "GIT_TAG") ?? Arg(args, "SVN_REVISION");
            AddRemote(P(), name, url, tag, file, m.Groups[1].Value);
        }
        foreach (Match m in Regex.Matches(text, @"\bCPMAddPackage\s*\(([^)]*)\)", RegexOptions.IgnoreCase))
        {
            var args = Tokens(m.Groups[1].Value);
            if (args.Count == 0) continue;
            if (args.Count == 1 || !args.Any(a => a is "NAME" or "GITHUB_REPOSITORY" or "GIT_REPOSITORY" or "URL"))
            {
                // CPMAddPackage("gh:fmtlib/fmt#7.1.3") / "uri@version"
                var s = args[0];
                var mm = Regex.Match(s, @"^(?:gh:|gl:|bb:)?([\w.\-]+)/([\w.\-]+?)(?:@([\w.\-]+))?(?:#([\w.\-]+))?$");
                if (!mm.Success) continue;
                var url = s.StartsWith("gh:") ? $"https://github.com/{mm.Groups[1].Value}/{mm.Groups[2].Value}" : null;
                AddRemote(P(), mm.Groups[2].Value, url, mm.Groups[4].Success ? mm.Groups[4].Value : mm.Groups[3].Value, file, "CPMAddPackage");
            }
            else
            {
                var gh = Arg(args, "GITHUB_REPOSITORY");
                var url = gh != null ? "https://github.com/" + gh : Arg(args, "GIT_REPOSITORY") ?? Arg(args, "URL");
                var name = Arg(args, "NAME") ?? (gh?.Split('/').Last() ?? "unknown");
                AddRemote(P(), name, url, Arg(args, "GIT_TAG") ?? Arg(args, "VERSION"), file, "CPMAddPackage");
            }
        }
        foreach (Match m in Regex.Matches(text, @"\bfind_package\s*\(\s*([\w.\-]+)(?:\s+([\d][\w.\-]*))?", RegexOptions.IgnoreCase))
        {
            var name = m.Groups[1].Value;
            if (name.StartsWith("Python", StringComparison.OrdinalIgnoreCase) || name is "Threads" or "PkgConfig" or "Git" or "Doxygen") continue;
            var c = Library(name, null, "cmake", file, "find_package");
            c.SetProperty(Props.Key, $"cmake-find|{name}".ToLowerInvariant());
            if (m.Groups[2].Success) c.SetProperty("winsbom:version-constraint", ">=" + m.Groups[2].Value);
            c.SetProperty("winsbom:resolution", "resolved at configure time (system or package manager) — see vcpkg/Conan entries or vendored headers for the exact version");
            P().AddDependency(c.BomRef);
        }
    }

    private void AddRemote(Component proj, string name, string? url, string? tag, string file, string how)
    {
        string? version = null;
        if (!string.IsNullOrEmpty(tag) && !Regex.IsMatch(tag, "^[0-9a-f]{40}$"))
            version = Regex.Replace(tag, @"^(v|release-|rel-|version-)", "", RegexOptions.IgnoreCase);
        else if (url != null && Regex.Match(url, @"[\-_/v](\d+(?:\.\d+){1,3})(?:\.tar|\.zip|\.tgz|/|$)") is { Success: true } um)
            version = um.Groups[1].Value;
        var gh = url != null ? Regex.Match(url, @"github\.com[:/]([\w.\-]+)/([\w.\-]+?)(?:\.git)?(?:/|$)") : Match.Empty;
        // "json" alone is ambiguous; the repository (nlohmann/json) identifies the library
        var libName = gh.Success && KnownLibraries.Find(gh.Groups[1].Value + "/" + gh.Groups[2].Value) is { } byRepo ? byRepo.Name : name;
        var c = Library(libName, version, "remote", file, how);
        if (libName != name) c.SetProperty("winsbom:cmake-name", name);
        if (gh.Success) c.Purl = Purl.Build("github", gh.Groups[1].Value.ToLowerInvariant(), gh.Groups[2].Value.ToLowerInvariant(), tag ?? version);
        c.SetProperty("winsbom:source-url", url);
        if (tag != null) c.SetProperty("winsbom:git-ref", tag);
        proj.AddDependency(c.BomRef);
    }

    /// <summary>Removes CMake comments (# line and #[[ block ]]) but keeps '#' inside quoted strings ("gh:fmtlib/fmt#10.1.1").</summary>
    private static string StripCMakeComments(string t)
    {
        t = Regex.Replace(t, @"#\[(=*)\[.*?\]\1\]", "", RegexOptions.Singleline);
        var sb = new System.Text.StringBuilder(t.Length);
        var inQuote = false;
        for (var i = 0; i < t.Length; i++)
        {
            var ch = t[i];
            if (ch == '\\' && i + 1 < t.Length) { sb.Append(ch).Append(t[++i]); continue; }
            if (ch == '"') inQuote = !inQuote;
            if (ch == '#' && !inQuote) { while (i < t.Length && t[i] != '\n') i++; sb.Append('\n'); continue; }
            if (ch == '\n') inQuote = false;
            sb.Append(ch);
        }
        return sb.ToString();
    }

    private static string? CMakeProjectName(string t) =>
        Regex.Match(t, @"\bproject\s*\(\s*([\w.\-]+)", RegexOptions.IgnoreCase) is { Success: true } m ? m.Groups[1].Value : null;

    private static List<string> Tokens(string s) =>
        Regex.Matches(s, @"""([^""]*)""|(\S+)").Select(m => m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value).ToList();

    private static string? Arg(List<string> args, string key)
    {
        var i = args.FindIndex(a => a.Equals(key, StringComparison.OrdinalIgnoreCase));
        return i >= 0 && i + 1 < args.Count ? args[i + 1] : null;
    }

    // ================================================================ git submodules

    public void GitModules(string file)
    {
        var root = Path.GetDirectoryName(file)!;
        string? path = null, url = null;
        void Flush()
        {
            if (path == null) return;
            var (sha, tag) = SubmoduleHead(root, path);
            var name = url != null ? Path.GetFileNameWithoutExtension(url.TrimEnd('/')) : Path.GetFileName(path);
            var version = tag != null ? Regex.Replace(tag, @"^(v|release-)", "", RegexOptions.IgnoreCase) : sha?[..Math.Min(12, sha.Length)];
            var c = Library(name, version, "git-submodule", file, "git submodule");
            c.SetProperty(Props.Path, Path.Combine(root, path));
            c.SetProperty("winsbom:source-url", url);
            c.SetProperty("winsbom:git-commit", sha);
            c.SetProperty("winsbom:git-tag", tag);
            var gh = url != null ? Regex.Match(url, @"github\.com[:/]([\w.\-]+)/([\w.\-]+?)(?:\.git)?/?$") : Match.Empty;
            if (gh.Success) c.Purl = Purl.Build("github", gh.Groups[1].Value.ToLowerInvariant(), gh.Groups[2].Value.ToLowerInvariant(), tag ?? sha);
            _s.Owner.AddDependency(c.BomRef);
            _s.Submodules.Add(Path.GetFullPath(Path.Combine(root, path)));
            path = null; url = null;
        }
        foreach (var raw in File.ReadLines(file))
        {
            var line = raw.Trim();
            if (line.StartsWith("[submodule")) { Flush(); continue; }
            var eq = line.IndexOf('=');
            if (eq < 0) continue;
            var k = line[..eq].Trim(); var v = line[(eq + 1)..].Trim();
            if (k == "path") path = v; else if (k == "url") url = v;
        }
        Flush();
    }

    /// <summary>Checked-out commit of a submodule and a tag pointing at it, read from .git files (no git needed).</summary>
    private static (string? Sha, string? Tag) SubmoduleHead(string repoRoot, string subPath)
    {
        try
        {
            var gitDir = Path.Combine(repoRoot, ".git", "modules", subPath.Replace('/', Path.DirectorySeparatorChar));
            var dotGit = Path.Combine(repoRoot, subPath, ".git");
            if (File.Exists(dotGit))
            {
                var line = File.ReadAllText(dotGit).Trim();
                if (line.StartsWith("gitdir:")) gitDir = Path.GetFullPath(Path.Combine(repoRoot, subPath, line[7..].Trim()));
            }
            else if (Directory.Exists(dotGit)) gitDir = dotGit;
            var headFile = Path.Combine(gitDir, "HEAD");
            if (!File.Exists(headFile)) return (null, null);
            var head = File.ReadAllText(headFile).Trim();
            if (head.StartsWith("ref:"))
            {
                var refFile = Path.Combine(gitDir, head[4..].Trim().Replace('/', Path.DirectorySeparatorChar));
                head = File.Exists(refFile) ? File.ReadAllText(refFile).Trim() : head;
            }
            string? tag = null;
            var packed = Path.Combine(gitDir, "packed-refs");
            if (File.Exists(packed))
            {
                string? lastTag = null;
                foreach (var l in File.ReadLines(packed))
                {
                    if (l.StartsWith('^') && lastTag != null && l[1..].Trim() == head) { tag = lastTag; break; } // peeled annotated tag
                    lastTag = null;
                    var parts = l.Split(' ');
                    if (parts.Length == 2 && parts[1].StartsWith("refs/tags/"))
                    {
                        if (parts[0] == head) { tag = parts[1][10..]; break; }
                        lastTag = parts[1][10..];
                    }
                }
            }
            var tagsDir = Path.Combine(gitDir, "refs", "tags");
            if (tag == null && Directory.Exists(tagsDir))
                foreach (var t in Directory.EnumerateFiles(tagsDir, "*", SearchOption.AllDirectories))
                    if (File.ReadAllText(t).Trim() == head) { tag = Path.GetRelativePath(tagsDir, t).Replace('\\', '/'); break; }
            return (Regex.IsMatch(head, "^[0-9a-f]{40}$") ? head : null, tag);
        }
        catch { return (null, null); }
    }

    // ================================================================ vendored headers

    public void Header(string file)
    {
        if (_s.Libs.Lookup(Path.GetDirectoryName(file)!) != null) return; // inside a library folder already listed
        var fn = Path.GetFileName(file);
        string text;
        try
        {
            var fi = new FileInfo(file);
            if (fi.Length > 2_000_000) return;
            text = File.ReadAllText(file);
        }
        catch { return; }
        foreach (var rule in KnownLibraries.Headers.Where(h => h.FileName.Equals(fn, StringComparison.OrdinalIgnoreCase)))
        {
            string? ver;
            try { ver = rule.Extract(text); } catch { ver = null; }
            if (string.IsNullOrEmpty(ver)) continue;
            var lib = KnownLibraries.Find(rule.Lib)!;
            var c = Library(lib.Name, ver, "vendored", file, "version header");
            c.SetProperty(Props.Key, $"cpp-vendored|{lib.Name}|{ver}".ToLowerInvariant());
            c.AddProperty("winsbom:detected-from", file);
            c.Description ??= "Vendored / bundled C/C++ library detected from its version header";
            _s.Owner.AddDependency(c.BomRef);
            return;
        }
    }

    // ================================================================ helpers

    private Component ProjectFor(string file, string description, string? name = null)
    {
        var dir = Path.GetDirectoryName(file)!;
        if (_s.CppProjects.TryGetValue(dir, out var existing))
        {
            if (name != null && existing.Name == Path.GetFileName(dir)) existing.Name = name; // prefer a real project name
            return existing;
        }
        var c = new Component { Type = ComponentTypes.Application, Name = name ?? Path.GetFileName(dir), Description = description };
        c.SetProperty(Props.Path, dir);
        c.SetProperty(Props.Key, $"cpp-project|{dir}".ToLowerInvariant());
        c.SetProperty("winsbom:own-component", "true");
        c.SetProperty("winsbom:language", "C/C++");
        c = _s.Add(c, _s.Owner);
        _s.CppProjects[dir] = c;
        return c;
    }

    /// <summary>A C/C++ library; known libraries get the NVD CPE so CVE matching works.</summary>
    private Component Library(string name, string? version, string ecosystem, string declaredIn, string source)
    {
        var known = KnownLibraries.Find(name);
        var c = new Component
        {
            Type = ComponentTypes.Library,
            Name = name,
            Version = string.IsNullOrWhiteSpace(version) ? null : version,
        };
        c.Purl = ecosystem switch
        {
            "conan" => Purl.Build("conan", null, name, c.Version),
            "vcpkg" => Purl.Generic("vcpkg", name, c.Version),
            _ => null,
        };
        if (known != null && c.Version != null && _s.Options.GenerateCpe)
        {
            var v = c.Version;
            if (ecosystem == "vcpkg") v = Regex.Replace(v, @"#\d+$", ""); // port-version suffix
            c.Cpe = Cpe.Build("a", known.CpeVendor, known.CpeProduct, v);
            c.SetProperty(Props.CpeSource, "mapped");
            c.SetProperty("winsbom:known-library", known.Name);
        }
        c.SetProperty("winsbom:ecosystem", ecosystem);
        c.SetProperty("winsbom:declared-in", declaredIn);
        c.SetProperty("winsbom:version-source", source);
        c.SetProperty("winsbom:language", "C/C++");
        if (c.Version == null) c.SetProperty(Props.Key, $"{ecosystem}-unresolved|{name}".ToLowerInvariant());
        else if (c.Purl == null) c.SetProperty(Props.Key, $"cpp|{ecosystem}|{name}|{c.Version}".ToLowerInvariant());
        return _s.Add(c, null);
    }

    private static string? Str(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
}
