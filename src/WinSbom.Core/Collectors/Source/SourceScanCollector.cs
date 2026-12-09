using WinSbom.Core.Model;

namespace WinSbom.Core.Collectors.Source;

/// <summary>Shared state while scanning one source tree.</summary>
internal sealed class SourceContext
{
    public SourceContext(ScanContext ctx, string root, Component owner) { Ctx = ctx; Root = root; Owner = owner; }

    public ScanContext Ctx { get; }
    public ScanOptions Options => Ctx.Options;
    public string Root { get; }
    public Component Owner { get; }
    public Dictionary<string, Component> Projects { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, Component> CppProjects { get; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> SolutionRefs { get; } = new();
    public HashSet<string> Handled { get; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> ConanLocked { get; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> Submodules { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, string> ProjectSolutionDir { get; } = new(StringComparer.OrdinalIgnoreCase);
    public ThirdPartyLibs Libs { get; set; } = null!;
    public CppMsBuild MsBuild { get; set; } = null!;

    public string? SolutionDirFor(string projFile) => ProjectSolutionDir.GetValueOrDefault(Path.GetFullPath(projFile));

    public void Log(string s) => Ctx.Log(s);

    /// <summary>Adds a component; with a parent the parent gets the edge, without one the caller links it.</summary>
    public Component Add(Component c, Component? parent)
    {
        c.SetProperty(Props.Collector, "source-scan");
        var added = Ctx.Inventory.Add(c);
        parent?.AddDependency(added.BomRef);
        return added;
    }

    /// <summary>Component for a project file (created on first reference so references can point forward).</summary>
    public Component Project(string projFile)
    {
        var full = Path.GetFullPath(projFile);
        if (Projects.TryGetValue(full, out var c)) return c;
        c = new Component
        {
            Type = ComponentTypes.Application,
            Name = Path.GetFileNameWithoutExtension(full),
            Description = Path.GetExtension(full).ToLowerInvariant() switch
            {
                ".vcxproj" => "Visual C++ project",
                ".vbproj" => "VB.NET project",
                ".fsproj" => "F# project",
                _ => "C# project",
            },
        };
        c.SetProperty(Props.Path, full);
        c.SetProperty(Props.Key, $"project|{full}".ToLowerInvariant());
        c.SetProperty("winsbom:own-component", "true");
        c = Add(c, null);
        Projects[full] = c;
        return c;
    }
}

/// <summary>
/// Source-code SBOM for C#/.NET and C/C++ trees (<see cref="ScanOptions.SourcePaths"/>).
/// Reads build manifests only; nothing is compiled or executed and the network is not used.
/// </summary>
public sealed class SourceScanCollector : ICollector
{
    private static readonly HashSet<string> SkipDirs = new(StringComparer.OrdinalIgnoreCase)
    {
        ".git", ".vs", ".vscode", ".idea", "bin", "obj", "node_modules", "packages", "TestResults",
        "vcpkg_installed", "buildtrees", "downloads", "ipch", "_deps", "CMakeFiles",
    };

    /// <summary>Folders that are only skipped when they actually contain build output (they can also hold projects).</summary>
    private static readonly HashSet<string> MaybeOutput = new(StringComparer.OrdinalIgnoreCase)
    { "build", "out", "x64", "x86", "Win32", "ARM64", "Debug", "Release", "RelWithDebInfo", "MinSizeRel" };

    private static readonly string[] OutputMarkers = { ".obj", ".pdb", ".ilk", ".idb", ".iobj", ".ipdb", ".lastbuildstate", ".tlog", ".pch", ".exp" };
    private static readonly string[] ProjectMarkers = { ".sln", ".vcxproj", ".csproj", ".vbproj", ".fsproj" };

    /// <summary>True for build output folders (CMake build trees, MSBuild intermediate/output dirs).</summary>
    public static bool IsBuildOutput(string dir, string name)
    {
        if (SkipDirs.Contains(name) || name.StartsWith("cmake-build-", StringComparison.OrdinalIgnoreCase)) return true;
        if (!MaybeOutput.Contains(name)) return false;
        try
        {
            if (File.Exists(Path.Combine(dir, "CMakeCache.txt"))) return true;
            var files = Directory.GetFiles(dir);
            if (files.Any(f => OutputMarkers.Any(m => f.EndsWith(m, StringComparison.OrdinalIgnoreCase)))) return true;
            if (Directory.GetDirectories(dir).Any(d => d.EndsWith(".tlog", StringComparison.OrdinalIgnoreCase))) return true;
            var hasProjects = files.Any(f => ProjectMarkers.Any(m => f.EndsWith(m, StringComparison.OrdinalIgnoreCase))
                                             || Path.GetFileName(f) is "CMakeLists.txt" or "vcpkg.json" or "conanfile.txt" or "conanfile.py");
            // Debug/Release/x64 without any project files = output; build/out without markers may hold sources or vcpkg_installed
            return !hasProjects && name is not ("build" or "out");
        }
        catch { return true; }
    }

    private static readonly string[] ProjectExtensions = { ".csproj", ".vbproj", ".fsproj", ".vcxproj" };

    public string Name => "source-scan";
    public bool IsSupported => true;

    public void Collect(ScanContext ctx)
    {
        if (ctx.Options.SourcePaths.Count == 0) { ctx.Log($"[{Name}] no source folders (use --source)"); return; }
        foreach (var p in ctx.Options.SourcePaths)
        {
            string root;
            try { root = Path.GetFullPath(p).TrimEnd('\\', '/'); } catch { continue; }
            if (!Directory.Exists(root)) { ctx.Log($"[{Name}] not found: {p}"); continue; }

            Component owner;
            if (ctx.Options.SourceOnly && ctx.Options.SourcePaths.Count == 1)
            {
                owner = ctx.Inventory.Root; // the source tree itself is the SBOM subject
            }
            else
            {
                owner = new Component { Type = ComponentTypes.Application, Name = Path.GetFileName(root), Description = "Source tree " + root };
                owner.SetProperty(Props.Path, root);
                owner.SetProperty(Props.Key, $"source-root|{root}".ToLowerInvariant());
                owner.SetProperty("winsbom:own-component", "true");
                owner = ctx.Add(owner, Name);
            }
            ScanTree(ctx, root, owner);
        }
    }

    private void ScanTree(ScanContext ctx, string root, Component owner)
    {
        ctx.Log($"[{Name}] scanning {root}");
        var s = new SourceContext(ctx, root, owner);
        s.Libs = new ThirdPartyLibs(s);
        s.MsBuild = new CppMsBuild(s, s.Libs);
        var net = new DotNetSource(s);
        var cpp = new CppSource(s);

        var files = Walk(root, ctx).ToList();
        string Fn(string f) => Path.GetFileName(f);
        bool Ext(string f, params string[] e) => e.Any(x => f.EndsWith(x, StringComparison.OrdinalIgnoreCase));

        // Order matters: solutions/projects first, lock files before plain manifests.
        foreach (var f in files.Where(f => Ext(f, ".sln"))) Try(ctx, f, () => net.Solution(f));
        foreach (var f in files.Where(f => Ext(f, ProjectExtensions))) Try(ctx, f, () => net.Project(f));
        foreach (var f in files.Where(f => Fn(f).Equals("packages.config", StringComparison.OrdinalIgnoreCase) && !s.Handled.Contains(f)))
            Try(ctx, f, () => net.PackagesConfig(f, owner));

        foreach (var f in files.Where(f => Fn(f).Equals("vcpkg.json", StringComparison.OrdinalIgnoreCase))) Try(ctx, f, () => cpp.VcpkgManifest(f));
        foreach (var f in files.Where(f => Fn(f).Equals("conan.lock", StringComparison.OrdinalIgnoreCase))) Try(ctx, f, () => cpp.ConanLock(f));
        foreach (var f in files.Where(f => Fn(f).Equals("conanfile.txt", StringComparison.OrdinalIgnoreCase))) Try(ctx, f, () => cpp.ConanFileTxt(f));
        foreach (var f in files.Where(f => Fn(f).Equals("conanfile.py", StringComparison.OrdinalIgnoreCase))) Try(ctx, f, () => cpp.ConanFilePy(f));
        foreach (var f in files.Where(f => Fn(f).Equals("CMakeLists.txt", StringComparison.OrdinalIgnoreCase) || Ext(f, ".cmake") && !Fn(f).StartsWith("CPM", StringComparison.OrdinalIgnoreCase)))
            Try(ctx, f, () => cpp.CMake(f));
        foreach (var f in files.Where(f => Fn(f).Equals(".gitmodules", StringComparison.Ordinal))) Try(ctx, f, () => cpp.GitModules(f));

        // Third-party folders (ThirdParty/, external/, 3rdparty/, vendor/ …): one component per library folder
        var containerLibs = new List<Component>();
        foreach (var container in ContainerDirs(root, ctx))
            foreach (var child in SafeDirs(container))
            {
                var name = Path.GetFileName(child);
                if (name.StartsWith('.') || IsBuildOutput(child, name) || s.Submodules.Contains(Path.GetFullPath(child))) continue;
                Try(ctx, child, () => { if (s.Libs.ForRoot(child, null, "third-party folder " + Path.GetFileName(container)) is { } c) containerLibs.Add(c); });
            }

        foreach (var f in files.Where(f => KnownLibraries.HeaderFileNames.Contains(Fn(f)))) Try(ctx, f, () => cpp.Header(f));

        // .NET dependency files in the tree (e.g. published tools checked into the repo)
        foreach (var f in files.Where(f => Fn(f).EndsWith(".deps.json", StringComparison.OrdinalIgnoreCase)))
            Try(ctx, f, () => PackageDetectors.DepsJson(ctx, f, owner));

        // Projects that no solution / project references hang off the tree owner
        var referenced = new HashSet<string>(ctx.Inventory.All.SelectMany(c => c.DependsOn));
        foreach (var p in s.Projects.Values)
            if (!referenced.Contains(p.BomRef)) owner.AddDependency(p.BomRef);
        foreach (var refId in s.SolutionRefs) owner.AddDependency(refId);
        // Third-party folders nobody references explicitly still belong to the tree
        referenced = new HashSet<string>(ctx.Inventory.All.Where(c => c != owner).SelectMany(c => c.DependsOn));
        foreach (var c in containerLibs.Distinct())
            if (!referenced.Contains(c.BomRef)) owner.AddDependency(c.BomRef);

        var projects = s.Projects.Count + s.CppProjects.Count;
        ctx.Log($"[{Name}] {root}: {projects} projects, {files.Count} manifest files examined");
    }

    private static IEnumerable<string> ContainerDirs(string root, ScanContext ctx)
    {
        var q = new Queue<(string, int)>();
        q.Enqueue((root, 0));
        while (q.Count > 0)
        {
            var (d, depth) = q.Dequeue();
            foreach (var sub in SafeDirs(d))
            {
                var name = Path.GetFileName(sub);
                if (name.StartsWith('.') || IsBuildOutput(sub, name)) continue;
                if (ThirdPartyLibs.Containers.Contains(name)) { yield return sub; continue; }
                if (depth < 4) q.Enqueue((sub, depth + 1));
            }
        }
    }

    private static string[] SafeDirs(string d) { try { return Directory.GetDirectories(d); } catch { return Array.Empty<string>(); } }

    private static void Try(ScanContext ctx, string file, Action a)
    {
        try { a(); }
        catch (Exception ex) when (ex is not OperationCanceledException) { ctx.Log($"[source-scan] {file}: {ex.Message}"); }
    }

    private static readonly HashSet<string> Interesting = new(StringComparer.OrdinalIgnoreCase)
    { "packages.config", "vcpkg.json", "conan.lock", "conanfile.txt", "conanfile.py", "CMakeLists.txt", ".gitmodules", "Directory.Packages.props", "Directory.Build.props" };

    /// <summary>Only manifest-type files are returned; build output and package caches are skipped.</summary>
    private static IEnumerable<string> Walk(string root, ScanContext ctx)
    {
        var stack = new Stack<string>();
        stack.Push(root);
        while (stack.Count > 0)
        {
            ctx.Cancellation.ThrowIfCancellationRequested();
            var dir = stack.Pop();
            string[] files, dirs;
            try { files = Directory.GetFiles(dir); dirs = Directory.GetDirectories(dir); } catch { continue; }
            foreach (var f in files)
            {
                var fn = Path.GetFileName(f);
                if (Interesting.Contains(fn) || KnownLibraries.HeaderFileNames.Contains(fn)
                    || fn.EndsWith(".sln", StringComparison.OrdinalIgnoreCase) || fn.EndsWith(".cmake", StringComparison.OrdinalIgnoreCase)
                    || fn.EndsWith(".deps.json", StringComparison.OrdinalIgnoreCase)
                    || ProjectExtensions.Any(e => fn.EndsWith(e, StringComparison.OrdinalIgnoreCase)))
                    yield return f;
            }
            foreach (var d in dirs)
            {
                var name = Path.GetFileName(d);
                if (IsBuildOutput(d, name)) continue;
                try { if ((File.GetAttributes(d) & FileAttributes.ReparsePoint) != 0) continue; } catch { continue; }
                stack.Push(d);
            }
        }
    }
}
