using WinSbom.Core.Model;
using WinSbom.Core.Util;

namespace WinSbom.Core.Collectors;

/// <summary>
/// Walks queued application folders and user-specified paths: PE files (version, hash, signer, .NET metadata)
/// and package manifests (deps.json, packages.config, npm, Python, JAR, TwinCAT .plcproj/.tsproj).
/// Cross-platform.
/// </summary>
public sealed class DeepScanCollector : ICollector
{
    private static readonly HashSet<string> SkipDirs = new(StringComparer.OrdinalIgnoreCase)
    { ".git", ".svn", ".vs", "__pycache__", "$RECYCLE.BIN", "System Volume Information" };

    public string Name => "deep-scan";
    public bool IsSupported => true;

    public void Collect(ScanContext ctx)
    {
        foreach (var p in ctx.Options.Paths)
        {
            string full;
            try { full = Path.GetFullPath(p); } catch { continue; }
            if (!Directory.Exists(full)) { ctx.Log($"[{Name}] path not found: {p}"); continue; }
            var owner = new Component { Type = ComponentTypes.Application, Name = Path.GetFileName(full.TrimEnd('\\', '/')), Description = "Scanned folder " + full };
            owner.SetProperty(Props.Path, full);
            owner.SetProperty(Props.Key, $"folder|{full}".ToLowerInvariant());
            owner = ctx.Add(owner, Name);
            ctx.DeepRoots[full.TrimEnd('\\', '/')] = owner.BomRef;
        }
        if (ctx.DeepRoots.Count == 0) { ctx.Log($"[{Name}] nothing to scan (use --deep or --path)"); return; }

        // Skip roots nested inside other roots (scan the outer one only)
        var roots = ctx.DeepRoots.OrderBy(r => r.Key.Length).ToList();
        var accepted = new List<KeyValuePair<string, string>>();
        foreach (var r in roots)
            if (!accepted.Any(a => r.Key.StartsWith(a.Key + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)))
                accepted.Add(r);

        foreach (var (root, ownerRef) in accepted)
        {
            ctx.Cancellation.ThrowIfCancellationRequested();
            var owner = ctx.Inventory.FindByRef(ownerRef) ?? ctx.Inventory.Root;
            ScanRoot(ctx, root, owner);
        }
    }

    private void ScanRoot(ScanContext ctx, string root, Component owner)
    {
        ctx.Log($"[{Name}] scanning {root}");
        var files = 0; var pkgs = 0;
        var managedByName = new Dictionary<string, Component>(StringComparer.OrdinalIgnoreCase);
        var managedRefs = new List<(Component C, List<(string Name, string Version)> Refs)>();
        var npm = new List<Component>();
        var py = new List<Component>();

        foreach (var file in Walk(root, ctx))
        {
            if (files >= ctx.Options.MaxFilesPerRoot) { ctx.Log($"[{Name}] file limit reached in {root}"); break; }
            var fn = Path.GetFileName(file);
            var ext = Path.GetExtension(file).ToLowerInvariant();
            try
            {
                if (fn.EndsWith(".deps.json", StringComparison.OrdinalIgnoreCase)) { pkgs += PackageDetectors.DepsJson(ctx, file, owner); continue; }
                if (fn.Equals("packages.config", StringComparison.OrdinalIgnoreCase)) { pkgs += PackageDetectors.PackagesConfig(ctx, file, owner); continue; }
                if (PackageDetectors.IsNodeModulePackageJson(file)) { if (PackageDetectors.NpmPackage(ctx, file, owner) is { } n) { npm.Add(n); pkgs++; } continue; }
                if (fn.Equals("METADATA", StringComparison.Ordinal) && Path.GetDirectoryName(file)!.EndsWith(".dist-info", StringComparison.OrdinalIgnoreCase)
                    || fn.Equals("PKG-INFO", StringComparison.Ordinal) && Path.GetDirectoryName(file)!.EndsWith(".egg-info", StringComparison.OrdinalIgnoreCase))
                { if (PackageDetectors.PythonDistInfo(ctx, file, owner) is { } p) { py.Add(p); pkgs++; } continue; }
                if (ext == ".jar" || ext == ".war" || ext == ".ear") { pkgs += PackageDetectors.Jar(ctx, file, owner); continue; }
                if (ext == ".plcproj") { pkgs += PackageDetectors.PlcProject(ctx, file, owner); continue; }
                if (ext == ".tsproj") { PackageDetectors.TsProject(ctx, file, owner); continue; }

                var isPe = FileInspector.IsPe(file);
                if (ctx.Options.Files == FileScanMode.None) continue;
                if (ctx.Options.Files == FileScanMode.Pe && !isPe) continue;
                var c = FileComponent(ctx, file, isPe, out var pe);
                c = ctx.Add(c, Name, owner);
                files++;
                if (pe is { IsManaged: true, AssemblyName: not null })
                {
                    managedByName.TryAdd(pe.AssemblyName, c);
                    managedRefs.Add((c, pe.AssemblyReferences));
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                ctx.Log($"[{Name}] {file}: {ex.Message}");
            }
        }

        // Assembly references -> dependency edges (only to assemblies shipped in the same folder tree)
        foreach (var (c, refs) in managedRefs)
            foreach (var (name, _) in refs)
                if (managedByName.TryGetValue(name, out var target)) c.AddDependency(target.BomRef);
        PackageDetectors.LinkNpm(ctx.Inventory, npm);
        PackageDetectors.LinkPython(py);
        ctx.Log($"[{Name}] {root}: {files} files, {pkgs} packages");
    }

    private static Component FileComponent(ScanContext ctx, string file, bool isPe, out PeDetails? pe)
    {
        pe = null;
        var ext = Path.GetExtension(file).ToLowerInvariant();
        var c = new Component
        {
            Name = Path.GetFileName(file),
            Type = ext switch { ".exe" => ComponentTypes.Application, ".sys" => ComponentTypes.DeviceDriver, ".dll" or ".ocx" => ComponentTypes.Library, _ => ComponentTypes.File },
        };
        c.SetProperty(Props.Path, file);
        if (isPe)
        {
            pe = FileInspector.Inspect(file, ctx.Options.Signers);
            c.Version = pe.FileVersion != null ? VersionComparer.Clean(pe.FileVersion) : pe.AssemblyVersion;
            c.Supplier = pe.CompanyName;
            c.Description = pe.FileDescription;
            c.SetProperty(Props.ProductName, pe.ProductName);
            c.SetProperty(Props.ProductVersion, pe.ProductVersion);
            c.SetProperty("winsbom:original-filename", pe.OriginalFilename);
            c.SetProperty(Props.Signer, pe.Signer);
            if (OperatingSystem.IsWindows() && ctx.Options.Signers) c.SetProperty(Props.Signed, (pe.Signer != null).ToString().ToLowerInvariant());
            if (pe.IsManaged)
            {
                c.SetProperty(Props.Managed, "true");
                c.SetProperty("winsbom:assembly-name", pe.AssemblyName);
                c.SetProperty("winsbom:assembly-version", pe.AssemblyVersion);
            }
            if ((pe.CompanyName ?? "").Contains("Beckhoff", StringComparison.OrdinalIgnoreCase)) c.SetProperty(Props.VendorFamily, "beckhoff");
        }
        if (ctx.Options.Hash && FileInspector.Sha256(file) is { } h) c.Hashes.Add(new HashValue { Content = h });
        return c;
    }

    private static IEnumerable<string> Walk(string root, ScanContext ctx)
    {
        var stack = new Stack<string>();
        stack.Push(root);
        while (stack.Count > 0)
        {
            ctx.Cancellation.ThrowIfCancellationRequested();
            var dir = stack.Pop();
            string[] files, dirs;
            try { files = Directory.GetFiles(dir); dirs = Directory.GetDirectories(dir); }
            catch { continue; }
            Array.Sort(files, StringComparer.OrdinalIgnoreCase);
            foreach (var f in files) yield return f;
            foreach (var d in dirs.OrderByDescending(x => x, StringComparer.OrdinalIgnoreCase))
            {
                if (SkipDirs.Contains(Path.GetFileName(d))) continue;
                try { if ((File.GetAttributes(d) & FileAttributes.ReparsePoint) != 0) continue; } catch { continue; }
                stack.Push(d);
            }
        }
    }
}
