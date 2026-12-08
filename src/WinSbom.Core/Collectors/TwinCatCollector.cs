using System.Runtime.Versioning;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Microsoft.Win32;
using WinSbom.Core.Model;
using WinSbom.Core.Util;

namespace WinSbom.Core.Collectors;

/// <summary>
/// Beckhoff TwinCAT 3 (XAE/XAR, 4022–4026): version/build, Beckhoff products, tcpkg packages (4026),
/// PLC managed libraries, boot project files, Beckhoff drivers/services.
/// Works with both the classic C:\TwinCAT layout and the 4026 Program Files / ProgramData layout.
/// </summary>
public sealed class TwinCatCollector : ICollector
{
    public const string SharedRootsKey = "twincat.roots";
    public const string SharedLibrariesKey = "twincat.libraries";
    private static readonly Regex BuildRx = new(@"(?:Build\s*|3\.1\.)(40\d\d)(?:\.(\d+))?", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public string Name => "twincat";
    public bool IsSupported => OperatingSystem.IsWindows();

    public void Collect(ScanContext ctx)
    {
        if (!OperatingSystem.IsWindows() || !ctx.Options.TwinCat) return;

        var regValues = ReadBeckhoffRegistry();
        var roots = CandidateRoots(regValues).Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var beckhoffApps = ctx.Inventory.Components
            .Where(c => c.GetProperty(Props.VendorFamily) == "beckhoff" && c.GetProperty(Props.Collector) == "installed-apps").ToList();

        if (regValues.Count == 0 && roots.Count == 0 && beckhoffApps.Count == 0)
        {
            ctx.Log($"[{Name}] no TwinCAT installation found");
            return;
        }

        var tc = new Component
        {
            Type = ComponentTypes.Framework,
            Name = "TwinCAT 3",
            Supplier = "Beckhoff Automation GmbH & Co. KG",
            Description = "Beckhoff TwinCAT 3 automation software",
        };
        tc.SetProperty(Props.Key, "twincat|twincat3");
        tc.SetProperty(Props.VendorFamily, "beckhoff");
        foreach (var (k, v) in regValues.Take(300)) tc.AddProperty("beckhoff:registry", $"{k}={v}");
        foreach (var r in roots) tc.AddProperty("beckhoff:root", r);

        // Version: boot config > XAR/XAE uninstall entries > TcSysSrv.exe file version > registry
        string? version = null, versionSource = null;
        var bootDirs = BootDirs(roots, regValues).ToList();
        foreach (var bd in bootDirs)
        {
            var v = ReadBootConfigVersion(Path.Combine(bd, "CurrentConfig.xml"));
            if (v != null) { version = v; versionSource = "boot CurrentConfig.xml"; break; }
        }
        if (version == null)
        {
            foreach (var app in beckhoffApps.OrderByDescending(a => Regex.IsMatch(a.Name, @"XAR|XAE|TwinCAT 3\.1", RegexOptions.IgnoreCase)))
            {
                var m = BuildRx.Match(app.Name + " " + app.Version);
                if (m.Success)
                {
                    version = $"3.1.{m.Groups[1].Value}" + (m.Groups[2].Success ? "." + m.Groups[2].Value : "");
                    if (!m.Groups[2].Success && app.Version != null && app.Version.StartsWith("3.1.")) version = app.Version;
                    versionSource = "uninstall entry: " + app.Name; break;
                }
            }
        }
        if (version == null)
        {
            foreach (var r in roots)
            {
                var sysSrv = FindFile(r, "TcSysSrv.exe", 4);
                if (sysSrv == null) continue;
                var pe = FileInspector.Inspect(sysSrv, false);
                if (pe.FileVersion != null) { version = VersionComparer.Clean(pe.FileVersion); versionSource = sysSrv; break; }
            }
        }
        if (version == null)
        {
            var rv = regValues.FirstOrDefault(kv => kv.Key.EndsWith("Version", StringComparison.OrdinalIgnoreCase) && BuildRx.IsMatch(kv.Value));
            if (rv.Value != null) { var m = BuildRx.Match(rv.Value); version = $"3.1.{m.Groups[1].Value}" + (m.Groups[2].Success ? "." + m.Groups[2].Value : ""); versionSource = "registry " + rv.Key; }
        }
        tc.Version = version;
        tc.SetProperty("beckhoff:version-source", versionSource);
        var mBuild = version != null ? BuildRx.Match(version) : Match.Empty;
        if (mBuild.Success) tc.SetProperty("beckhoff:build", mBuild.Groups[1].Value);
        if (ctx.Options.GenerateCpe && version != null) { tc.Cpe = Cpe.Build("a", "beckhoff", "twincat", version); tc.SetProperty(Props.CpeSource, "derived"); }
        tc = ctx.Add(tc, Name);
        ctx.Shared[SharedRootsKey] = roots;

        // Beckhoff products from Uninstall (XAE, XAR, TFxxxx functions, ADS, Device Manager...)
        foreach (var app in beckhoffApps)
        {
            tc.AddDependency(app.BomRef);
            var code = Regex.Match(app.Name, @"\b(T[CEF]\d{4})\b");
            if (code.Success) app.SetProperty("beckhoff:product-code", code.Groups[1].Value);
        }

        // Beckhoff drivers/services
        foreach (var c in ctx.Inventory.Components.Where(c => c.Type == ComponentTypes.DeviceDriver && c.GetProperty(Props.VendorFamily) == "beckhoff"))
            tc.AddDependency(c.BomRef);
        CollectServices(ctx, tc);

        CollectTcPkg(ctx, tc, roots);
        CollectManagedLibraries(ctx, tc, roots);
        foreach (var bd in bootDirs) CollectBoot(ctx, tc, bd);

        if (ctx.Options.Deep)
            foreach (var r in roots) ctx.QueueDeepRoot(r, tc);
    }

    // ------------------------------------------------------------------ registry

    [SupportedOSPlatform("windows")]
    private static List<KeyValuePair<string, string>> ReadBeckhoffRegistry()
    {
        var result = new List<KeyValuePair<string, string>>();
        foreach (var view in new[] { RegistryView.Registry32, RegistryView.Registry64 })
        {
            using var k = Reg.Open(RegistryHive.LocalMachine, view, @"SOFTWARE\Beckhoff");
            if (k != null) Walk(k, "HKLM\\SOFTWARE\\Beckhoff" + (view == RegistryView.Registry32 ? "(32)" : ""), 0, result);
        }
        return result;
    }

    [SupportedOSPlatform("windows")]
    private static void Walk(RegistryKey k, string path, int depth, List<KeyValuePair<string, string>> acc)
    {
        if (depth > 4 || acc.Count > 2000) return;
        try
        {
            foreach (var name in k.GetValueNames())
            {
                if (!Regex.IsMatch(name, "version|build|dir|path|root|level|platform", RegexOptions.IgnoreCase)) continue;
                var v = Reg.Str(k, name);
                if (v != null && v.Length < 300) acc.Add(new($"{path}\\{name}", v));
            }
        }
        catch { }
        foreach (var sub in Reg.SubKeys(k))
        {
            using var s = Reg.Sub(k, sub);
            if (s != null) Walk(s, path + "\\" + sub, depth + 1, acc);
        }
    }

    private static IEnumerable<string> CandidateRoots(List<KeyValuePair<string, string>> reg)
    {
        foreach (var kv in reg)
            if (Regex.IsMatch(kv.Key, @"(TwinCATDir|InstallDir|BaseDir|TcDir)$", RegexOptions.IgnoreCase))
                yield return kv.Value.TrimEnd('\\');
        yield return @"C:\TwinCAT";
        var pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        var pf = Environment.GetEnvironmentVariable("ProgramW6432") ?? Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var pd = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        foreach (var b in new[] { pf86, pf, pd })
            if (!string.IsNullOrEmpty(b)) yield return Path.Combine(b, "Beckhoff", "TwinCAT");
    }

    private static IEnumerable<string> BootDirs(List<string> roots, List<KeyValuePair<string, string>> reg)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var kv in reg)
            if (kv.Key.EndsWith("BootDir", StringComparison.OrdinalIgnoreCase) && Directory.Exists(kv.Value) && seen.Add(kv.Value.TrimEnd('\\')))
                yield return kv.Value.TrimEnd('\\');
        foreach (var r in roots)
            foreach (var candidate in new[] { Path.Combine(r, "3.1", "Boot"), Path.Combine(r, "Boot") })
                if (Directory.Exists(candidate) && seen.Add(candidate)) yield return candidate;
    }

    public static string? ReadBootConfigVersion(string currentConfigXml)
    {
        try
        {
            if (!File.Exists(currentConfigXml)) return null;
            var doc = XDocument.Load(currentConfigXml);
            foreach (var el in doc.Descendants().Take(50))
            {
                var a = el.Attribute("TcVersion");
                if (a != null && BuildRx.IsMatch(a.Value)) return a.Value.Trim();
            }
        }
        catch { }
        return null;
    }

    // ------------------------------------------------------------------ services

    private void CollectServices(ScanContext ctx, Component tc)
    {
        if (!OperatingSystem.IsWindows()) return;
        using var services = Reg.Open(RegistryHive.LocalMachine, RegistryView.Registry64, @"SYSTEM\CurrentControlSet\Services");
        if (services == null) return;
        foreach (var svc in Reg.SubKeys(services))
        {
            using var k = Reg.Sub(services, svc);
            if (k == null) continue;
            var type = Reg.Int(k, "Type") ?? 0;
            if ((type & 0x30) == 0) continue; // own/shared process services only
            var raw = Reg.Str(k, "ImagePath");
            if (raw == null) continue;
            var exe = ExtractExe(raw);
            if (exe == null) continue;
            var isTc = exe.Contains("TwinCAT", StringComparison.OrdinalIgnoreCase) || exe.Contains("Beckhoff", StringComparison.OrdinalIgnoreCase)
                       || svc.StartsWith("Tc", StringComparison.Ordinal) && File.Exists(exe) && (FileInspector.Inspect(exe, false).CompanyName ?? "").Contains("Beckhoff");
            if (!isTc || !File.Exists(exe)) continue;
            var pe = FileInspector.Inspect(exe, ctx.Options.Signers);
            var c = new Component
            {
                Type = ComponentTypes.Application,
                Name = svc,
                Version = DriverCollector.Clean(pe.FileVersion),
                Supplier = pe.CompanyName ?? "Beckhoff Automation GmbH & Co. KG",
                Description = "Windows service: " + (Reg.Str(k, "DisplayName") ?? svc),
            };
            c.SetProperty(Props.Key, $"service|{svc}".ToLowerInvariant());
            c.SetProperty(Props.Path, exe);
            c.SetProperty(Props.ServiceName, svc);
            c.SetProperty(Props.StartType, Reg.Int(k, "Start")?.ToString());
            c.SetProperty(Props.Signer, pe.Signer);
            c.SetProperty(Props.VendorFamily, "beckhoff");
            if (ctx.Options.Hash && FileInspector.Sha256(exe) is { } h) c.Hashes.Add(new HashValue { Content = h });
            ctx.Add(c, Name, tc);
        }
    }

    private static string? ExtractExe(string imagePath)
    {
        var s = Environment.ExpandEnvironmentVariables(imagePath.Trim());
        if (s.StartsWith('"')) { var end = s.IndexOf('"', 1); return end > 1 ? s[1..end] : null; }
        var idx = s.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        return idx > 0 ? s[..(idx + 4)] : null;
    }

    // ------------------------------------------------------------------ tcpkg (4026)

    private void CollectTcPkg(ScanContext ctx, Component tc, List<string> roots)
    {
        var exe = FindTcPkg(roots);
        if (exe == null) { ctx.Log($"[{Name}] tcpkg not found (TwinCAT < 4026?)"); return; }
        tc.SetProperty("beckhoff:tcpkg", exe);
        string output = "";
        foreach (var args in new[] { "list -i", "list --installed" })
        {
            var (code, o) = ProcessRunner.Run(exe, args, 120_000, ctx.Cancellation);
            if (code == 0 && !string.IsNullOrWhiteSpace(o)) { output = o; break; }
        }
        if (output.Length == 0) { ctx.Log($"[{Name}] tcpkg returned no output"); return; }
        tc.SetProperty("beckhoff:tcpkg-raw", output.Length > 20000 ? output[..20000] : output);
        var n = 0;
        foreach (var (name, ver) in ParseTcPkgList(output))
        {
            var c = new Component
            {
                Type = ComponentTypes.Application, Name = name, Version = ver, Group = "beckhoff-tcpkg",
                Supplier = "Beckhoff Automation GmbH & Co. KG",
                Purl = Purl.Generic("beckhoff", name, ver),
            };
            c.SetProperty(Props.VendorFamily, "beckhoff");
            c.SetProperty(Props.Key, $"tcpkg|{name}".ToLowerInvariant());
            ctx.Add(c, Name, tc);
            n++;
        }
        ctx.Log($"[{Name}] {n} tcpkg packages");
    }

    /// <summary>Parses "tcpkg list" table output: lines starting with "PackageId  1.2.3.4 ...".</summary>
    public static IEnumerable<(string Name, string Version)> ParseTcPkgList(string output)
    {
        var rx = new Regex(@"^\s*([A-Za-z][\w.\-]+)\s+\|?\s*(\d+(?:\.\d+){1,4}(?:[-+][\w.\-]+)?)\b");
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in output.Split('\n'))
        {
            var m = rx.Match(line);
            if (!m.Success) continue;
            var name = m.Groups[1].Value;
            if (name.Equals("Name", StringComparison.OrdinalIgnoreCase) || name.Equals("Id", StringComparison.OrdinalIgnoreCase)) continue;
            if (seen.Add(name)) yield return (name, m.Groups[2].Value);
        }
    }

    private static string? FindTcPkg(List<string> roots)
    {
        var pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        var pf = Environment.GetEnvironmentVariable("ProgramW6432") ?? Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var candidates = new List<string>();
        foreach (var b in new[] { pf, pf86 })
            if (!string.IsNullOrEmpty(b))
            {
                candidates.Add(Path.Combine(b, "Beckhoff", "TcPkg", "tcpkg.exe"));
                candidates.Add(Path.Combine(b, "Beckhoff", "TwinCAT", "TcPkg", "tcpkg.exe"));
            }
        foreach (var dir in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries))
            candidates.Add(Path.Combine(dir.Trim(), "tcpkg.exe"));
        var hit = candidates.FirstOrDefault(File.Exists);
        if (hit != null) return hit;
        foreach (var r in roots)
            if (FindFile(r, "tcpkg.exe", 3) is { } f) return f;
        return null;
    }

    // ------------------------------------------------------------------ PLC libraries

    private void CollectManagedLibraries(ScanContext ctx, Component tc, List<string> roots)
    {
        var libs = new List<Component>();
        var seenDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in roots)
            foreach (var ml in FindDirs(r, "Managed Libraries", 5))
                if (seenDirs.Add(ml))
                    foreach (var lib in ScanManagedLibraries(ml, ctx.Options.Hash))
                        libs.Add(ctx.Add(lib, Name, tc));
        ctx.Shared[SharedLibrariesKey] = libs;
        ctx.Log($"[{Name}] {libs.Count} PLC libraries in {seenDirs.Count} repositories");
    }

    /// <summary>Managed Libraries layout: &lt;repo&gt;\&lt;Vendor&gt;\&lt;Library&gt;\&lt;Version&gt;\*.compiled-library|*.library</summary>
    public static IEnumerable<Component> ScanManagedLibraries(string repo, bool hash)
    {
        foreach (var vendorDir in SafeDirs(repo))
            foreach (var libDir in SafeDirs(vendorDir))
                foreach (var verDir in SafeDirs(libDir))
                {
                    var file = SafeFiles(verDir).FirstOrDefault(f =>
                        f.EndsWith(".compiled-library", StringComparison.OrdinalIgnoreCase) ||
                        f.EndsWith(".compiled-library-ge33", StringComparison.OrdinalIgnoreCase) ||
                        f.EndsWith(".library", StringComparison.OrdinalIgnoreCase));
                    if (file == null) continue;
                    var vendor = Path.GetFileName(vendorDir);
                    var lib = Path.GetFileName(libDir);
                    var ver = Path.GetFileName(verDir);
                    var c = new Component
                    {
                        Type = ComponentTypes.Library, Name = lib, Version = ver, Group = vendor, Supplier = vendor,
                        Purl = Purl.Generic("twincat-plc/" + vendor, lib, ver),
                        Description = "TwinCAT PLC library",
                    };
                    c.SetProperty(Props.Key, $"plclib|{vendor}|{lib}|{ver}".ToLowerInvariant()); // versions coexist side by side
                    c.SetProperty(Props.Path, file);
                    c.SetProperty("beckhoff:plc-library-repository", repo);
                    if (vendor.Contains("Beckhoff", StringComparison.OrdinalIgnoreCase)) c.SetProperty(Props.VendorFamily, "beckhoff");
                    if (hash && FileInspector.Sha256(file) is { } h) c.Hashes.Add(new HashValue { Content = h });
                    yield return c;
                }
    }

    // ------------------------------------------------------------------ boot project

    private void CollectBoot(ScanContext ctx, Component tc, string bootDir)
    {
        var boot = new Component
        {
            Type = ComponentTypes.Firmware, Name = "TwinCAT boot project", Version = null,
            Supplier = null, Description = "Activated TwinCAT configuration and PLC boot files: " + bootDir,
        };
        boot.SetProperty(Props.Key, $"twincat-boot|{bootDir}".ToLowerInvariant());
        boot.SetProperty(Props.Path, bootDir);
        boot.SetProperty("beckhoff:boot-tcversion", ReadBootConfigVersion(Path.Combine(bootDir, "CurrentConfig.xml")));
        boot = ctx.Add(boot, Name, tc);
        var n = 0;
        foreach (var f in EnumerateFilesSafe(bootDir, 2000))
        {
            var rel = Path.GetRelativePath(bootDir, f);
            var c = new Component { Type = ComponentTypes.File, Name = rel, Group = "twincat-boot" };
            c.SetProperty(Props.Path, f);
            c.SetProperty(Props.Key, $"file|{f}".ToLowerInvariant());
            try { c.SetProperty("winsbom:modified", File.GetLastWriteTimeUtc(f).ToString("o")); } catch { }
            if (ctx.Options.Hash && FileInspector.Sha256(f) is { } h) c.Hashes.Add(new HashValue { Content = h });
            ctx.Add(c, Name, boot);
            n++;
        }
        // Combined hash = fingerprint of the boot project, so a changed PLC program shows as a version change in diffs
        var combined = string.Join("|", ctx.Inventory.Children(boot).OrderBy(c => c.Name).Select(c => c.Name + ":" + c.Sha256));
        boot.Version = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(combined)))[..12].ToLowerInvariant();
        ctx.Log($"[{Name}] boot dir {bootDir}: {n} files");
    }

    // ------------------------------------------------------------------ helpers

    internal static IEnumerable<string> SafeDirs(string p) { try { return Directory.GetDirectories(p); } catch { return Array.Empty<string>(); } }
    internal static IEnumerable<string> SafeFiles(string p) { try { return Directory.GetFiles(p); } catch { return Array.Empty<string>(); } }

    internal static IEnumerable<string> EnumerateFilesSafe(string root, int max)
    {
        var stack = new Stack<string>();
        stack.Push(root);
        var n = 0;
        while (stack.Count > 0)
        {
            var d = stack.Pop();
            foreach (var f in SafeFiles(d)) { if (n++ >= max) yield break; yield return f; }
            foreach (var s in SafeDirs(d))
            {
                try { if ((File.GetAttributes(s) & FileAttributes.ReparsePoint) != 0) continue; } catch { continue; }
                stack.Push(s);
            }
        }
    }

    private static IEnumerable<string> FindDirs(string root, string name, int maxDepth)
    {
        var q = new Queue<(string, int)>();
        q.Enqueue((root, 0));
        while (q.Count > 0)
        {
            var (d, depth) = q.Dequeue();
            foreach (var s in SafeDirs(d))
            {
                if (Path.GetFileName(s).Equals(name, StringComparison.OrdinalIgnoreCase)) { yield return s; continue; }
                if (depth < maxDepth) q.Enqueue((s, depth + 1));
            }
        }
    }

    private static string? FindFile(string root, string fileName, int maxDepth)
    {
        var q = new Queue<(string, int)>();
        q.Enqueue((root, 0));
        while (q.Count > 0)
        {
            var (d, depth) = q.Dequeue();
            var f = Path.Combine(d, fileName);
            if (File.Exists(f)) return f;
            if (depth < maxDepth) foreach (var s in SafeDirs(d)) q.Enqueue((s, depth + 1));
        }
        return null;
    }
}
