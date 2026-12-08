using Microsoft.Win32;
using WinSbom.Core.Model;
using WinSbom.Core.Util;

namespace WinSbom.Core.Collectors;

/// <summary>.NET Framework 4.x and .NET (Core) shared runtimes. VC++ redistributables come from installed-apps.</summary>
public sealed class RuntimeCollector : ICollector
{
    public string Name => "runtimes";
    public bool IsSupported => OperatingSystem.IsWindows();

    // https://learn.microsoft.com/dotnet/framework/migration-guide/how-to-determine-which-versions-are-installed
    private static readonly (int Release, string Version)[] NetFxReleases =
    {
        (533320, "4.8.1"), (528040, "4.8"), (461808, "4.7.2"), (461308, "4.7.1"), (460798, "4.7"),
        (394802, "4.6.2"), (394254, "4.6.1"), (393295, "4.6"), (379893, "4.5.2"), (378675, "4.5.1"), (378389, "4.5"),
    };

    private static readonly Dictionary<string, string> SharedFrameworkPackages = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Microsoft.NETCore.App"] = "Microsoft.NETCore.App.Runtime",
        ["Microsoft.AspNetCore.App"] = "Microsoft.AspNetCore.App.Runtime",
        ["Microsoft.WindowsDesktop.App"] = "Microsoft.WindowsDesktop.App.Runtime",
    };

    public void Collect(ScanContext ctx)
    {
        if (!OperatingSystem.IsWindows()) return;
        using (var k = Reg.Open(RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full"))
        {
            if (k != null)
            {
                var release = Reg.Int(k, "Release") ?? 0;
                var ver = NetFxReleases.FirstOrDefault(r => release >= r.Release).Version ?? Reg.Str(k, "Version") ?? "4.x";
                var c = new Component
                {
                    Type = ComponentTypes.Framework, Name = ".NET Framework", Version = ver, Supplier = "Microsoft Corporation",
                    Description = $".NET Framework {ver} (release {release})",
                };
                c.SetProperty(Props.Key, "framework|.net-framework");
                c.SetProperty("winsbom:netfx-release", release.ToString());
                c.SetProperty("winsbom:netfx-file-version", Reg.Str(k, "Version"));
                if (ctx.Options.GenerateCpe) { c.Cpe = Cpe.Build("a", "microsoft", ".net_framework", ver); c.SetProperty(Props.CpeSource, "derived"); }
                ctx.Add(c, Name);
            }
        }

        foreach (var (pf, arch) in new[]
                 {
                     (Environment.GetEnvironmentVariable("ProgramW6432") ?? Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Environment.Is64BitOperatingSystem ? "x64" : "x86"),
                     (Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "x86"),
                 }.Distinct())
        {
            if (string.IsNullOrEmpty(pf)) continue;
            var shared = Path.Combine(pf, "dotnet", "shared");
            if (!Directory.Exists(shared)) continue;
            foreach (var fwDir in SafeDirs(shared))
            {
                var fw = Path.GetFileName(fwDir);
                foreach (var verDir in SafeDirs(fwDir))
                {
                    var ver = Path.GetFileName(verDir);
                    var c = new Component
                    {
                        Type = ComponentTypes.Framework, Name = fw, Version = ver, Supplier = "Microsoft Corporation",
                        Description = $"{fw} {ver} shared runtime ({arch})",
                    };
                    c.SetProperty(Props.Architecture, arch);
                    c.SetProperty(Props.Path, verDir);
                    c.SetProperty(Props.Key, $"framework|{fw}|{arch}|{ver.Split('.')[0]}".ToLowerInvariant());
                    if (SharedFrameworkPackages.TryGetValue(fw, out var pkg))
                        c.Purl = Purl.NuGet($"{pkg}.win-{arch}", ver); // GitHub advisories list these runtime packages
                    if (ctx.Options.GenerateCpe)
                    {
                        var product = fw.StartsWith("Microsoft.AspNetCore", StringComparison.OrdinalIgnoreCase) ? "asp.net_core" : ".net";
                        c.Cpe = Cpe.Build("a", "microsoft", product, ver);
                        c.SetProperty(Props.CpeSource, "derived");
                    }
                    ctx.Add(c, Name);
                }
            }
        }
    }

    private static IEnumerable<string> SafeDirs(string p)
    {
        try { return Directory.GetDirectories(p); } catch { return Array.Empty<string>(); }
    }
}
