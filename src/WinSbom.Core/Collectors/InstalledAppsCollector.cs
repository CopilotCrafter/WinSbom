using System.Runtime.Versioning;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using WinSbom.Core.Model;
using WinSbom.Core.Util;

namespace WinSbom.Core.Collectors;

/// <summary>Programs from the Uninstall registry keys (HKLM 64/32-bit, HKCU and loaded user hives).</summary>
public sealed class InstalledAppsCollector : ICollector
{
    private const string UninstallPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    private static readonly Regex FrameworkName = new(
        @"^Microsoft (Visual C\+\+ .*Redistributable|\.NET|ASP\.NET Core|Windows Desktop Runtime)|^Java\b|^Python \d|Runtime\b",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public string Name => "installed-apps";
    public bool IsSupported => OperatingSystem.IsWindows();

    public void Collect(ScanContext ctx)
    {
        if (!OperatingSystem.IsWindows()) return;
        var sources = new List<(RegistryHive Hive, RegistryView View, string Path, string Arch, string Scope)>
        {
            (RegistryHive.LocalMachine, RegistryView.Registry64, UninstallPath, Environment.Is64BitOperatingSystem ? "x64" : "x86", "machine"),
        };
        if (Environment.Is64BitOperatingSystem)
            sources.Add((RegistryHive.LocalMachine, RegistryView.Registry32, UninstallPath, "x86", "machine"));

        // Per-user installs of every loaded profile (HKCU is one of them)
        try
        {
            using var users = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Registry64);
            foreach (var sid in Reg.SubKeys(users))
                if (sid.StartsWith("S-1-5-21-") && !sid.EndsWith("_Classes"))
                    sources.Add((RegistryHive.Users, RegistryView.Registry64, sid + "\\" + UninstallPath, "user", "user:" + sid));
        }
        catch { /* not elevated */ }

        var count = 0;
        foreach (var src in sources)
        {
            using var root = Reg.Open(src.Hive, src.View, src.Path);
            if (root == null) continue;
            foreach (var sub in Reg.SubKeys(root))
            {
                ctx.Cancellation.ThrowIfCancellationRequested();
                using var k = Reg.Sub(root, sub);
                if (k == null) continue;
                if (AddEntry(ctx, k, sub, src.Hive, src.Path, src.Arch, src.Scope)) count++;
            }
        }
        ctx.Log($"[{Name}] {count} uninstall entries");
    }

    [SupportedOSPlatform("windows")]
    private bool AddEntry(ScanContext ctx, RegistryKey k, string subName, RegistryHive hive, string path, string arch, string scope)
    {
        var name = Reg.Str(k, "DisplayName");
        if (name == null) return false;
        // Updates/patches are attached to their parent rather than listed as products
        var releaseType = Reg.Str(k, "ReleaseType");
        if (Reg.Str(k, "ParentKeyName") != null || releaseType is "Update" or "Hotfix" or "Security Update" or "Service Pack")
            return false;

        var version = Reg.Str(k, "DisplayVersion");
        var publisher = Reg.Str(k, "Publisher");
        var c = new Component
        {
            Type = FrameworkName.IsMatch(name) ? ComponentTypes.Framework : ComponentTypes.Application,
            Name = name,
            Version = version,
            Supplier = publisher,
        };
        var archForKey = arch == "user" ? (Environment.Is64BitOperatingSystem ? "x64" : "x86") : arch;
        if (Regex.IsMatch(name, @"\(x86\)|x86|32-bit", RegexOptions.IgnoreCase)) archForKey = "x86";
        c.SetProperty(Props.Architecture, archForKey);
        c.SetProperty(Props.Scope, scope);
        c.SetProperty(Props.RegistryKey, $"{(hive == RegistryHive.LocalMachine ? "HKLM" : "HKU")}\\{path}\\{subName}");
        var loc = Reg.Str(k, "InstallLocation")?.Trim('"');
        c.SetProperty(Props.InstallLocation, loc);
        c.SetProperty(Props.InstallDate, Reg.Str(k, "InstallDate"));
        if (Reg.Int(k, "SystemComponent") == 1) c.SetProperty("winsbom:system-component", "true");
        if (Reg.Int(k, "WindowsInstaller") == 1 && Guid.TryParse(subName, out _)) c.SetProperty(Props.MsiProductCode, subName);
        if (publisher != null && publisher.Contains("Beckhoff", StringComparison.OrdinalIgnoreCase))
            c.SetProperty(Props.VendorFamily, "beckhoff");
        c.Description = Reg.Str(k, "Comments");

        if (ctx.Options.GenerateCpe)
        {
            c.Cpe = Cpe.Guess(publisher, name, version);
            if (c.Cpe != null) c.SetProperty(Props.CpeSource, "heuristic");
        }
        // Identity: name + arch (+ user scope) without the version, so upgrades diff as "changed"
        c.SetProperty(Props.Key, $"app|{StripVersion(name)}|{archForKey}|{(scope.StartsWith("user") ? "user" : "machine")}".ToLowerInvariant());

        var added = ctx.Add(c, Name);

        if (!string.IsNullOrEmpty(loc) && Directory.Exists(loc))
        {
            var isMicrosoft = publisher != null && publisher.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase);
            if (ctx.Options.Deep && (!isMicrosoft || ctx.Options.IncludeMicrosoftAppFiles))
                ctx.QueueDeepRoot(loc, added);
        }
        return true;
    }

    /// <summary>"7-Zip 23.01 (x64)" -> "7-Zip (x64)": version numbers in display names would break diffing.</summary>
    public static string StripVersion(string name) =>
        Regex.Replace(Regex.Replace(name, @"\s*\bv?\d+(\.\d+){1,}\b", ""), @"\s+", " ").Trim();
}
