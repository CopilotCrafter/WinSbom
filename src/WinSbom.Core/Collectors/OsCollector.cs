using System.Text.Json;
using Microsoft.Win32;
using WinSbom.Core.Model;
using WinSbom.Core.Util;

namespace WinSbom.Core.Collectors;

/// <summary>Windows edition/build/patch level and installed KB hotfixes.</summary>
public sealed class OsCollector : ICollector
{
    public string Name => "os";
    public bool IsSupported => OperatingSystem.IsWindows();

    public void Collect(ScanContext ctx)
    {
        if (!OperatingSystem.IsWindows()) return;
        using var k = Reg.Open(RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
        if (k == null) throw new InvalidOperationException("cannot open CurrentVersion key");

        var productName = Reg.Str(k, "ProductName") ?? "Windows";
        var build = Reg.Str(k, "CurrentBuildNumber") ?? Reg.Str(k, "CurrentBuild") ?? "0";
        var ubr = Reg.Int(k, "UBR") ?? 0;
        var displayVersion = Reg.Str(k, "DisplayVersion") ?? Reg.Str(k, "ReleaseId");
        var edition = Reg.Str(k, "EditionID");
        var installationType = Reg.Str(k, "InstallationType");
        int.TryParse(build, out var buildNo);
        // Windows 11 still reports "Windows 10" in ProductName
        if (buildNo >= 22000 && productName.Contains("Windows 10")) productName = productName.Replace("Windows 10", "Windows 11");

        var version = $"10.0.{build}.{ubr}";
        var arch = Environment.Is64BitOperatingSystem
            ? (System.Runtime.InteropServices.RuntimeInformation.OSArchitecture == System.Runtime.InteropServices.Architecture.Arm64 ? "arm64" : "x64")
            : "x86";

        var os = new Component
        {
            Type = ComponentTypes.OperatingSystem,
            Name = productName,
            Version = version,
            Supplier = "Microsoft Corporation",
            Description = $"{productName} {displayVersion} (build {build}.{ubr})",
        };
        os.SetProperty(Props.Key, "operating-system|windows");
        os.SetProperty(Props.Architecture, arch);
        os.SetProperty("winsbom:os-display-version", displayVersion);
        os.SetProperty("winsbom:os-edition", edition);
        os.SetProperty("winsbom:os-installation-type", installationType);
        os.SetProperty("winsbom:os-build", build);
        os.SetProperty("winsbom:os-ubr", ubr.ToString());
        var installDate = Reg.Int(k, "InstallDate");
        if (installDate is > 0) os.SetProperty(Props.InstallDate, DateTimeOffset.FromUnixTimeSeconds(installDate.Value).ToString("yyyy-MM-dd"));

        if (ctx.Options.GenerateCpe)
        {
            os.Cpe = WindowsCpe(productName, displayVersion, version, arch, buildNo);
            os.SetProperty(Props.CpeSource, "derived");
        }

        if (ctx.Options.Hotfixes)
        {
            var (code, output) = ProcessRunner.PowerShell(
                "Get-HotFix | Select-Object HotFixID,Description,@{n='InstalledOn';e={if($_.InstalledOn){$_.InstalledOn.ToString('yyyy-MM-dd')}}} | ConvertTo-Json -Compress",
                ct: ctx.Cancellation);
            if (code == 0 && !string.IsNullOrWhiteSpace(output))
            {
                foreach (var hf in ParseJsonArray(output))
                {
                    var id = hf.TryGetProperty("HotFixID", out var v) ? v.GetString() : null;
                    if (string.IsNullOrEmpty(id)) continue;
                    var on = hf.TryGetProperty("InstalledOn", out var d) && d.ValueKind == JsonValueKind.String ? d.GetString() : null;
                    var desc = hf.TryGetProperty("Description", out var de) && de.ValueKind == JsonValueKind.String ? de.GetString() : null;
                    os.AddProperty(Props.Hotfix, $"{id}|{desc}|{on}");
                }
            }
            else ctx.Log("[os] Get-HotFix failed or returned nothing");
        }

        ctx.Add(os, Name);
    }

    /// <summary>
    /// Builds the CPE NVD uses for Windows: e.g. cpe:2.3:o:microsoft:windows_11_23h2:10.0.22631.4317:*:*:*:*:*:x64:*
    /// </summary>
    public static string WindowsCpe(string productName, string? displayVersion, string version, string arch, int build)
    {
        string product;
        var p = productName.ToLowerInvariant();
        if (p.Contains("server"))
        {
            var year = System.Text.RegularExpressions.Regex.Match(p, @"20\d\d( r2)?").Value.Replace(' ', '_');
            product = year.Length > 0 ? "windows_server_" + year : "windows_server";
            if (year.Length == 0 && !string.IsNullOrEmpty(displayVersion)) product += "_" + displayVersion.ToLowerInvariant();
        }
        else
        {
            var major = build >= 22000 ? "11" : "10";
            product = "windows_" + major;
            if (!string.IsNullOrEmpty(displayVersion)) product += "_" + displayVersion.ToLowerInvariant();
        }
        return Cpe.Build("o", "microsoft", product, version, arch);
    }

    internal static IEnumerable<JsonElement> ParseJsonArray(string json)
    {
        JsonDocument doc;
        try { doc = JsonDocument.Parse(json.Trim()); } catch { yield break; }
        using (doc)
        {
            if (doc.RootElement.ValueKind == JsonValueKind.Array)
                foreach (var e in doc.RootElement.EnumerateArray()) yield return e.Clone();
            else if (doc.RootElement.ValueKind == JsonValueKind.Object)
                yield return doc.RootElement.Clone();
        }
    }
}
