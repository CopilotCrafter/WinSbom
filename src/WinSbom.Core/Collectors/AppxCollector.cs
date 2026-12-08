using System.Text.Json;
using WinSbom.Core.Model;
using WinSbom.Core.Util;

namespace WinSbom.Core.Collectors;

/// <summary>Appx/MSIX packages. System (inbox) packages are skipped unless requested.</summary>
public sealed class AppxCollector : ICollector
{
    public string Name => "appx";
    public bool IsSupported => OperatingSystem.IsWindows();

    public void Collect(ScanContext ctx)
    {
        var all = Scanner.IsElevated() ? "-AllUsers" : "";
        var (code, output) = ProcessRunner.PowerShell(
            $"Get-AppxPackage {all} -ErrorAction SilentlyContinue | Select-Object Name,Version,Publisher,PackageFullName,InstallLocation,IsFramework,@{{n='SignatureKind';e={{[string]$_.SignatureKind}}}},@{{n='Architecture';e={{[string]$_.Architecture}}}} | ConvertTo-Json -Compress",
            ct: ctx.Cancellation);
        if (code != 0 || string.IsNullOrWhiteSpace(output))
        {
            ctx.Log($"[{Name}] Get-AppxPackage returned nothing (exit {code})");
            return;
        }
        var n = 0;
        foreach (var e in OsCollector.ParseJsonArray(output))
        {
            string? S(string p) => e.TryGetProperty(p, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
            var sig = S("SignatureKind") ?? "";
            if (!ctx.Options.IncludeSystemAppx && sig.Equals("System", StringComparison.OrdinalIgnoreCase)) continue;
            var name = S("Name");
            if (string.IsNullOrEmpty(name)) continue;
            var isFw = e.TryGetProperty("IsFramework", out var f) && f.ValueKind == JsonValueKind.True;
            var publisher = S("Publisher");
            var c = new Component
            {
                Type = isFw ? ComponentTypes.Framework : ComponentTypes.Application,
                Name = name,
                Version = S("Version"),
                Supplier = PublisherCn(publisher),
            };
            c.SetProperty("winsbom:appx-full-name", S("PackageFullName"));
            c.SetProperty("winsbom:appx-signature-kind", sig);
            c.SetProperty(Props.Architecture, S("Architecture")?.ToLowerInvariant());
            c.SetProperty(Props.InstallLocation, S("InstallLocation"));
            c.SetProperty(Props.Key, $"appx|{name}|{S("Architecture")}".ToLowerInvariant());
            ctx.Add(c, Name);
            n++;
        }
        ctx.Log($"[{Name}] {n} packages");
    }

    private static string? PublisherCn(string? publisher)
    {
        if (publisher == null) return null;
        foreach (var part in publisher.Split(','))
        {
            var t = part.Trim();
            if (t.StartsWith("CN=", StringComparison.OrdinalIgnoreCase)) return t[3..];
        }
        return publisher;
    }
}
