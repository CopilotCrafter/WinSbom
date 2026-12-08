using System.Text.Json;
using Microsoft.Win32;
using WinSbom.Core.Model;
using WinSbom.Core.Util;

namespace WinSbom.Core.Collectors;

/// <summary>
/// Kernel / file-system drivers (from the Services registry, with file version, hash and signer)
/// and PnP driver packages (Win32_PnPSignedDriver). Microsoft inbox drivers are skipped by default.
/// </summary>
public sealed class DriverCollector : ICollector
{
    public string Name => "drivers";
    public bool IsSupported => OperatingSystem.IsWindows();

    public void Collect(ScanContext ctx)
    {
        if (!OperatingSystem.IsWindows()) return;
        CollectKernelServices(ctx);
        CollectPnp(ctx);
    }

    private void CollectKernelServices(ScanContext ctx)
    {
        if (!OperatingSystem.IsWindows()) return;
        using var services = Reg.Open(RegistryHive.LocalMachine, RegistryView.Registry64, @"SYSTEM\CurrentControlSet\Services");
        if (services == null) return;
        var windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var n = 0;
        foreach (var svc in Reg.SubKeys(services))
        {
            ctx.Cancellation.ThrowIfCancellationRequested();
            using var k = Reg.Sub(services, svc);
            if (k == null) continue;
            var type = Reg.Int(k, "Type") ?? 0;
            if (type != 1 && type != 2) continue; // 1 = kernel driver, 2 = file system driver
            var image = ResolveImagePath(Reg.Str(k, "ImagePath"), svc, windir);
            if (image == null || !File.Exists(image)) continue;

            var pe = FileInspector.Inspect(image, ctx.Options.Signers);
            var isMicrosoft = (pe.CompanyName ?? "").StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase);
            if (isMicrosoft && !ctx.Options.IncludeMicrosoftDrivers) continue;

            var c = new Component
            {
                Type = ComponentTypes.DeviceDriver,
                Name = svc,
                Version = Clean(pe.FileVersion),
                Supplier = pe.CompanyName,
                Description = Reg.Str(k, "DisplayName") is { } dn && !dn.StartsWith('@') ? dn : pe.FileDescription,
            };
            c.SetProperty(Props.Key, $"driver|{svc}".ToLowerInvariant());
            c.SetProperty(Props.Path, image);
            c.SetProperty(Props.ServiceName, svc);
            c.SetProperty(Props.StartType, StartName(Reg.Int(k, "Start")));
            c.SetProperty(Props.ProductName, pe.ProductName);
            c.SetProperty(Props.ProductVersion, pe.ProductVersion);
            c.SetProperty(Props.Signer, pe.Signer);
            if ((pe.CompanyName ?? "").Contains("Beckhoff", StringComparison.OrdinalIgnoreCase))
                c.SetProperty(Props.VendorFamily, "beckhoff");
            if (ctx.Options.Hash && FileInspector.Sha256(image) is { } h) c.Hashes.Add(new HashValue { Content = h });
            ctx.Add(c, Name);
            n++;
        }
        ctx.Log($"[{Name}] {n} kernel drivers");
    }

    private void CollectPnp(ScanContext ctx)
    {
        var (code, output) = ProcessRunner.PowerShell(
            "Get-CimInstance Win32_PnPSignedDriver | Where-Object { $_.InfName } | Select-Object DeviceName,DeviceClass,DriverVersion,DriverProviderName,Manufacturer,InfName,IsSigned,Signer,@{n='DriverDate';e={if($_.DriverDate){$_.DriverDate.ToString('yyyy-MM-dd')}}},HardWareID | ConvertTo-Json -Compress",
            ct: ctx.Cancellation);
        if (code != 0 || string.IsNullOrWhiteSpace(output)) { ctx.Log($"[{Name}] PnP query failed (exit {code})"); return; }
        var n = 0;
        foreach (var e in OsCollector.ParseJsonArray(output))
        {
            string? S(string p) => e.TryGetProperty(p, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
            var provider = S("DriverProviderName");
            if (!ctx.Options.IncludeMicrosoftDrivers && (provider ?? "").StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase)) continue;
            var inf = S("InfName");
            var device = S("DeviceName") ?? inf ?? "device";
            var c = new Component
            {
                Type = ComponentTypes.DeviceDriver,
                Name = device,
                Version = S("DriverVersion"),
                Supplier = provider,
                Description = $"{S("DeviceClass")} driver package {inf}",
            };
            c.SetProperty(Props.Key, $"pnp|{device}|{S("HardWareID")}".ToLowerInvariant());
            c.SetProperty("winsbom:inf-name", inf);
            c.SetProperty("winsbom:device-class", S("DeviceClass"));
            c.SetProperty("winsbom:manufacturer", S("Manufacturer"));
            c.SetProperty("winsbom:hardware-id", S("HardWareID"));
            c.SetProperty("winsbom:driver-date", S("DriverDate"));
            c.SetProperty(Props.Signer, S("Signer"));
            c.SetProperty(Props.Signed, e.TryGetProperty("IsSigned", out var sg) ? (sg.ValueKind == JsonValueKind.True).ToString().ToLowerInvariant() : null);
            if ((provider ?? "").Contains("Beckhoff", StringComparison.OrdinalIgnoreCase)) c.SetProperty(Props.VendorFamily, "beckhoff");
            if (ctx.Options.GenerateCpe && Cpe.Guess(provider, device, c.Version) is { } cpe) { c.Cpe = cpe; c.SetProperty(Props.CpeSource, "heuristic"); }
            ctx.Add(c, Name);
            n++;
        }
        ctx.Log($"[{Name}] {n} PnP driver packages");
    }

    /// <summary>Normalises Services ImagePath values (\SystemRoot\..., system32\drivers\x.sys, \??\C:\..., quoted).</summary>
    public static string? ResolveImagePath(string? imagePath, string serviceName, string windir)
    {
        var p = imagePath?.Trim().Trim('"');
        if (string.IsNullOrEmpty(p)) return Path.Combine(windir, "System32", "drivers", serviceName + ".sys");
        p = Environment.ExpandEnvironmentVariables(p);
        if (p.StartsWith(@"\??\")) p = p[4..];
        if (p.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) p = Path.Combine(windir, p[12..]);
        else if (p.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase) || p.StartsWith(@"SysWOW64\", StringComparison.OrdinalIgnoreCase))
            p = Path.Combine(windir, p);
        // strip arguments after .sys
        var idx = p.IndexOf(".sys", StringComparison.OrdinalIgnoreCase);
        if (idx > 0) p = p[..(idx + 4)];
        return p;
    }

    internal static string? Clean(string? v) => v == null ? null : VersionComparer.Clean(v);

    private static string? StartName(int? s) => s switch
    {
        0 => "boot", 1 => "system", 2 => "automatic", 3 => "manual", 4 => "disabled", _ => null,
    };
}
