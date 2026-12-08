using System.Diagnostics;
using WinSbom.Core.Model;

namespace WinSbom.Core.Collectors;

public enum FileScanMode { None, Pe, All }

public sealed class ScanOptions
{
    /// <summary>Scan inside install folders of non-Microsoft applications (files + package dependencies).</summary>
    public bool Deep { get; set; }
    /// <summary>Extra folders to scan deeply (always scanned, independent of <see cref="Deep"/>).</summary>
    public List<string> Paths { get; set; } = new();
    public FileScanMode Files { get; set; } = FileScanMode.Pe;
    public bool Hash { get; set; } = true;
    public bool Signers { get; set; } = true;
    public bool IncludeMicrosoftDrivers { get; set; }
    public bool IncludeSystemAppx { get; set; }
    public bool IncludeMicrosoftAppFiles { get; set; }
    public bool GenerateCpe { get; set; } = true;
    public bool TwinCat { get; set; } = true;
    public bool Hotfixes { get; set; } = true;
    public int MaxFilesPerRoot { get; set; } = 50_000;
}

public sealed class ScanContext
{
    public ScanContext(ScanOptions options, Inventory inventory, Action<string>? log, CancellationToken ct)
    {
        Options = options; Inventory = inventory; _log = log; Cancellation = ct;
    }

    private readonly Action<string>? _log;
    public ScanOptions Options { get; }
    public Inventory Inventory { get; }
    public CancellationToken Cancellation { get; }
    /// <summary>Folders queued for deep scanning, mapped to the component that owns them.</summary>
    public Dictionary<string, string> DeepRoots { get; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Shared scratch data between collectors (e.g. TwinCAT roots).</summary>
    public Dictionary<string, object> Shared { get; } = new();

    public void Log(string message) => _log?.Invoke(message);

    public Component Add(Component c, string collector, Component? parent = null)
    {
        c.SetProperty(Props.Collector, collector);
        var added = Inventory.Add(c);
        (parent ?? Inventory.Root).AddDependency(added.BomRef);
        return added;
    }

    public void QueueDeepRoot(string folder, Component owner)
    {
        try
        {
            var full = Path.GetFullPath(folder).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            if (full.Length <= 3) return; // never scan a drive root
            if (!Directory.Exists(full)) return;
            DeepRoots.TryAdd(full, owner.BomRef);
        }
        catch { }
    }
}

public interface ICollector
{
    string Name { get; }
    bool IsSupported { get; }
    void Collect(ScanContext ctx);
}

/// <summary>Runs all collectors in order; a failing collector never aborts the scan.</summary>
public sealed class Scanner
{
    public static IReadOnlyList<ICollector> DefaultCollectors() => new ICollector[]
    {
        new OsCollector(),
        new InstalledAppsCollector(),
        new AppxCollector(),
        new RuntimeCollector(),
        new DriverCollector(),
        new TwinCatCollector(),
        new DeepScanCollector(), // must be last: consumes queued deep roots
    };

    public Inventory Run(ScanOptions options, Action<string>? log = null, IProgress<(int Done, int Total, string Step)>? progress = null,
        CancellationToken ct = default, IReadOnlyList<ICollector>? collectors = null)
    {
        collectors ??= DefaultCollectors();
        var inv = new Inventory();
        var root = inv.Root;
        root.Name = Environment.MachineName;
        root.Description = "Windows machine scanned by WinSbom";
        root.SetProperty("winsbom:hostname", Environment.MachineName);
        root.SetProperty("winsbom:domain", Environment.UserDomainName);
        root.SetProperty("winsbom:scan-user", Environment.UserName);
        root.SetProperty("winsbom:elevated", IsElevated().ToString().ToLowerInvariant());
        root.SetProperty("winsbom:processor-count", Environment.ProcessorCount.ToString());
        root.SetProperty("winsbom:os-description", System.Runtime.InteropServices.RuntimeInformation.OSDescription);
        inv.MetadataProperties.Add(new("winsbom:scan-options", Describe(options)));

        var ctx = new ScanContext(options, inv, log, ct);
        var i = 0;
        foreach (var c in collectors)
        {
            ct.ThrowIfCancellationRequested();
            progress?.Report((i, collectors.Count, c.Name));
            var status = new CollectorStatus { Name = c.Name };
            var before = inv.Components.Count;
            var sw = Stopwatch.StartNew();
            if (!c.IsSupported)
            {
                status.Status = "skipped";
                status.Message = "not supported on this platform";
            }
            else
            {
                log?.Invoke($"[{c.Name}] start");
                try { c.Collect(ctx); }
                catch (OperationCanceledException) { throw; }
                catch (Exception ex)
                {
                    status.Status = "error";
                    status.Message = ex.GetType().Name + ": " + ex.Message;
                    log?.Invoke($"[{c.Name}] ERROR {ex.Message}");
                }
            }
            status.Seconds = Math.Round(sw.Elapsed.TotalSeconds, 2);
            status.Components = inv.Components.Count - before;
            inv.Collectors.Add(status);
            log?.Invoke($"[{c.Name}] {status.Status}, {status.Components} components, {status.Seconds}s");
            i++;
        }
        progress?.Report((collectors.Count, collectors.Count, "done"));
        return inv;
    }

    public static bool IsElevated()
    {
        if (!OperatingSystem.IsWindows()) return Environment.UserName == "root";
        try
        {
            using var id = System.Security.Principal.WindowsIdentity.GetCurrent();
            return new System.Security.Principal.WindowsPrincipal(id).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
        }
        catch { return false; }
    }

    private static string Describe(ScanOptions o) =>
        $"deep={o.Deep}; paths={string.Join("|", o.Paths)}; files={o.Files}; hash={o.Hash}; signers={o.Signers}; " +
        $"msDrivers={o.IncludeMicrosoftDrivers}; systemAppx={o.IncludeSystemAppx}; cpe={o.GenerateCpe}; twincat={o.TwinCat}";
}
