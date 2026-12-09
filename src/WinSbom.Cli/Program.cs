using WinSbom.Core.Collectors;
using WinSbom.Core.CycloneDx;
using WinSbom.Core.Model;
using WinSbom.Core.Reports;
using WinSbom.Core.Vuln;

namespace WinSbom.Cli;

public static class Program
{
    private const string Usage = """
WinSbom - offline SBOM generator for Windows equipment PCs (incl. Beckhoff TwinCAT)

USAGE
  WinSbomCli scan   [--out <file.cdx.json>] [--deep] [--path <dir>]... [--files none|pe|all]
                    [--no-hash] [--no-signers] [--no-cpe] [--no-twincat] [--no-hotfixes]
                    [--ms-drivers] [--system-appx] [--ms-app-files] [--csv] [--html] [--quiet]
                    [--source <dir>]... [--source-only] [--source-version <v>]
  WinSbomCli source <dir>... [--out <file.cdx.json>] [--version <v>] [--csv] [--html]
                    Source-code SBOM for C#/.NET and C/C++ trees (same as scan --source-only)
  WinSbomCli diff   <old.cdx.json> <new.cdx.json> [--format text|md|json] [--out <file>]
  WinSbomCli check  <sbom.cdx.json> --db <vulndb.json.gz> [--triage <file>] [--min-confidence low|medium|high]
                    [--csv <file>] [--html <file>] [--vex <file>] [--sbom-vex <file>] [--json <file>]
                    [--fail-on critical|high|medium|low]
  WinSbomCli vulndb download --cache <dir> [--from-year 2002] [--no-nvd] [--no-osv] [--no-kev] [--no-csaf] [--csaf-provider <url>]...
  WinSbomCli vulndb build    --cache <dir> --out <vulndb.json.gz>
  WinSbomCli vulndb update   --out <vulndb.json.gz> [--cache <dir>]      (download + build; needs internet)
  WinSbomCli vulndb info     <vulndb.json.gz>
  WinSbomCli triage <sbom.cdx.json> --id <CVE/GHSA> --component <name or key> --status open|affected|not-affected|false-positive|resolved
                    [--justification code_not_present|requires_configuration|...] [--comment <text>] [--triage <file>]
  WinSbomCli report <sbom.cdx.json> --html <file> [--db <vulndb.json.gz>] [--triage <file>]
  WinSbomCli version

Scan needs no network. Run from an elevated prompt for complete results.
Exit codes: 0 ok, 1 usage/error, 2 'check --fail-on' threshold reached.
""";

    public static int Main(string[] args)
    {
        Console.OutputEncoding = System.Text.Encoding.UTF8;
        if (args.Length == 0 || args[0] is "-h" or "--help" or "help") { Console.WriteLine(Usage); return args.Length == 0 ? 1 : 0; }
        try
        {
            var a = new Args(args.Skip(1));
            return args[0].ToLowerInvariant() switch
            {
                "scan" => Scan(a),
                "source" => Scan(a, sourceCommand: true),
                "diff" => Diff(a),
                "check" => Check(a),
                "vulndb" => VulnDbCmd(a),
                "report" => Report(a),
                "triage" => Triage(a),
                "version" => Version(),
                _ => Fail($"unknown command '{args[0]}'\n\n{Usage}"),
            };
        }
        catch (ArgumentException ex) { return Fail(ex.Message); }
        catch (Exception ex)
        {
            Console.Error.WriteLine("ERROR: " + ex.Message);
            Console.Error.WriteLine(ex.StackTrace);
            return 1;
        }
    }

    private static int Fail(string msg) { Console.Error.WriteLine(msg); return 1; }

    private static int Version()
    {
        Console.WriteLine("WinSbom " + typeof(Inventory).Assembly.GetName().Version?.ToString(3));
        return 0;
    }

    // ------------------------------------------------------------------ scan

    private static int Scan(Args a, bool sourceCommand = false)
    {
        var sources = a.Many("source");
        var sourceOnly = sourceCommand || a.Flag("source-only");
        var sourceVersion = a.Opt(sourceCommand ? "version" : "source-version");
        var opts = new ScanOptions
        {
            Deep = a.Flag("deep"),
            Paths = a.Many("path"),
            Files = Enum.Parse<FileScanMode>(a.Opt("files") ?? "pe", true),
            Hash = !a.Flag("no-hash"),
            Signers = !a.Flag("no-signers"),
            GenerateCpe = !a.Flag("no-cpe"),
            TwinCat = !a.Flag("no-twincat"),
            Hotfixes = !a.Flag("no-hotfixes"),
            IncludeMicrosoftDrivers = a.Flag("ms-drivers"),
            IncludeSystemAppx = a.Flag("system-appx"),
            IncludeMicrosoftAppFiles = a.Flag("ms-app-files"),
            SourcePaths = sources,
            SourceOnly = sourceOnly,
            SourceVersion = sourceVersion,
        };
        var quiet = a.Flag("quiet");
        var csv = a.Flag("csv");
        var html = a.Flag("html");
        if (sourceCommand) sources.AddRange(a.Positional()); // after all flags have been consumed
        if (sourceOnly && sources.Count == 0) throw new ArgumentException("source scan needs at least one folder");
        var defaultName = sourceOnly ? Path.GetFileName(Path.GetFullPath(sources[0]).TrimEnd('\\', '/')) + "-source" : Environment.MachineName;
        var output = a.Opt("out") ?? $"{defaultName}-{DateTime.Now:yyyyMMdd-HHmm}.cdx.json";
        a.EnsureConsumed();

        if (!sourceOnly && !Scanner.IsElevated()) Console.Error.WriteLine("WARNING: not running elevated - some drivers, per-user apps and Appx packages may be missing.");
        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };
        var inv = new Scanner().Run(opts, quiet ? null : Console.WriteLine, ct: cts.Token);

        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(output))!);
        CycloneDxWriter.Write(inv, output);
        Console.WriteLine($"SBOM written: {Path.GetFullPath(output)} ({inv.Components.Count} components)");
        var stem = StripExt(output);
        if (csv) { CsvExporter.Components(inv, stem + ".components.csv"); Console.WriteLine("CSV written: " + stem + ".components.csv"); }
        if (html) { HtmlReport.Write(inv, null, null, stem + ".html"); Console.WriteLine("HTML written: " + stem + ".html"); }
        Console.WriteLine();
        Console.WriteLine("Collector        Status   Components  Seconds  Message");
        foreach (var s in inv.Collectors)
            Console.WriteLine($"{s.Name,-16} {s.Status,-8} {s.Components,10}  {s.Seconds,7:0.0}  {s.Message}");
        foreach (var s in inv.Collectors.Where(s => s.Status == "error"))
            Console.Error.WriteLine($"WARNING: collector {s.Name} failed: {s.Message}");
        return 0;
    }

    // ------------------------------------------------------------------ diff

    private static int Diff(Args a)
    {
        var files = a.Positional();
        if (files.Count != 2) throw new ArgumentException("diff needs two SBOM files");
        var format = a.Opt("format") ?? "text";
        var outFile = a.Opt("out");
        a.EnsureConsumed();
        var d = SbomDiff.Compare(CycloneDxReader.Read(files[0]), CycloneDxReader.Read(files[1]));
        var text = format switch
        {
            "json" => SbomDiff.ToJson(d),
            "md" or "markdown" => SbomDiff.ToText(d, Path.GetFileName(files[0]), Path.GetFileName(files[1]), true),
            _ => SbomDiff.ToText(d, Path.GetFileName(files[0]), Path.GetFileName(files[1]), false),
        };
        if (outFile != null) { File.WriteAllText(outFile, text); Console.WriteLine($"Diff written: {outFile} ({d.Count} changes)"); }
        else Console.WriteLine(text);
        return 0;
    }

    // ------------------------------------------------------------------ check

    private static int Check(Args a)
    {
        var sbom = a.Positional().FirstOrDefault() ?? throw new ArgumentException("check needs an SBOM file");
        var dbPath = a.Opt("db") ?? throw new ArgumentException("--db <vulndb.json.gz> is required");
        var triagePath = a.Opt("triage") ?? TriageStore.DefaultPathFor(sbom);
        var minConf = Enum.Parse<Confidence>(a.Opt("min-confidence") ?? "low", true);
        var csv = a.Opt("csv"); var html = a.Opt("html"); var vex = a.Opt("vex"); var sbomVex = a.Opt("sbom-vex"); var json = a.Opt("json");
        var failOn = a.Opt("fail-on");
        a.EnsureConsumed();

        var inv = CycloneDxReader.Read(sbom);
        Console.WriteLine($"Loading {dbPath} ...");
        var db = VulnDb.Load(dbPath);
        Console.WriteLine(db.Describe());
        var triage = TriageStore.Load(triagePath);
        var findings = new VulnMatcher(db).Match(inv).Where(f => f.Confidence >= minConf).ToList();

        var open = findings.Where(f => (triage.Get(f)?.Status ?? TriageStatus.Open) is TriageStatus.Open or TriageStatus.Affected).ToList();
        Console.WriteLine();
        Console.WriteLine($"{findings.Count} findings ({findings.Select(f => f.Id).Distinct().Count()} distinct), {open.Count} open/affected, {findings.Count(f => f.Kev)} known-exploited");
        foreach (var f in findings.Take(60))
        {
            var t = triage.Get(f)?.Status ?? TriageStatus.Open;
            Console.WriteLine($"  {f.Severity,-8} {f.Score?.ToString("0.0", System.Globalization.CultureInfo.InvariantCulture),4} {(f.Kev ? "KEV " : "    ")}{f.Id,-20} {Trunc(f.ComponentName, 40),-40} {f.ComponentVersion,-16} {f.Source}/{f.Confidence} [{t}]");
        }
        if (findings.Count > 60) Console.WriteLine($"  ... {findings.Count - 60} more (use --csv/--html)");

        if (csv != null) { CsvExporter.Findings(findings, triage, csv); Console.WriteLine("CSV written: " + csv); }
        if (html != null) { HtmlReport.Write(inv, findings, triage, html, db); Console.WriteLine("HTML written: " + html); }
        if (vex != null) { CycloneDxWriter.WriteVex(inv, findings, triage, vex); Console.WriteLine("VEX written: " + vex); }
        if (sbomVex != null) { CycloneDxWriter.Write(inv, sbomVex, findings, triage); Console.WriteLine("SBOM+VEX written: " + sbomVex); }
        if (json != null)
        {
            File.WriteAllText(json, System.Text.Json.JsonSerializer.Serialize(findings, new System.Text.Json.JsonSerializerOptions
            { WriteIndented = true, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping, Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() } }));
            Console.WriteLine("JSON written: " + json);
        }

        if (failOn != null)
        {
            var threshold = failOn.ToLowerInvariant() switch { "critical" => 4, "high" => 3, "medium" => 2, "low" => 1, _ => throw new ArgumentException("--fail-on: critical|high|medium|low") };
            if (open.Any(f => f.SeverityRank >= threshold)) { Console.Error.WriteLine($"FAIL: open findings at or above {failOn}"); return 2; }
        }
        return 0;
    }

    // ------------------------------------------------------------------ vulndb

    private static int VulnDbCmd(Args a)
    {
        var pos = a.Positional();
        var sub = pos.FirstOrDefault() ?? throw new ArgumentException("vulndb needs a subcommand: download | build | update | info");
        switch (sub)
        {
            case "info":
            {
                var file = pos.ElementAtOrDefault(1) ?? throw new ArgumentException("vulndb info <file>");
                a.EnsureConsumed();
                Console.WriteLine(VulnDb.Load(file).Describe());
                return 0;
            }
            case "download":
            case "update":
            {
                var cache = a.Opt("cache") ?? Path.Combine(Path.GetTempPath(), "winsbom-feeds");
                var outFile = sub == "update" ? a.Opt("out") ?? "vulndb.json.gz" : null;
                var dl = new FeedDownloader(Console.WriteLine)
                {
                    Nvd = !a.Flag("no-nvd"), Osv = !a.Flag("no-osv"), Kev = !a.Flag("no-kev"), Csaf = !a.Flag("no-csaf"),
                    NvdFromYear = int.Parse(a.Opt("from-year") ?? "2002"),
                };
                foreach (var p in a.Many("csaf-provider")) dl.CsafProviders.Add(p);
                a.EnsureConsumed();
                dl.DownloadAllAsync(cache).GetAwaiter().GetResult();
                Console.WriteLine("Feeds in " + Path.GetFullPath(cache));
                if (outFile == null) return 0;
                return BuildDb(cache, outFile);
            }
            case "build":
            {
                var cache = a.Opt("cache") ?? throw new ArgumentException("--cache <dir> is required");
                var outFile = a.Opt("out") ?? "vulndb.json.gz";
                a.EnsureConsumed();
                return BuildDb(cache, outFile);
            }
            default: throw new ArgumentException("unknown vulndb subcommand " + sub);
        }
    }

    private static int BuildDb(string cache, string outFile)
    {
        var db = VulnDbBuilder.Build(cache, Console.WriteLine);
        db.Save(outFile);
        Console.WriteLine($"Database written: {Path.GetFullPath(outFile)} ({new FileInfo(outFile).Length / 1024.0 / 1024.0:0.0} MB)");
        Console.WriteLine(db.Describe());
        return 0;
    }

    // ------------------------------------------------------------------ triage

    private static int Triage(Args a)
    {
        var sbom = a.Positional().FirstOrDefault() ?? throw new ArgumentException("triage needs an SBOM file");
        var id = a.Opt("id") ?? throw new ArgumentException("--id is required");
        var comp = a.Opt("component") ?? throw new ArgumentException("--component is required");
        var status = Enum.Parse<TriageStatus>((a.Opt("status") ?? throw new ArgumentException("--status is required")).Replace("-", ""), true);
        var justification = a.Opt("justification");
        var comment = a.Opt("comment");
        var triagePath = a.Opt("triage") ?? TriageStore.DefaultPathFor(sbom);
        a.EnsureConsumed();
        if (justification != null && !TriageStore.Justifications.Contains(justification))
            throw new ArgumentException("--justification must be one of: " + string.Join(", ", TriageStore.Justifications));
        var inv = CycloneDxReader.Read(sbom);
        var matches = inv.Components.Where(c => c.Key.Equals(comp, StringComparison.OrdinalIgnoreCase)
                                                 || c.Name.Equals(comp, StringComparison.OrdinalIgnoreCase) || c.BomRef == comp).ToList();
        if (matches.Count == 0) throw new ArgumentException($"no component '{comp}' in {sbom}");
        var store = TriageStore.Load(triagePath);
        foreach (var c in matches)
        {
            var f = new Finding { Id = id, ComponentKey = c.Key, ComponentName = c.Name, ComponentVersion = c.Version };
            store.Set(f, status, comment, justification);
            Console.WriteLine($"{id} on {c.Name} {c.Version}: {status}");
        }
        store.Save();
        Console.WriteLine("Triage saved: " + store.FilePath);
        return 0;
    }

    // ------------------------------------------------------------------ report

    private static int Report(Args a)
    {
        var sbom = a.Positional().FirstOrDefault() ?? throw new ArgumentException("report needs an SBOM file");
        var html = a.Opt("html") ?? StripExt(sbom) + ".html";
        var dbPath = a.Opt("db");
        var triagePath = a.Opt("triage") ?? TriageStore.DefaultPathFor(sbom);
        a.EnsureConsumed();
        var inv = CycloneDxReader.Read(sbom);
        List<Finding>? findings = null; VulnDb? db = null;
        if (dbPath != null) { db = VulnDb.Load(dbPath); findings = new VulnMatcher(db).Match(inv); }
        HtmlReport.Write(inv, findings, TriageStore.Load(triagePath), html, db);
        Console.WriteLine("HTML written: " + html);
        return 0;
    }

    private static string StripExt(string p)
    {
        foreach (var s in new[] { ".cdx.json", ".bom.json", ".json" })
            if (p.EndsWith(s, StringComparison.OrdinalIgnoreCase)) return p[..^s.Length];
        return p;
    }

    private static string Trunc(string s, int n) => s.Length <= n ? s : s[..(n - 1)] + "…";

    /// <summary>Tiny argument parser: --flag, --opt value (repeatable), positionals.</summary>
    private sealed class Args
    {
        private readonly List<string> _positional = new();
        private readonly List<(string Name, string? Value)> _opts = new();
        private readonly HashSet<int> _used = new();

        public Args(IEnumerable<string> args)
        {
            var list = args.ToList();
            for (var i = 0; i < list.Count; i++)
            {
                if (list[i].StartsWith("--"))
                {
                    var name = list[i][2..];
                    string? value = null;
                    var eq = name.IndexOf('=');
                    if (eq > 0) { value = name[(eq + 1)..]; name = name[..eq]; }
                    else if (i + 1 < list.Count && !list[i + 1].StartsWith("--")) value = list[++i];
                    _opts.Add((name, value));
                }
                else _positional.Add(list[i]);
            }
        }

        public bool Flag(string name)
        {
            var idx = _opts.FindIndex(o => o.Name == name);
            if (idx < 0) return false;
            _used.Add(idx);
            // a flag followed by a positional was parsed as value: give it back
            if (_opts[idx].Value != null) { _positional.Add(_opts[idx].Value!); _opts[idx] = (name, null); }
            return true;
        }

        public string? Opt(string name)
        {
            var idx = _opts.FindIndex(o => o.Name == name);
            if (idx < 0) return null;
            _used.Add(idx);
            return _opts[idx].Value ?? throw new ArgumentException($"--{name} needs a value");
        }

        public List<string> Many(string name)
        {
            var r = new List<string>();
            for (var i = 0; i < _opts.Count; i++)
                if (_opts[i].Name == name) { _used.Add(i); r.Add(_opts[i].Value ?? throw new ArgumentException($"--{name} needs a value")); }
            return r;
        }

        public List<string> Positional() => _positional;

        public void EnsureConsumed()
        {
            for (var i = 0; i < _opts.Count; i++)
                if (!_used.Contains(i)) throw new ArgumentException($"unknown option --{_opts[i].Name}");
        }
    }
}
