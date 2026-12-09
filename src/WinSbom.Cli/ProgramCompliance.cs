using WinSbom.Core.Compliance;
using WinSbom.Core.CycloneDx;
using WinSbom.Core.Model;
using WinSbom.Core.Release;
using WinSbom.Core.Vuln;

namespace WinSbom.Cli;

public static partial class Program
{
    private static (WinSbomConfig Cfg, string Profile) LoadConfig(Args a)
    {
        var cfg = WinSbomConfig.Load(a.Opt("config"));
        var profile = (a.Opt("profile") ?? cfg.Profile ?? "bsi").ToLowerInvariant();
        if (profile is not ("bsi" or "basic")) throw new ArgumentException("--profile must be bsi or basic");
        return (cfg, profile);
    }

    private static void PrintCompliance(ComplianceReport r, WinSbomConfig cfg)
    {
        Console.WriteLine();
        Console.WriteLine(r.ToText());
        if (cfg.LoadedFrom == null)
            Console.WriteLine("Hint: no winsbom.json found. Run 'WinSbomCli config init' and fill in the SBOM creator, product and supplier contacts.");
        if (!r.Conformant)
            Console.WriteLine("Run 'WinSbomCli validate <sbom> --csv issues.csv' for the per-component list.");
    }

    // ------------------------------------------------------------------ validate / enrich

    private static int Validate(Args a)
    {
        var file = a.Positional().FirstOrDefault() ?? throw new ArgumentException("validate needs an SBOM file");
        var csv = a.Opt("csv");
        var json = a.Opt("json");
        var (cfg, _) = LoadConfig(a);
        a.EnsureConsumed();
        var inv = CycloneDxReader.Read(file);
        var r = BsiValidator.Validate(inv);
        PrintCompliance(r, cfg);
        if (csv != null) { BsiValidator.WriteCsv(r, csv); Console.WriteLine("Issues written: " + csv); }
        if (json != null)
        {
            File.WriteAllText(json, System.Text.Json.JsonSerializer.Serialize(new { r.Profile, r.Conformant, r.Components, Issues = r.Issues },
                new System.Text.Json.JsonSerializerOptions { WriteIndented = true, Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() } }));
            Console.WriteLine("JSON written: " + json);
        }
        return r.Conformant ? 0 : 2;
    }

    private static int Enrich(Args a)
    {
        var file = a.Positional().FirstOrDefault() ?? throw new ArgumentException("enrich needs an SBOM file");
        var output = a.Opt("out") ?? StripExt(file) + ".bsi.cdx.json";
        var version = a.Opt("version");
        var product = a.Opt("product");
        var (cfg, _) = LoadConfig(a);
        a.EnsureConsumed();
        var inv = CycloneDxReader.Read(file);
        if (product != null) inv.Root.Name = product;
        if (version != null) inv.Root.Version = version;
        inv.SerialNumber = "urn:uuid:" + Guid.NewGuid();     // new document
        inv.Timestamp = DateTimeOffset.UtcNow;
        inv.MetadataProperties.RemoveAll(m => m.Key is "winsbom:read-spec-version" or "winsbom:contains-vulnerabilities");
        BsiProfile.Apply(inv, cfg, Console.WriteLine);
        CycloneDxWriter.Write(inv, output);
        Console.WriteLine($"Enriched SBOM written: {output}");
        PrintCompliance(BsiValidator.Validate(inv), cfg);
        return 0;
    }

    // ------------------------------------------------------------------ assemble

    private static int Assemble(Args a)
    {
        var product = a.Opt("product");
        var version = a.Opt("version");
        var parts = a.Many("part");
        var reference = a.Flag("reference");
        var output = a.Opt("out");
        var (cfg, profile) = LoadConfig(a);
        parts.AddRange(a.Positional());
        a.EnsureConsumed();
        product ??= cfg.Product.Name ?? throw new ArgumentException("--product is required (or product.name in winsbom.json)");
        version ??= cfg.Product.Version ?? throw new ArgumentException("--version is required");
        if (parts.Count == 0) throw new ArgumentException("give the part SBOMs with --part <file> (machine scan, source/build SBOMs)");
        output ??= $"{product}-{version}-delivery.cdx.json".Replace(' ', '_');
        var inv = SbomAssembler.Assemble(product, version, parts, reference, cfg.Product.Manufacturer);
        if (profile == "bsi") BsiProfile.Apply(inv, cfg, Console.WriteLine);
        CycloneDxWriter.Write(inv, output);
        Console.WriteLine($"Delivery SBOM written: {output} ({inv.Components.Count} components from {parts.Count} parts, {(reference ? "referenced" : "merged")})");
        if (profile == "bsi") PrintCompliance(BsiValidator.Validate(inv), cfg);
        return 0;
    }

    // ------------------------------------------------------------------ release registry / monitor

    private static int ReleaseCmd(Args a)
    {
        var pos = a.Positional();
        var sub = pos.FirstOrDefault() ?? throw new ArgumentException("release add | list | verify");
        var registry = a.Opt("registry") ?? throw new ArgumentException("--registry <folder> is required");
        switch (sub)
        {
            case "add":
            {
                var file = pos.ElementAtOrDefault(1) ?? throw new ArgumentException("release add <sbom.cdx.json> --registry <folder>");
                var product = a.Opt("product"); var version = a.Opt("version"); var supportEnd = a.Opt("support-end");
                var date = a.Opt("date"); var correction = a.Opt("correction"); var notes = a.Opt("notes");
                var noValidate = a.Flag("no-validate");
                var (cfg, _) = LoadConfig(a);
                a.EnsureConsumed();
                var inv = CycloneDxReader.Read(file);
                if (!noValidate)
                {
                    var r = BsiValidator.Validate(inv);
                    if (!r.Conformant)
                    {
                        PrintCompliance(r, cfg);
                        Console.Error.WriteLine("The SBOM is not BSI TR-03183-2 conformant. Fix it (enrich/config) or pass --no-validate.");
                        return 2;
                    }
                }
                var reg = ReleaseRegistry.Open(registry);
                var e = reg.Add(file, product, version, supportEnd ?? cfg.Product.SupportEnd, date, correction, notes);
                Console.WriteLine($"Registered {e.Product} {e.Version} → {reg.SbomPath(e)} (SHA-512 {e.Sha512[..16]}…, support until {e.SupportEnd ?? "not set"})");
                return 0;
            }
            case "list":
            {
                a.EnsureConsumed();
                var reg = ReleaseRegistry.Open(registry);
                Console.WriteLine($"{"Product",-28} {"Version",-14} {"Released",-11} {"Support end",-11} {"Comp.",6}  Integrity");
                foreach (var e in reg.Releases)
                    Console.WriteLine($"{e.Product,-28} {e.Version,-14} {e.ReleaseDate,-11} {e.SupportEnd ?? "-",-11} {e.Components,6}  {(reg.VerifyIntegrity(e) ? "ok" : "CHANGED/MISSING")}{(e.InSupport ? "" : "  (out of support)")}");
                return 0;
            }
            case "verify":
            {
                a.EnsureConsumed();
                var reg = ReleaseRegistry.Open(registry);
                var bad = reg.Releases.Where(e => !reg.VerifyIntegrity(e)).ToList();
                foreach (var e in bad) Console.Error.WriteLine($"INTEGRITY FAILURE: {e.Product} {e.Version} ({e.Sbom})");
                Console.WriteLine(bad.Count == 0 ? $"All {reg.Releases.Count} archived SBOMs unchanged." : $"{bad.Count} SBOMs changed or missing.");
                return bad.Count == 0 ? 0 : 2;
            }
            default: throw new ArgumentException("release add | list | verify");
        }
    }

    private static int Monitor(Args a)
    {
        var registry = a.Opt("registry") ?? throw new ArgumentException("--registry <folder> is required");
        var dbPath = a.Opt("db") ?? throw new ArgumentException("--db <vulndb.json.gz> is required");
        var all = a.Flag("all");
        var outFile = a.Opt("out");
        var csafDir = a.Flag("csaf");
        var (cfg, _) = LoadConfig(a);
        a.EnsureConsumed();
        var db = VulnDb.Load(dbPath);
        var reg = ReleaseRegistry.Open(registry);
        if (reg.Releases.Count == 0) { Console.WriteLine("Registry is empty. Add releases with 'release add'."); return 0; }
        var results = ReleaseMonitor.Run(reg, db, all, Console.WriteLine);
        var text = ReleaseMonitor.ToText(results, db);
        Console.WriteLine(text);
        if (outFile != null) { File.WriteAllText(outFile, text); Console.WriteLine("Report written: " + outFile); }
        if (csafDir)
            foreach (var r in results.Where(r => r.Findings.Count > 0))
            {
                var inv = CycloneDxReader.Read(reg.SbomPath(r.Release));
                var vex = Path.Combine(Path.GetDirectoryName(reg.SbomPath(r.Release))!, "vex.csaf.json");
                CsafWriter.Write(vex, inv, r.Findings, TriageStore.Load(reg.TriagePath(r.Release)), cfg, new CsafWriter.Options { Category = "csaf_vex", Status = "interim" });
                Console.WriteLine("CSAF VEX updated: " + vex);
            }
        return results.Any(r => r.NewExploited.Count > 0 || !r.IntegrityOk) ? 3 : 0;
    }

    // ------------------------------------------------------------------ sign / verify

    private static int Sign(Args a)
    {
        var files = a.Positional();
        var pfx = a.Opt("pfx"); var pw = a.Opt("password"); var thumb = a.Opt("thumbprint");
        a.EnsureConsumed();
        if (files.Count == 0) throw new ArgumentException("sign <file>... --pfx <cert.pfx> [--password <pw>] | --thumbprint <thumbprint>");
        using var cert = SbomSigner.LoadCertificate(pfx, pw ?? Environment.GetEnvironmentVariable("WINSBOM_PFX_PASSWORD"), thumb);
        foreach (var f in files) Console.WriteLine("Signed: " + SbomSigner.Sign(f, cert));
        return 0;
    }

    private static int Verify(Args a)
    {
        var files = a.Positional();
        var sig = a.Opt("sig");
        a.EnsureConsumed();
        if (files.Count == 0) throw new ArgumentException("verify <file> [--sig <file.sig.json>]");
        var ok = true;
        foreach (var f in files)
        {
            var (good, msg) = SbomSigner.Verify(f, sig);
            Console.WriteLine($"{(good ? "OK  " : "FAIL")} {f}: {msg}");
            ok &= good;
        }
        return ok ? 0 : 2;
    }

    // ------------------------------------------------------------------ config / viewer

    private static int ConfigCmd(Args a)
    {
        var pos = a.Positional();
        var sub = pos.FirstOrDefault() ?? "show";
        var outPath = a.Opt("out");
        var configPath = a.Opt("config");
        a.EnsureConsumed();
        switch (sub)
        {
            case "init":
                outPath ??= "winsbom.json";
                if (File.Exists(outPath)) throw new ArgumentException(outPath + " already exists");
                File.WriteAllText(outPath, WinSbomConfig.Example());
                Console.WriteLine($"Example configuration written to {Path.GetFullPath(outPath)} – edit it (creator e-mail, product, supplier contacts, licence overrides).");
                Console.WriteLine($"WinSbom looks for winsbom.json in: --config, the current folder, next to the exe, {WinSbomConfig.UserConfigPath}");
                return 0;
            case "show":
                var cfg = WinSbomConfig.Load(configPath);
                Console.WriteLine(cfg.LoadedFrom != null ? "Loaded from " + cfg.LoadedFrom : "No winsbom.json found (defaults).");
                Console.WriteLine($"SBOM creator : {cfg.SbomCreator.Name} <{cfg.SbomCreator.Email}> {cfg.SbomCreator.Url}");
                Console.WriteLine($"Product      : {cfg.Product.Name} {cfg.Product.Version} by {cfg.Product.Manufacturer}, support until {cfg.Product.SupportEnd}");
                Console.WriteLine($"Security     : contact {cfg.Product.SecurityContact}, security.txt {cfg.Product.SecurityTxt}, CVD {cfg.Product.CvdPolicy}");
                Console.WriteLine($"Suppliers    : {cfg.Suppliers.Count}, licence overrides: {cfg.Licences.Overrides.Count}, profile: {cfg.Profile}");
                return 0;
            default: throw new ArgumentException("config init | show");
        }
    }

    private static int Viewer(Args a)
    {
        var outPath = a.Opt("out") ?? "WinSbom-Viewer.html";
        a.EnsureConsumed();
        using var s = typeof(Program).Assembly.GetManifestResourceStream("WinSbom-Viewer.html")
                      ?? throw new InvalidOperationException("viewer resource missing");
        using var f = File.Create(outPath);
        s.CopyTo(f);
        Console.WriteLine($"Offline viewer written: {Path.GetFullPath(outPath)} – open it in any browser (no installation, no network).");
        return 0;
    }

    private static string HelpFor(string cmd) => cmd switch
    {
        "scan" => """
            scan  [--out <file>] [--deep] [--path <dir>]... [--files none|pe|all] [--product <name>] [--version <v>]
                  [--source <dir>]... [--source-only] [--no-hash] [--no-signers] [--no-cpe] [--no-twincat] [--no-hotfixes]
                  [--ms-drivers] [--system-appx] [--ms-app-files] [--csv] [--html] [--quiet] [--config <f>] [--profile bsi|basic]
              Scans this machine. --deep also scans inside application folders. --product/--version name the SBOM's
              primary component (needed for a BSI-conformant SBOM: one SBOM per version).
            """,
        "source" => """
            source <dir>... [--out <file>] [--version <v>] [--product <name>] [--csv] [--html] [--config <f>] [--profile bsi|basic]
              SBOM of C#/.NET and C/C++ source trees (solutions, projects, NuGet lock/assets, vcpkg, Conan, CMake,
              vcxproj property sheets / include+lib dirs, third-party folders, git submodules, vendored headers).
            """,
        "check" => """
            check <sbom> --db <vulndb.json.gz> [--triage <f>] [--min-confidence low|medium|high] [--gate]
                  [--csv <f>] [--html <f>] [--json <f>] [--vex <f>] [--csaf-vex <f>] [--csaf-advisory <f>] [--fail-on critical|high|medium|low]
              --gate: release gate (CRA Annex I Part I (2)(a)) – fails on exploited/affected findings and on medium/high
              confidence findings without a verdict. --csaf-vex/--csaf-advisory: CSAF 2.0 documents (BSI-recommended).
            """,
        "release" => """
            release add <sbom> --registry <dir> [--product <n>] [--version <v>] [--support-end yyyy-mm-dd] [--correction "<reason>"] [--no-validate]
            release list --registry <dir>
            release verify --registry <dir>
              One immutable SBOM per product version (BSI TR-03183-2). Replacing requires --correction (old file is kept).
            """,
        "monitor" => """
            monitor --registry <dir> --db <vulndb.json.gz> [--all] [--out report.txt] [--csaf]
              Re-checks all releases in support; lists new findings and new actively exploited vulnerabilities
              (CISA KEV / ENISA EUVD). Exit code 3 if something new is exploited → assess and, if affected,
              report to the ENISA Single Reporting Platform within 24 h (CRA Art. 14). --csaf writes vex.csaf.json per release.
            """,
        "assemble" => """
            assemble --product <name> --version <v> --part <sbom>... [--reference] [--out <file>]
              Builds the delivery-item SBOM of an equipment release (e.g. machine scan + source SBOMs of your software).
              --reference keeps parts as separate SBOMs linked by BOM-Link instead of merging.
            """,
        _ => Usage,
    };
}
