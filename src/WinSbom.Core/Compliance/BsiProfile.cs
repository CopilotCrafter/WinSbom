using System.Text.RegularExpressions;
using WinSbom.Core.Model;
using WinSbom.Core.Util;

namespace WinSbom.Core.Compliance;

/// <summary>
/// Applies the BSI TR-03183-2 v2.1.0 data model to an inventory before it is written:
/// SBOM creator, product metadata, per-component filename / executable / archive / structured properties,
/// deployable-form references with SHA-512, licences (declared + concluded) and completeness (compositions).
/// </summary>
public static class BsiProfile
{
    public const string Name = "BSI TR-03183-2 v2.1.0";
    public const string PropExecutable = "bsi:component:executable";
    public const string PropArchive = "bsi:component:archive";
    public const string PropStructured = "bsi:component:structured";
    public const string PropFilename = "bsi:component:filename";
    public const string PropEffectiveLicence = "bsi:component:effectiveLicence";

    public static void Apply(Inventory inv, WinSbomConfig cfg, Action<string>? log = null, bool resolveLicences = true)
    {
        // SBOM creator
        var cr = cfg.SbomCreator;
        if (!string.IsNullOrWhiteSpace(cr.Email) || !string.IsNullOrWhiteSpace(cr.Url) || !string.IsNullOrWhiteSpace(cr.Name))
            inv.Creator = new Party { Name = cr.Name, Email = cr.Email, Url = cr.Url };

        // Product metadata on the root (source / delivery SBOMs describe the product)
        var root = inv.Root;
        var p = cfg.Product;
        if (!string.IsNullOrWhiteSpace(p.Name) && root.BomRef is "source-root" or "product") root.Name = p.Name!;
        if (!string.IsNullOrWhiteSpace(p.Version) && root.Version == null) root.Version = p.Version;
        // the product's manufacturer is the creator of the primary component
        root.Supplier ??= p.Manufacturer ?? cr.Name;
        if (p.Manufacturer != null && cfg.Suppliers.TryGetValue(p.Manufacturer, out var mc)) { root.SupplierUrl ??= mc.Url; root.SupplierEmail ??= mc.Email; }
        root.SupplierUrl ??= p.Url ?? cr.Url;
        root.SupplierEmail ??= cr.Email;
        root.AddExternalRef("rfc-9116", p.SecurityTxt);
        root.AddExternalRef("website", p.Url);
        if (!string.IsNullOrWhiteSpace(p.SecurityContact))
            root.AddExternalRef("security-contact", p.SecurityContact!.Contains('@') && !p.SecurityContact.StartsWith("mailto:") ? "mailto:" + p.SecurityContact : p.SecurityContact);
        root.AddExternalRef("advisories", p.CvdPolicy, "Coordinated vulnerability disclosure policy");
        root.SetProperty("winsbom:support-end", p.SupportEnd);

        // Own software (projects of the scanned source trees, the product itself): creator = manufacturer
        var own = inv.All.Where(c => c == root || c.GetProperty("winsbom:own-component") == "true").ToList();
        foreach (var c in own)
        {
            if (c != root)
            {
                c.Supplier ??= root.Supplier;
                c.SupplierUrl ??= root.SupplierUrl;
                c.SupplierEmail ??= root.SupplierEmail;
                if (c.Version == null && root.Version != null) { c.Version = root.Version; c.SetProperty("winsbom:version-source", "product version"); }
            }
            if (!string.IsNullOrWhiteSpace(cfg.Licences.OwnSoftware) && c.ConcludedLicenses.Count == 0)
            {
                c.ConcludedLicenses.Add(cfg.Licences.OwnSoftware!);
                if (c.Licenses.Count == 0) c.Licenses.Add(cfg.Licences.OwnSoftware!);
            }
            OwnBuildOutput(c);
        }

        if (resolveLicences) new LicenceResolver(cfg, log).Resolve(inv);

        foreach (var c in inv.All) Classify(c);

        // Completeness: components whose version or dependencies are unknown
        foreach (var c in inv.Components)
        {
            var key = c.GetProperty(Props.Key) ?? "";
            if (c.Version == null || key.Contains("unresolved") || key.StartsWith("cpp-include-only") || key.StartsWith("cmake-find")
                || c.GetProperty("winsbom:nuget-resolution")?.StartsWith("declared") == true)
                inv.Incomplete.Add(c.BomRef);
        }
        inv.MetadataProperties.RemoveAll(m => m.Key == "winsbom:profile");
        inv.MetadataProperties.Add(new("winsbom:profile", Name));
    }

    /// <summary>For own projects: the newest build output (bin/…/AssemblyName.dll|exe, x64/Release/Project.exe|dll|lib) as deployable form.</summary>
    private static void OwnBuildOutput(Component c)
    {
        if (c.Sha512 != null) return;
        var proj = c.GetProperty(Props.Path);
        if (proj == null || !File.Exists(proj) || !Regex.IsMatch(proj, @"\.(cs|vb|fs|vcx)proj$", RegexOptions.IgnoreCase)) return;
        var dir = Path.GetDirectoryName(proj)!;
        var stem = c.GetProperty("winsbom:assembly-name") ?? Path.GetFileNameWithoutExtension(proj);
        var exts = new[] { ".exe", ".dll", ".lib" };
        string? best = null; DateTime bestTime = default;
        foreach (var sub in new[] { "bin", "x64", "x86", "Release", "Debug", Path.Combine("..", "x64"), Path.Combine("..", "bin") })
        {
            var d = Path.GetFullPath(Path.Combine(dir, sub));
            if (!Directory.Exists(d)) continue;
            IEnumerable<string> files;
            try { files = Directory.EnumerateFiles(d, stem + ".*", new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 4, IgnoreInaccessible = true }); }
            catch { continue; }
            foreach (var f in files.Where(f => exts.Contains(Path.GetExtension(f).ToLowerInvariant()) && !f.Contains(Path.DirectorySeparatorChar + "obj" + Path.DirectorySeparatorChar)))
            {
                var t = File.GetLastWriteTimeUtc(f);
                // prefer Release builds
                var score = t.AddYears(f.Contains("Release", StringComparison.OrdinalIgnoreCase) ? 100 : 0);
                if (best == null || score > bestTime) { best = f; bestTime = score; }
            }
        }
        if (best == null) return;
        c.SetProperty(Props.Path + "-build-output", best);
        FileInspector.AddHashes(c, best);
        c.SetProperty("winsbom:build-output", best);
        try { c.AddExternalRef("distribution", new Uri(best).AbsoluteUri, "build output"); } catch { }
    }

    /// <summary>Sets filename, executable/archive/structured and the deployable-form reference.</summary>
    public static void Classify(Component c)
    {
        var path = c.GetProperty("winsbom:deployable-file") ?? c.GetProperty("winsbom:build-output") ?? c.GetProperty(Props.Path);
        var purl = Purl.Parse(c.Purl);
        var ext = path != null && File.Exists(path) ? Path.GetExtension(path).ToLowerInvariant() : "";

        // Filename of the deployable form
        if (c.GetProperty(PropFilename) == null)
        {
            string? fn = null;
            if (path != null && File.Exists(path)) fn = Path.GetFileName(path);
            else if (purl is { } pp && pp.Version != null)
                fn = pp.Type switch
                {
                    "nuget" => $"{pp.Name.ToLowerInvariant()}.{pp.Version.ToLowerInvariant()}.nupkg",
                    "npm" => $"{pp.Name}-{pp.Version}.tgz",
                    "maven" => $"{pp.Name}-{pp.Version}.jar",
                    _ => null,
                };
            c.SetProperty(PropFilename, fn);
        }

        // executable / archive / structured (exactly once each)
        string exe, arc, str;
        var managed = c.GetProperty(Props.Managed) == "true";
        if (ext is ".exe" or ".dll" or ".sys" or ".ocx" or ".so" or ".dylib" or ".drv" or ".cpl" or ".scr")
        { exe = "executable"; arc = "no archive"; str = managed ? "structured" : "unstructured"; }
        else if (ext is ".jar" or ".war" or ".ear")
        { exe = "executable"; arc = "archive"; str = "structured"; }
        else if (ext is ".zip" or ".nupkg" or ".tgz" or ".gz" or ".7z" or ".whl" or ".cab" or ".msi" or ".tnzip" or ".compiled-library" or ".library")
        { exe = ext is ".msi" or ".compiled-library" ? "executable" : "non-executable"; arc = "archive"; str = "structured"; }
        else if (ext is ".lib" or ".a")
        { exe = "non-executable"; arc = "archive"; str = "unstructured"; }
        else if (purl is { Type: "nuget" })
        { exe = "non-executable"; arc = "archive"; str = "structured"; }          // .nupkg
        else if (purl is { Type: "npm" or "pypi" })
        { exe = "executable"; arc = "no archive"; str = "structured"; }          // interpreted code, unpacked
        else if (purl is { Type: "maven" })
        { exe = "executable"; arc = "archive"; str = "structured"; }
        else if (c.GetProperty("winsbom:language") == "C/C++" && c.Type == ComponentTypes.Library)
        { exe = "non-executable"; arc = "no archive"; str = "structured"; }      // source / headers / build input
        else if (c.Type is ComponentTypes.Application or ComponentTypes.Framework or ComponentTypes.OperatingSystem or ComponentTypes.DeviceDriver or ComponentTypes.Firmware or ComponentTypes.Device)
        { exe = "executable"; arc = "no archive"; str = "unstructured"; }
        else if (c.Type == ComponentTypes.File)
        { exe = "non-executable"; arc = "no archive"; str = ext is ".xml" or ".json" or ".txt" or ".ini" or ".config" ? "structured" : "unstructured"; }
        else
        { exe = "non-executable"; arc = "no archive"; str = "structured"; }
        if (c.GetProperty(PropExecutable) == null) c.SetProperty(PropExecutable, exe);
        if (c.GetProperty(PropArchive) == null) c.SetProperty(PropArchive, arc);
        if (c.GetProperty(PropStructured) == null) c.SetProperty(PropStructured, str);

        // Deployable form (externalReferences type distribution, with SHA-512) and source code URI
        var url = DistributionUrl(c, purl, path);
        var sha512 = c.Hashes.FirstOrDefault(h => h.Alg == "SHA-512");
        if (url != null)
        {
            var dist = c.ExternalReferences.FirstOrDefault(e => e.Type == "distribution");
            if (dist == null) { dist = new ExternalRef { Type = "distribution", Url = url }; c.ExternalReferences.Add(dist); }
            if (sha512 != null && !dist.Hashes.Any(h => h.Alg == "SHA-512")) dist.Hashes.Add(new HashValue { Alg = "SHA-512", Content = sha512.Content });
        }
        if (purl is { Type: "github" } gh)
            c.AddExternalRef("source-distribution", $"https://github.com/{gh.Namespace}/{gh.Name}" + (gh.Version != null ? "/tree/" + gh.Version : ""));
        c.AddExternalRef("source-distribution", c.GetProperty("winsbom:source-url"));
    }

    private static string? DistributionUrl(Component c, (string Type, string? Namespace, string Name, string? Version)? purl, string? path)
    {
        if (purl is { } p && p.Version != null)
        {
            switch (p.Type)
            {
                case "nuget": return $"https://www.nuget.org/api/v2/package/{p.Name}/{p.Version}";
                case "npm": return p.Namespace != null
                    ? $"https://registry.npmjs.org/{p.Namespace}/{p.Name}/-/{p.Name}-{p.Version}.tgz"
                    : $"https://registry.npmjs.org/{p.Name}/-/{p.Name}-{p.Version}.tgz";
                case "pypi": return $"https://pypi.org/project/{p.Name}/{p.Version}/";
                case "maven": return $"https://repo1.maven.org/maven2/{p.Namespace!.Replace('.', '/')}/{p.Name}/{p.Version}/{p.Name}-{p.Version}.jar";
            }
        }
        if (path != null && File.Exists(path))
        {
            try { return new Uri(Path.GetFullPath(path)).AbsoluteUri; } catch { return null; }
        }
        return null;
    }
}
