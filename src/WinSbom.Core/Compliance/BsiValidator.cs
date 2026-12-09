using System.Text;
using System.Text.RegularExpressions;
using WinSbom.Core.Model;

namespace WinSbom.Core.Compliance;

public enum IssueLevel { Required, Additional, Optional, Info }

public sealed class ComplianceIssue
{
    public IssueLevel Level { get; set; }
    public string Field { get; set; } = "";
    public string? ComponentRef { get; set; }
    public string? Component { get; set; }
    public string? Version { get; set; }
    public string Message { get; set; } = "";
}

public sealed class ComplianceReport
{
    public string Profile { get; set; } = BsiProfile.Name;
    public int Components { get; set; }
    public List<ComplianceIssue> Issues { get; } = new();
    public int Required => Issues.Count(i => i.Level == IssueLevel.Required);
    public bool Conformant => Required == 0;

    /// <summary>Per field: how many components miss it (required fields first).</summary>
    public IEnumerable<(string Field, IssueLevel Level, int Count)> Summary() =>
        Issues.Where(i => i.ComponentRef != null).GroupBy(i => (i.Field, i.Level))
            .Select(g => (g.Key.Field, g.Key.Level, g.Count())).OrderBy(x => x.Level).ThenByDescending(x => x.Item3);

    public string ToText()
    {
        var sb = new StringBuilder();
        sb.AppendLine($"{Profile} check: {(Conformant ? "CONFORMANT" : "NOT CONFORMANT")} ({Components} components, {Required} required-field findings)");
        foreach (var i in Issues.Where(i => i.ComponentRef == null)) sb.AppendLine($"  [{i.Level}] SBOM: {i.Field} – {i.Message}");
        sb.AppendLine();
        sb.AppendLine("  Level       Field                                  Components missing it");
        foreach (var (f, l, n) in Summary()) sb.AppendLine($"  {l,-11} {f,-38} {n,6}  ({100.0 * n / Math.Max(1, Components):0}%)");
        return sb.ToString();
    }
}

/// <summary>Checks an SBOM against the BSI TR-03183-2 v2.1.0 data fields (Tables 2–6) and format rules.</summary>
public static class BsiValidator
{
    public static ComplianceReport Validate(Inventory inv)
    {
        var r = new ComplianceReport { Components = inv.Components.Count };
        void Sbom(IssueLevel l, string field, string msg) => r.Issues.Add(new ComplianceIssue { Level = l, Field = field, Message = msg });

        // ---- SBOM level (Table 2 / 4)
        var spec = inv.MetadataProperties.FirstOrDefault(m => m.Key == "winsbom:read-spec-version").Value;
        if (spec != null && VersionLess(spec, "1.6")) Sbom(IssueLevel.Required, "Format", $"CycloneDX {spec}; BSI requires 1.6 or higher");
        if (inv.Creator == null || (string.IsNullOrWhiteSpace(inv.Creator.Email) && string.IsNullOrWhiteSpace(inv.Creator.Url)))
            Sbom(IssueLevel.Required, "Creator of the SBOM", "no e-mail address or URL (set sbomCreator in winsbom.json)");
        if (inv.Timestamp == default) Sbom(IssueLevel.Required, "Timestamp", "missing");
        if (string.IsNullOrWhiteSpace(inv.SerialNumber)) Sbom(IssueLevel.Additional, "SBOM-URI", "serialNumber missing");
        if (inv.MetadataProperties.Any(m => m.Key == "winsbom:contains-vulnerabilities"))
            Sbom(IssueLevel.Required, "No vulnerability information", "the SBOM contains vulnerabilities; BSI requires them in a separate document (CSAF/VEX)");
        if (string.IsNullOrWhiteSpace(inv.Root.Version))
            Sbom(IssueLevel.Required, "Product version", "the SBOM's primary component has no version (one SBOM per software version)");

        // ---- Component level
        var depRefs = new HashSet<string>(inv.All.Select(c => c.BomRef));
        foreach (var c in inv.All)
        {
            var isRoot = c == inv.Root;
            void Req(string field, string msg) => r.Issues.Add(new ComplianceIssue { Level = IssueLevel.Required, Field = field, ComponentRef = c.BomRef, Component = c.Name, Version = c.Version, Message = msg });
            void Add(IssueLevel l, string field, string msg) => r.Issues.Add(new ComplianceIssue { Level = l, Field = field, ComponentRef = c.BomRef, Component = c.Name, Version = c.Version, Message = msg });

            if (string.IsNullOrWhiteSpace(c.SupplierUrl) && string.IsNullOrWhiteSpace(c.SupplierEmail))
                Req("Component creator", string.IsNullOrWhiteSpace(c.Supplier) ? "unknown creator" : $"'{c.Supplier}' has no e-mail/URL (add it under suppliers in winsbom.json)");
            if (string.IsNullOrWhiteSpace(c.Name)) Req("Component name", "missing");
            if (string.IsNullOrWhiteSpace(c.Version)) Req("Component version", "missing");
            if (!isRoot && c.GetProperty(BsiProfile.PropFilename) == null) Req("Filename of the component", "missing");
            if (!depRefs.Contains(c.BomRef)) Req("Dependencies", "not in the dependency graph");
            if (!isRoot && c.ConcludedLicenses.Count == 0) Req("Distribution licences", "missing (acknowledgement=concluded)");
            foreach (var l in c.ConcludedLicenses.Concat(c.Licenses))
                if (!l.StartsWith("LicenseRef-") && !Spdx.IsValidExpression(l) && !Spdx.KnownIds.Contains(l))
                    Req("Licence identifier", $"'{l}' is not an SPDX identifier/expression or LicenseRef");
            if (!isRoot && !HasDeployableSha512(c)) Req("Hash value of the deployable component", "no SHA-512 of the deployable file");
            foreach (var prop in new[] { BsiProfile.PropExecutable, BsiProfile.PropArchive, BsiProfile.PropStructured })
            {
                var n = c.Properties.Count(p => p.Key == prop);
                if (n != 1) Req(prop.Replace("bsi:component:", "") + " property", n == 0 ? "missing" : "must appear exactly once");
            }
            // additional (if they exist)
            if (c.Purl == null && c.Cpe == null && !isRoot) Add(IssueLevel.Additional, "Other unique identifiers", "no purl / CPE");
            if (c.Licenses.Count == 0 && !isRoot) Add(IssueLevel.Additional, "Original licences", "missing (acknowledgement=declared)");
            if (!c.ExternalReferences.Any(e => e.Type == "distribution") && !isRoot) Add(IssueLevel.Additional, "URI of the deployable form", "missing");
            if (!c.ExternalReferences.Any(e => e.Type is "source-distribution" or "vcs") && c.Purl != null) Add(IssueLevel.Additional, "Source code URI", "missing");
            if (isRoot && !c.ExternalReferences.Any(e => e.Type == "rfc-9116")) Add(IssueLevel.Optional, "URL of the security.txt", "missing on the primary component");
            if (inv.Incomplete.Contains(c.BomRef)) Add(IssueLevel.Info, "Completeness", "marked incomplete (version or dependencies not resolvable from the scanned data)");
        }
        return r;
    }

    private static bool HasDeployableSha512(Component c) =>
        c.ExternalReferences.Any(e => e.Type == "distribution" && e.Hashes.Any(h => h.Alg == "SHA-512"))
        || c.Hashes.Any(h => h.Alg == "SHA-512");

    private static bool VersionLess(string a, string b) => Util.VersionComparer.Instance.Compare(a, b) < 0;

    public static void WriteCsv(ComplianceReport r, string path)
    {
        var sb = new StringBuilder("Level;Field;Component;Version;Message;BomRef\n");
        foreach (var i in r.Issues)
            sb.AppendLine(string.Join(';', new[] { i.Level.ToString(), i.Field, i.Component, i.Version, i.Message, i.ComponentRef }.Select(Reports.CsvExporter.Esc)));
        File.WriteAllText(path, sb.ToString(), new UTF8Encoding(true));
    }
}
