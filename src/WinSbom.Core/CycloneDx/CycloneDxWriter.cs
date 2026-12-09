using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using WinSbom.Core.Model;
using WinSbom.Core.Vuln;

namespace WinSbom.Core.CycloneDx;

/// <summary>Writes CycloneDX 1.6 JSON. Optionally embeds vulnerabilities (VEX) or writes a standalone VEX document.</summary>
public static class CycloneDxWriter
{
    public const string SpecVersion = "1.6";

    public static void Write(Inventory inv, string path, IEnumerable<Finding>? findings = null, TriageStore? triage = null)
    {
        using var fs = File.Create(path);
        Write(inv, fs, findings, triage);
    }

    public static void Write(Inventory inv, Stream stream, IEnumerable<Finding>? findings = null, TriageStore? triage = null)
    {
        using var w = new Utf8JsonWriter(stream, new JsonWriterOptions { Indented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
        w.WriteStartObject();
        w.WriteString("$schema", "http://cyclonedx.org/schema/bom-1.6.schema.json");
        w.WriteString("bomFormat", "CycloneDX");
        w.WriteString("specVersion", SpecVersion);
        w.WriteString("serialNumber", inv.SerialNumber);
        w.WriteNumber("version", 1);
        WriteMetadata(w, inv);

        w.WritePropertyName("components");
        w.WriteStartArray();
        foreach (var c in inv.Components) WriteComponent(w, c);
        w.WriteEndArray();

        w.WritePropertyName("dependencies");
        w.WriteStartArray();
        var known = new HashSet<string>(inv.All.Select(c => c.BomRef));
        foreach (var c in inv.All)
        {
            w.WriteStartObject();
            w.WriteString("ref", c.BomRef);
            w.WritePropertyName("dependsOn");
            w.WriteStartArray();
            foreach (var d in c.DependsOn.Where(known.Contains).Distinct()) w.WriteStringValue(d);
            w.WriteEndArray();
            w.WriteEndObject();
        }
        w.WriteEndArray();

        WriteCompositions(w, inv, known);

        if (findings != null) WriteVulnerabilities(w, findings, triage, null);
        w.WriteEndObject();
    }

    private static void WriteCompositions(Utf8JsonWriter w, Inventory inv, HashSet<string> known)
    {
        var incomplete = inv.Incomplete.Where(known.Contains).ToList();
        w.WritePropertyName("compositions");
        w.WriteStartArray();
        if (incomplete.Count > 0)
        {
            w.WriteStartObject();
            w.WriteString("aggregate", "incomplete");
            w.WritePropertyName("assemblies");
            w.WriteStartArray();
            foreach (var r in incomplete) w.WriteStringValue(r);
            w.WriteEndArray();
            w.WriteEndObject();
        }
        w.WriteStartObject();
        w.WriteString("aggregate", incomplete.Count > 0 ? "incomplete" : "unknown");
        w.WritePropertyName("dependencies");
        w.WriteStartArray();
        w.WriteStringValue(inv.Root.BomRef);
        w.WriteEndArray();
        w.WriteEndObject();
        w.WriteEndArray();
    }

    private static void WriteOrg(Utf8JsonWriter w, string name, string? url, string? email)
    {
        w.WriteStartObject();
        w.WriteString("name", name);
        if (!string.IsNullOrWhiteSpace(url))
        {
            w.WritePropertyName("url");
            w.WriteStartArray(); w.WriteStringValue(url); w.WriteEndArray();
        }
        if (!string.IsNullOrWhiteSpace(email))
        {
            w.WritePropertyName("contact");
            w.WriteStartArray(); w.WriteStartObject(); w.WriteString("email", email); w.WriteEndObject(); w.WriteEndArray();
        }
        w.WriteEndObject();
    }

    /// <summary>Standalone VEX: vulnerabilities only, affects refs use BOM-Link to the scanned SBOM.</summary>
    public static void WriteVex(Inventory inv, IEnumerable<Finding> findings, TriageStore? triage, string path)
    {
        using var fs = File.Create(path);
        using var w = new Utf8JsonWriter(fs, new JsonWriterOptions { Indented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
        w.WriteStartObject();
        w.WriteString("bomFormat", "CycloneDX");
        w.WriteString("specVersion", SpecVersion);
        w.WriteString("serialNumber", "urn:uuid:" + Guid.NewGuid());
        w.WriteNumber("version", 1);
        w.WritePropertyName("metadata");
        w.WriteStartObject();
        w.WriteString("timestamp", DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"));
        WriteTools(w, inv.ToolVersion);
        w.WriteEndObject();
        var bomLink = inv.SerialNumber.Replace("urn:uuid:", "urn:cdx:") + "/1#";
        WriteVulnerabilities(w, findings, triage, bomLink);
        w.WriteEndObject();
    }

    private static void WriteMetadata(Utf8JsonWriter w, Inventory inv)
    {
        w.WritePropertyName("metadata");
        w.WriteStartObject();
        w.WriteString("timestamp", inv.Timestamp.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ"));
        w.WritePropertyName("lifecycles");
        w.WriteStartArray();
        foreach (var phase in inv.Lifecycles.Distinct()) { w.WriteStartObject(); w.WriteString("phase", phase); w.WriteEndObject(); }
        w.WriteEndArray();
        WriteTools(w, inv.ToolVersion);
        if (inv.Creator != null && !inv.Creator.IsEmpty)
        {
            // BSI TR-03183-2: creator of the SBOM -> metadata.manufacturer (url) / contact (email)
            w.WritePropertyName("manufacturer");
            WriteOrg(w, inv.Creator.Name ?? inv.Creator.Email ?? inv.Creator.Url!, inv.Creator.Url, inv.Creator.Email);
        }
        w.WritePropertyName("component");
        WriteComponent(w, inv.Root, includeRef: true);
        var props = inv.MetadataProperties.ToList();
        foreach (var s in inv.Collectors)
            props.Add(new("winsbom:collector-status", $"{s.Name}|{s.Status}|{s.Components}|{s.Seconds}|{s.Message}"));
        WriteProperties(w, props);
        w.WriteEndObject();
    }

    private static void WriteTools(Utf8JsonWriter w, string version)
    {
        w.WritePropertyName("tools");
        w.WriteStartObject();
        w.WritePropertyName("components");
        w.WriteStartArray();
        w.WriteStartObject();
        w.WriteString("type", "application");
        w.WriteString("name", "WinSbom");
        w.WriteString("version", version);
        w.WriteEndObject();
        w.WriteEndArray();
        w.WriteEndObject();
    }

    private static void WriteComponent(Utf8JsonWriter w, Component c, bool includeRef = true)
    {
        w.WriteStartObject();
        w.WriteString("type", c.Type);
        if (includeRef) w.WriteString("bom-ref", c.BomRef);
        if (!string.IsNullOrEmpty(c.Supplier) || c.SupplierUrl != null || c.SupplierEmail != null)
        {
            var name = c.Supplier ?? c.SupplierUrl ?? c.SupplierEmail!;
            // BSI "Component creator" -> manufacturer (url / contact email); supplier kept for other consumers
            w.WritePropertyName("manufacturer");
            WriteOrg(w, name, c.SupplierUrl, c.SupplierEmail);
            w.WritePropertyName("supplier");
            WriteOrg(w, name, c.SupplierUrl, null);
        }
        if (!string.IsNullOrEmpty(c.Group)) w.WriteString("group", c.Group);
        w.WriteString("name", string.IsNullOrEmpty(c.Name) ? "(unnamed)" : c.Name);
        if (!string.IsNullOrEmpty(c.Version)) w.WriteString("version", c.Version);
        if (!string.IsNullOrEmpty(c.Description)) w.WriteString("description", c.Description);
        if (c.Hashes.Count > 0)
        {
            w.WritePropertyName("hashes");
            w.WriteStartArray();
            foreach (var h in c.Hashes)
            {
                w.WriteStartObject(); w.WriteString("alg", h.Alg); w.WriteString("content", h.Content); w.WriteEndObject();
            }
            w.WriteEndArray();
        }
        WriteLicences(w, c);
        if (!string.IsNullOrEmpty(c.Cpe)) w.WriteString("cpe", c.Cpe);
        if (!string.IsNullOrEmpty(c.Purl)) w.WriteString("purl", c.Purl);
        if (c.ExternalReferences.Count > 0)
        {
            w.WritePropertyName("externalReferences");
            w.WriteStartArray();
            foreach (var r in c.ExternalReferences)
            {
                w.WriteStartObject();
                w.WriteString("type", r.Type);
                w.WriteString("url", r.Url);
                if (r.Comment != null) w.WriteString("comment", r.Comment);
                if (r.Hashes.Count > 0)
                {
                    w.WritePropertyName("hashes");
                    w.WriteStartArray();
                    foreach (var h in r.Hashes) { w.WriteStartObject(); w.WriteString("alg", h.Alg); w.WriteString("content", h.Content); w.WriteEndObject(); }
                    w.WriteEndArray();
                }
                w.WriteEndObject();
            }
            w.WriteEndArray();
        }
        WriteProperties(w, c.Properties);
        w.WriteEndObject();
    }

    /// <summary>
    /// CycloneDX 1.6 licences: either a list of license objects, or exactly one expression.
    /// Original licences -> acknowledgement "declared", distribution licences -> "concluded" (BSI TR-03183-2 mapping).
    /// </summary>
    private static void WriteLicences(Utf8JsonWriter w, Component c)
    {
        var entries = new List<(string Value, string Ack)>();
        foreach (var l in c.Licenses.Distinct()) entries.Add((l, "declared"));
        foreach (var l in c.ConcludedLicenses.Distinct()) entries.Add((l, "concluded"));
        if (entries.Count == 0) return;
        w.WritePropertyName("licenses");
        w.WriteStartArray();
        var expr = entries.FirstOrDefault(e => WinSbom.Core.Compliance.Spdx.IsExpression(e.Value));
        if (expr.Value != null)
        {
            // only one expression allowed: prefer the concluded (distribution) one
            var pick = entries.Where(e => WinSbom.Core.Compliance.Spdx.IsExpression(e.Value)).OrderBy(e => e.Ack == "concluded" ? 0 : 1).First();
            w.WriteStartObject(); w.WriteString("expression", pick.Value); w.WriteString("acknowledgement", pick.Ack); w.WriteEndObject();
        }
        else
        {
            foreach (var (value, ack) in entries)
            {
                w.WriteStartObject();
                w.WritePropertyName("license");
                w.WriteStartObject();
                if (WinSbom.Core.Compliance.Spdx.KnownIds.Contains(value) || value.StartsWith("LicenseRef-")) w.WriteString(value.StartsWith("LicenseRef-") ? "name" : "id", value);
                else w.WriteString("name", value);
                w.WriteString("acknowledgement", ack);
                w.WriteEndObject();
                w.WriteEndObject();
            }
        }
        w.WriteEndArray();
    }

    private static void WriteProperties(Utf8JsonWriter w, IEnumerable<KeyValuePair<string, string>> props)
    {
        var list = props.Where(p => !string.IsNullOrEmpty(p.Value)).ToList();
        if (list.Count == 0) return;
        w.WritePropertyName("properties");
        w.WriteStartArray();
        foreach (var p in list)
        {
            w.WriteStartObject(); w.WriteString("name", p.Key); w.WriteString("value", p.Value); w.WriteEndObject();
        }
        w.WriteEndArray();
    }

    private static void WriteVulnerabilities(Utf8JsonWriter w, IEnumerable<Finding> findings, TriageStore? triage, string? bomLinkPrefix)
    {
        w.WritePropertyName("vulnerabilities");
        w.WriteStartArray();
        foreach (var group in findings.GroupBy(f => f.Id))
        {
            var f = group.First();
            w.WriteStartObject();
            w.WriteString("bom-ref", "vuln:" + f.Id);
            w.WriteString("id", f.Id);
            w.WritePropertyName("source");
            w.WriteStartObject();
            w.WriteString("name", f.Id.StartsWith("CVE-") ? "NVD" : f.Source);
            if (f.Url != null) w.WriteString("url", f.Url);
            w.WriteEndObject();
            if (f.Score != null || f.Severity != null)
            {
                w.WritePropertyName("ratings");
                w.WriteStartArray();
                w.WriteStartObject();
                if (f.Score != null) w.WriteNumber("score", f.Score.Value);
                if (f.Severity != null) w.WriteString("severity", f.Severity.ToLowerInvariant());
                w.WriteString("method", f.Vector?.StartsWith("CVSS:4") == true ? "CVSSv4" : f.Vector?.StartsWith("CVSS:3") == true ? "CVSSv31" : f.Vector != null ? "CVSSv2" : "other");
                if (f.Vector != null) w.WriteString("vector", f.Vector);
                w.WriteEndObject();
                w.WriteEndArray();
            }
            if (f.Aliases.Count > 0)
            {
                w.WritePropertyName("references");
                w.WriteStartArray();
                foreach (var a in f.Aliases.Distinct().Where(a => a != f.Id))
                {
                    w.WriteStartObject(); w.WriteString("id", a);
                    w.WritePropertyName("source"); w.WriteStartObject(); w.WriteString("name", a.StartsWith("GHSA") ? "GitHub" : a.StartsWith("CVE") ? "NVD" : "OSV"); w.WriteEndObject();
                    w.WriteEndObject();
                }
                w.WriteEndArray();
            }
            if (f.Summary != null) w.WriteString("description", f.Summary);
            if (f.FixedVersion != null) w.WriteString("recommendation", "Upgrade to " + f.FixedVersion + " or later");

            // Analysis: the "worst" verdict across affected components
            var verdicts = group.Select(g => triage?.Get(g)).ToList();
            var state = AggregateState(verdicts);
            w.WritePropertyName("analysis");
            w.WriteStartObject();
            w.WriteString("state", state);
            var notAffected = verdicts.FirstOrDefault(v => v?.Status == TriageStatus.NotAffected);
            if (state == "not_affected" && notAffected?.Justification != null) w.WriteString("justification", notAffected.Justification);
            var details = string.Join("\n", group.Zip(verdicts).Where(z => !string.IsNullOrEmpty(z.Second?.Comment))
                .Select(z => $"{z.First.ComponentName} {z.First.ComponentVersion}: {z.Second!.Comment}"));
            if (details.Length > 0) w.WriteString("detail", details);
            w.WriteEndObject();

            w.WritePropertyName("affects");
            w.WriteStartArray();
            foreach (var g in group.DistinctBy(g => g.ComponentRef))
            {
                w.WriteStartObject();
                w.WriteString("ref", (bomLinkPrefix ?? "") + g.ComponentRef);
                w.WriteEndObject();
            }
            w.WriteEndArray();

            var props = new List<KeyValuePair<string, string>>
            {
                new("winsbom:match-source", string.Join(",", group.Select(g => g.Source).Distinct())),
                new("winsbom:confidence", string.Join(",", group.Select(g => g.Confidence.ToString().ToLowerInvariant()).Distinct())),
            };
            if (f.Kev) props.Add(new("winsbom:cisa-kev", "true"));
            WriteProperties(w, props);
            w.WriteEndObject();
        }
        w.WriteEndArray();
    }

    private static string AggregateState(List<TriageEntry?> verdicts)
    {
        if (verdicts.Any(v => v == null || v.Status == TriageStatus.Open)) return verdicts.Any(v => v?.Status == TriageStatus.Affected) ? "exploitable" : "in_triage";
        if (verdicts.Any(v => v!.Status == TriageStatus.Affected)) return "exploitable";
        if (verdicts.All(v => v!.Status == TriageStatus.FalsePositive)) return "false_positive";
        if (verdicts.All(v => v!.Status == TriageStatus.Resolved)) return "resolved";
        return "not_affected";
    }
}
