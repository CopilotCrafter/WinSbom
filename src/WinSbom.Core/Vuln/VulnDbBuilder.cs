using System.IO.Compression;
using System.Text.Json;
using System.Text.Json.Serialization;
using WinSbom.Core.Util;

namespace WinSbom.Core.Vuln;

/// <summary>
/// Builds a <see cref="VulnDb"/> from a folder of raw feeds:
/// <code>
///   nvd/nvdcve-2.0-YYYY.json(.gz)   NVD JSON 2.0 feeds
///   osv/&lt;Ecosystem&gt;.zip           OSV "all.zip" per ecosystem (NuGet, npm, PyPI, Maven)
///   kev.json                        CISA Known Exploited Vulnerabilities catalog
///   csaf/**/*.json                  CSAF 2.0 advisories (Beckhoff / CERT@VDE, others)
/// </code>
/// </summary>
public static class VulnDbBuilder
{
    private const int MaxDescription = 300;
    private static readonly JsonSerializerOptions Opts = new() { PropertyNameCaseInsensitive = true, AllowTrailingCommas = true };

    public static VulnDb Build(string folder, Action<string>? log = null, CancellationToken ct = default)
    {
        var db = new VulnDb();
        var nvdDir = Path.Combine(folder, "nvd");
        if (Directory.Exists(nvdDir))
        {
            var files = Directory.GetFiles(nvdDir).Where(f => f.EndsWith(".json") || f.EndsWith(".json.gz")).OrderBy(f => f).ToList();
            var total = 0;
            foreach (var f in files)
            {
                ct.ThrowIfCancellationRequested();
                var n = LoadNvd(db, f);
                total += n;
                log?.Invoke($"NVD {Path.GetFileName(f)}: {n} CVEs");
            }
            db.Sources.Add(new VulnSource { Name = "NVD", Records = total, Detail = $"{files.Count} feed files" });
        }

        var osvDir = Path.Combine(folder, "osv");
        if (Directory.Exists(osvDir))
        {
            var total = 0;
            foreach (var zip in Directory.GetFiles(osvDir, "*.zip"))
            {
                ct.ThrowIfCancellationRequested();
                var n = LoadOsvZip(db, zip, ct);
                total += n;
                log?.Invoke($"OSV {Path.GetFileName(zip)}: {n} advisories");
            }
            db.Sources.Add(new VulnSource { Name = "OSV", Records = total });
        }

        var kev = Path.Combine(folder, "kev.json");
        if (File.Exists(kev))
        {
            var n = LoadKev(db, kev);
            db.Sources.Add(new VulnSource { Name = "CISA-KEV", Records = n });
            log?.Invoke($"CISA KEV: {n} entries");
        }

        var euvdDir = Path.Combine(folder, "euvd");
        if (Directory.Exists(euvdDir))
        {
            var n = 0;
            foreach (var f in Directory.GetFiles(euvdDir, "*.json")) n += LoadEuvd(db, f);
            db.Sources.Add(new VulnSource { Name = "ENISA-EUVD-exploited", Records = n });
            log?.Invoke($"ENISA EUVD exploited: {n} entries");
        }

        var csafDir = Path.Combine(folder, "csaf");
        if (Directory.Exists(csafDir))
        {
            var n = 0;
            foreach (var f in Directory.EnumerateFiles(csafDir, "*.json", SearchOption.AllDirectories))
            {
                try { n += LoadCsaf(db, f); }
                catch (Exception ex) { log?.Invoke($"CSAF {Path.GetFileName(f)}: {ex.Message}"); }
            }
            db.Sources.Add(new VulnSource { Name = "CSAF", Records = n });
            log?.Invoke($"CSAF: {n} advisory entries");
        }
        db.Created = DateTimeOffset.UtcNow;
        return db;
    }

    // ================================================================= NVD

    private sealed class NvdFeed { public List<NvdItem>? Vulnerabilities { get; set; } }
    private sealed class NvdItem { public NvdCve? Cve { get; set; } }
    private sealed class NvdCve
    {
        public string Id { get; set; } = "";
        public string? Published { get; set; }
        public string? VulnStatus { get; set; }
        public List<LangValue>? Descriptions { get; set; }
        public NvdMetrics? Metrics { get; set; }
        public List<NvdConfig>? Configurations { get; set; }
    }
    private sealed class LangValue { public string? Lang { get; set; } public string? Value { get; set; } }
    private sealed class NvdMetrics
    {
        public List<NvdMetric>? CvssMetricV40 { get; set; }
        public List<NvdMetric>? CvssMetricV31 { get; set; }
        public List<NvdMetric>? CvssMetricV30 { get; set; }
        public List<NvdMetric>? CvssMetricV2 { get; set; }
    }
    private sealed class NvdMetric { public string? Type { get; set; } public CvssData? CvssData { get; set; } public string? BaseSeverity { get; set; } }
    private sealed class CvssData { public double BaseScore { get; set; } public string? BaseSeverity { get; set; } public string? VectorString { get; set; } }
    private sealed class NvdConfig { public List<NvdNode>? Nodes { get; set; } }
    private sealed class NvdNode { public List<NvdCpeMatch>? CpeMatch { get; set; } }
    private sealed class NvdCpeMatch
    {
        public bool Vulnerable { get; set; }
        public string? Criteria { get; set; }
        public string? VersionStartIncluding { get; set; }
        public string? VersionStartExcluding { get; set; }
        public string? VersionEndIncluding { get; set; }
        public string? VersionEndExcluding { get; set; }
    }

    public static int LoadNvd(VulnDb db, string file)
    {
        using var fs = File.OpenRead(file);
        Stream s = file.EndsWith(".gz") ? new GZipStream(fs, CompressionMode.Decompress) : fs;
        var feed = JsonSerializer.Deserialize<NvdFeed>(s, Opts);
        if (s != fs) s.Dispose();
        var n = 0;
        foreach (var item in feed?.Vulnerabilities ?? new())
        {
            var cve = item.Cve;
            if (cve == null || string.IsNullOrEmpty(cve.Id)) continue;
            if (string.Equals(cve.VulnStatus, "Rejected", StringComparison.OrdinalIgnoreCase)) continue;
            var info = db.Cves.TryGetValue(cve.Id, out var existing) ? existing : new CveInfo();
            var metric = Pick(cve.Metrics);
            if (metric?.CvssData != null)
            {
                info.Score = metric.CvssData.BaseScore;
                info.Severity = (metric.CvssData.BaseSeverity ?? metric.BaseSeverity ?? Finding.SeverityFromScore(metric.CvssData.BaseScore)).ToUpperInvariant();
                info.Vector = metric.CvssData.VectorString;
            }
            var desc = cve.Descriptions?.FirstOrDefault(d => d.Lang == "en")?.Value ?? cve.Descriptions?.FirstOrDefault()?.Value;
            info.Description = Truncate(desc);
            info.Published = cve.Published?.Length >= 10 ? cve.Published[..10] : cve.Published;
            db.Cves[cve.Id] = info;

            var seen = new HashSet<string>();
            foreach (var cfg in cve.Configurations ?? new())
                foreach (var node in cfg.Nodes ?? new())
                    foreach (var m in node.CpeMatch ?? new())
                    {
                        if (!m.Vulnerable || m.Criteria == null) continue;
                        var parts = Cpe.Parse(m.Criteria);
                        if (parts == null) continue;
                        var key = (Cpe.Unescape(parts[3]) + ":" + Cpe.Unescape(parts[4])).ToLowerInvariant();
                        var ver = parts[5] is "*" or "-" ? null : Cpe.Unescape(parts[5]);
                        if (parts[5] == "-") continue; // "not applicable" version
                        var rule = new CpeRule
                        {
                            Cve = cve.Id, Part = parts[2], Version = ver,
                            StartIncluding = m.VersionStartIncluding, StartExcluding = m.VersionStartExcluding,
                            EndIncluding = m.VersionEndIncluding, EndExcluding = m.VersionEndExcluding,
                            TargetHw = parts[11] is "*" or "-" ? null : parts[11],
                        };
                        var sig = $"{key}|{rule.Version}|{rule.StartIncluding}|{rule.StartExcluding}|{rule.EndIncluding}|{rule.EndExcluding}|{rule.TargetHw}";
                        if (!seen.Add(sig)) continue;
                        if (!db.Cpe.TryGetValue(key, out var list)) db.Cpe[key] = list = new List<CpeRule>();
                        list.Add(rule);
                    }
            n++;
        }
        return n;
    }

    private static NvdMetric? Pick(NvdMetrics? m)
    {
        if (m == null) return null;
        foreach (var list in new[] { m.CvssMetricV31, m.CvssMetricV30, m.CvssMetricV40, m.CvssMetricV2 })
        {
            if (list == null || list.Count == 0) continue;
            return list.FirstOrDefault(x => x.Type == "Primary") ?? list[0];
        }
        return null;
    }

    // ================================================================= OSV

    private sealed class OsvDoc
    {
        public string Id { get; set; } = "";
        public List<string>? Aliases { get; set; }
        public string? Summary { get; set; }
        public string? Details { get; set; }
        public string? Withdrawn { get; set; }
        public List<OsvSeverity>? Severity { get; set; }
        public List<OsvAffected>? Affected { get; set; }
        [JsonPropertyName("database_specific")] public JsonElement DatabaseSpecific { get; set; }
    }
    private sealed class OsvSeverity { public string? Type { get; set; } public string? Score { get; set; } }
    private sealed class OsvAffected
    {
        public OsvPackage? Package { get; set; }
        public List<OsvRange>? Ranges { get; set; }
        public List<string>? Versions { get; set; }
    }
    private sealed class OsvPackage { public string? Ecosystem { get; set; } public string? Name { get; set; } }
    private sealed class OsvRange { public string? Type { get; set; } public List<Dictionary<string, string>>? Events { get; set; } }

    public static int LoadOsvZip(VulnDb db, string zipFile, CancellationToken ct = default)
    {
        using var zip = ZipFile.OpenRead(zipFile);
        var n = 0;
        foreach (var e in zip.Entries)
        {
            ct.ThrowIfCancellationRequested();
            if (!e.Name.EndsWith(".json", StringComparison.OrdinalIgnoreCase)) continue;
            using var s = e.Open();
            OsvDoc? doc;
            try { doc = JsonSerializer.Deserialize<OsvDoc>(s, Opts); } catch { continue; }
            if (doc != null && AddOsv(db, doc)) n++;
        }
        return n;
    }

    public static bool AddOsvJson(VulnDb db, string json) =>
        JsonSerializer.Deserialize<OsvDoc>(json, Opts) is { } d && AddOsv(db, d);

    private static bool AddOsv(VulnDb db, OsvDoc doc)
    {
        if (!string.IsNullOrEmpty(doc.Withdrawn) || doc.Affected == null) return false;
        var vector = doc.Severity?.FirstOrDefault(s => s.Type == "CVSS_V3")?.Score ?? doc.Severity?.FirstOrDefault()?.Score;
        double? score = Cvss.BaseScoreV3(vector);
        string? sev = null;
        if (doc.DatabaseSpecific.ValueKind == JsonValueKind.Object && doc.DatabaseSpecific.TryGetProperty("severity", out var ds) && ds.ValueKind == JsonValueKind.String)
            sev = ds.GetString()!.ToUpperInvariant() switch { "MODERATE" => "MEDIUM", var x => x };
        sev ??= score != null ? Finding.SeverityFromScore(score) : null;
        var added = false;
        foreach (var a in doc.Affected)
        {
            var eco = a.Package?.Ecosystem; var name = a.Package?.Name;
            if (eco == null || name == null) continue;
            var key = OsvKey(eco, name);
            if (key == null) continue;
            var rule = new OsvRule
            {
                Id = doc.Id, Aliases = doc.Aliases?.Count > 0 ? doc.Aliases : null,
                Score = score, Severity = sev, Vector = vector,
                Summary = Truncate(doc.Summary ?? doc.Details),
                Versions = a.Versions?.Count > 0 ? a.Versions : null,
            };
            foreach (var r in a.Ranges ?? new())
            {
                if (r.Type is not ("ECOSYSTEM" or "SEMVER") || r.Events == null) continue;
                string? introduced = null;
                foreach (var ev in r.Events)
                {
                    if (ev.TryGetValue("introduced", out var i)) { introduced = i; continue; }
                    if (ev.TryGetValue("fixed", out var f)) { (rule.Ranges ??= new()).Add(new[] { introduced, f, null }); introduced = null; continue; }
                    if (ev.TryGetValue("last_affected", out var l)) { (rule.Ranges ??= new()).Add(new[] { introduced, null, l }); introduced = null; }
                }
                if (introduced != null) (rule.Ranges ??= new()).Add(new[] { introduced, null, null });
            }
            if (rule.Ranges == null && rule.Versions == null) continue;
            if (!db.Osv.TryGetValue(key, out var list)) db.Osv[key] = list = new List<OsvRule>();
            list.Add(rule);
            added = true;
        }
        return added;
    }

    /// <summary>Lookup key shared by builder and matcher.</summary>
    public static string? OsvKey(string ecosystem, string name)
    {
        var eco = ecosystem.Split(':')[0].ToLowerInvariant();
        return eco switch
        {
            "nuget" => "nuget:" + name.ToLowerInvariant(),
            "npm" => "npm:" + name.ToLowerInvariant(),
            "pypi" => "pypi:" + Purl.NormalizePypi(name),
            "maven" => "maven:" + name.ToLowerInvariant(),
            _ => null,
        };
    }

    // ================================================================= CISA KEV

    public static int LoadKev(VulnDb db, string file)
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(file));
        var n = 0;
        if (!doc.RootElement.TryGetProperty("vulnerabilities", out var arr)) return 0;
        foreach (var v in arr.EnumerateArray())
        {
            var id = v.TryGetProperty("cveID", out var c) ? c.GetString() : null;
            if (id == null) continue;
            if (!db.Cves.TryGetValue(id, out var info)) db.Cves[id] = info = new CveInfo
            {
                Description = Truncate(v.TryGetProperty("shortDescription", out var sd) ? sd.GetString() : null),
            };
            info.Kev = true;
            info.KevDateAdded = v.TryGetProperty("dateAdded", out var d) ? d.GetString() : null;
            n++;
        }
        return n;
    }

    // ================================================================= ENISA EUVD

    /// <summary>EUVD search result page ({"items":[...],"total":n}) or a plain array of EUVD records.</summary>
    public static int LoadEuvd(VulnDb db, string file)
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(file));
        var items = doc.RootElement.ValueKind == JsonValueKind.Array ? doc.RootElement
            : doc.RootElement.TryGetProperty("items", out var it) ? it : default;
        if (items.ValueKind != JsonValueKind.Array) return 0;
        var n = 0;
        foreach (var v in items.EnumerateArray())
        {
            var euvd = Str(v, "id");
            var aliases = (Str(v, "aliases") ?? "").Split(new[] { '\n', ',', ' ' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            double? epss = v.TryGetProperty("epss", out var e) && e.TryGetDouble(out var ed) ? ed : null;
            if (epss > 1) epss /= 100.0; // EUVD reports percent
            foreach (var cve in aliases.Where(a => a.StartsWith("CVE-")))
            {
                if (!db.Cves.TryGetValue(cve, out var info))
                {
                    db.Cves[cve] = info = new CveInfo { Description = Truncate(Str(v, "description")) };
                    if (v.TryGetProperty("baseScore", out var bs) && bs.TryGetDouble(out var b) && b > 0)
                    { info.Score = b; info.Severity = Finding.SeverityFromScore(b); info.Vector = Str(v, "baseScoreVector"); }
                }
                info.EuExploited = true;
                info.EuvdId ??= euvd;
                info.Epss ??= epss;
                n++;
            }
        }
        return n;
    }

    // ================================================================= CSAF 2.0

    public static int LoadCsaf(VulnDb db, string file)
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(file), new JsonDocumentOptions { AllowTrailingCommas = true });
        var root = doc.RootElement;
        if (!root.TryGetProperty("document", out var document)) return 0;
        var tracking = document.TryGetProperty("tracking", out var tr) ? tr : default;
        var advId = Str(tracking, "id") ?? Path.GetFileNameWithoutExtension(file);
        var title = Str(document, "title");
        var published = Str(tracking, "initial_release_date");
        var publisher = document.TryGetProperty("publisher", out var pub) ? Str(pub, "name") : null;
        string? url = null;
        if (document.TryGetProperty("references", out var refs))
            foreach (var r in refs.EnumerateArray())
                if (Str(r, "category") == "self" && Str(r, "url") is { } u) { url = u; break; }

        // product id -> product description
        var products = new Dictionary<string, CsafProduct>();
        if (root.TryGetProperty("product_tree", out var tree))
        {
            if (tree.TryGetProperty("branches", out var branches))
                foreach (var b in branches.EnumerateArray()) WalkBranch(b, new CsafProduct(), products);
            if (tree.TryGetProperty("full_product_names", out var fpn))
                foreach (var p in fpn.EnumerateArray()) AddProduct(p, new CsafProduct { Name = Str(p, "name") ?? "" }, products);
            if (tree.TryGetProperty("relationships", out var rels))
                foreach (var r in rels.EnumerateArray())
                {
                    var prodRef = Str(r, "product_reference");
                    if (prodRef == null || !products.TryGetValue(prodRef, out var baseProd)) continue;
                    if (r.TryGetProperty("full_product_name", out var full) && Str(full, "product_id") is { } id)
                        products[id] = new CsafProduct
                        {
                            Vendor = baseProd.Vendor, Name = baseProd.Name, Version = baseProd.Version, Range = baseProd.Range,
                            Cpe = baseProd.Cpe, Purl = baseProd.Purl, FullName = Str(full, "name") ?? baseProd.FullName,
                        };
                }
        }

        var n = 0;
        if (!root.TryGetProperty("vulnerabilities", out var vulns)) return 0;
        foreach (var v in vulns.EnumerateArray())
        {
            var adv = new CsafAdvisory
            {
                AdvisoryId = advId, Id = Str(v, "cve") ?? advId, Title = Str(v, "title") ?? title, Url = url,
                Publisher = publisher, Published = published?.Length >= 10 ? published[..10] : published,
            };
            if (v.TryGetProperty("notes", out var notes))
                adv.Summary = Truncate(notes.EnumerateArray().Where(x => Str(x, "category") is "summary" or "description").Select(x => Str(x, "text")).FirstOrDefault(t => t != null));
            adv.Summary ??= Truncate(title);
            if (v.TryGetProperty("scores", out var scores))
                foreach (var sc in scores.EnumerateArray())
                {
                    if (!sc.TryGetProperty("cvss_v3", out var c3)) continue;
                    if (c3.TryGetProperty("baseScore", out var bs) && bs.TryGetDouble(out var d)) adv.Score = d;
                    adv.Severity = Str(c3, "baseSeverity")?.ToUpperInvariant();
                    adv.Vector = Str(c3, "vectorString");
                    break;
                }
            if (v.TryGetProperty("product_status", out var ps))
            {
                foreach (var cat in new[] { "known_affected", "first_affected", "last_affected" })
                    if (ps.TryGetProperty(cat, out var ids))
                        foreach (var id in ids.EnumerateArray())
                            if (id.GetString() is { } pid && products.TryGetValue(pid, out var p)) adv.Affected.Add(p);
                foreach (var cat in new[] { "fixed", "first_fixed" })
                    if (ps.TryGetProperty(cat, out var ids))
                        foreach (var id in ids.EnumerateArray())
                            if (id.GetString() is { } pid && products.TryGetValue(pid, out var p)) adv.Fixed.Add(p);
            }
            if (adv.Affected.Count == 0) continue;
            db.Csaf.Add(adv);
            // Make sure the CVE exists in the CVE table so KEV/NVD enrichment works both ways
            if (adv.Id.StartsWith("CVE-") && !db.Cves.ContainsKey(adv.Id))
                db.Cves[adv.Id] = new CveInfo { Score = adv.Score, Severity = adv.Severity, Vector = adv.Vector, Description = adv.Summary, Published = adv.Published };
            n++;
        }
        return n;
    }

    private static void WalkBranch(JsonElement b, CsafProduct ctx, Dictionary<string, CsafProduct> products)
    {
        var cur = new CsafProduct { Vendor = ctx.Vendor, Name = ctx.Name, Version = ctx.Version, Range = ctx.Range };
        var name = Str(b, "name") ?? "";
        switch (Str(b, "category"))
        {
            case "vendor": cur.Vendor = name; break;
            case "product_family": cur.Name = string.IsNullOrEmpty(cur.Name) ? name : cur.Name; break;
            case "product_name": cur.Name = name; break;
            case "product_version": cur.Version = name; break;
            case "product_version_range": cur.Range = name; break;
        }
        if (b.TryGetProperty("product", out var prod)) AddProduct(prod, cur, products);
        if (b.TryGetProperty("branches", out var subs))
            foreach (var s in subs.EnumerateArray()) WalkBranch(s, cur, products);
    }

    private static void AddProduct(JsonElement prod, CsafProduct p, Dictionary<string, CsafProduct> products)
    {
        var id = Str(prod, "product_id");
        if (id == null) return;
        p.FullName = Str(prod, "name");
        if (string.IsNullOrEmpty(p.Name)) p.Name = p.FullName ?? id;
        if (prod.TryGetProperty("product_identification_helper", out var h))
        {
            p.Cpe = Str(h, "cpe");
            p.Purl = Str(h, "purl");
        }
        products[id] = p;
    }

    private static string? Str(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static string? Truncate(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return null;
        s = s.Replace("\r", " ").Replace("\n", " ").Trim();
        return s.Length > MaxDescription ? s[..MaxDescription] + "…" : s;
    }
}
