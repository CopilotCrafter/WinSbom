using System.Text.RegularExpressions;
using WinSbom.Core.Model;
using WinSbom.Core.Util;

namespace WinSbom.Core.Vuln;

/// <summary>
/// Matches inventory components against the offline database:
/// <list type="bullet">
/// <item>OSV by package URL (NuGet/npm/PyPI/Maven) – high confidence</item>
/// <item>NVD by CPE – high for derived CPEs (Windows, .NET, TwinCAT), medium for heuristic CPEs, low for loose name matches</item>
/// <item>CSAF vendor advisories (Beckhoff/CERT@VDE) by vendor + product name + version range – medium (high with CPE)</item>
/// </list>
/// </summary>
public sealed class VulnMatcher
{
    private readonly VulnDb _db;
    private readonly Dictionary<string, List<string>> _productIndex; // loose product -> "vendor:product" keys
    private static readonly VersionComparer Cmp = VersionComparer.Instance;

    public VulnMatcher(VulnDb db)
    {
        _db = db;
        _productIndex = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var key in db.Cpe.Keys)
        {
            var product = key[(key.IndexOf(':') + 1)..];
            var loose = Cpe.LooseKey(product);
            if (loose.Length < 3) continue;
            if (!_productIndex.TryGetValue(loose, out var l)) _productIndex[loose] = l = new List<string>();
            l.Add(key);
        }
    }

    public List<Finding> Match(Inventory inv, Action<string>? log = null)
    {
        var results = new Dictionary<(string, string), Finding>();
        void Add(Finding f)
        {
            Enrich(f);
            var k = (f.ComponentRef, f.Id);
            if (results.TryGetValue(k, out var ex))
            {
                if (f.Confidence > ex.Confidence) { f.Aliases = f.Aliases.Union(ex.Aliases).ToList(); f.Source = MergeSource(f.Source, ex.Source); results[k] = f; }
                else { ex.Aliases = ex.Aliases.Union(f.Aliases).ToList(); ex.Source = MergeSource(ex.Source, f.Source); ex.FixedVersion ??= f.FixedVersion; }
            }
            else results[k] = f;
        }

        foreach (var c in inv.Components)
        {
            if (string.IsNullOrEmpty(c.Version)) continue;
            foreach (var f in MatchOsv(c)) Add(f);
            foreach (var f in MatchCpe(c)) Add(f);
            foreach (var f in MatchCsaf(c)) Add(f);
        }
        log?.Invoke($"{results.Count} findings");
        return results.Values
            .OrderByDescending(f => f.Exploited).ThenByDescending(f => f.SeverityRank).ThenByDescending(f => f.Score ?? 0)
            .ThenByDescending(f => f.Confidence).ThenBy(f => f.ComponentName).ToList();
    }

    private static string MergeSource(string a, string b) => a.Split('+').Union(b.Split('+')).Aggregate((x, y) => x + "+" + y);

    // ----------------------------------------------------------------- OSV

    private IEnumerable<Finding> MatchOsv(Component c)
    {
        var p = Purl.Parse(c.Purl);
        if (p == null) yield break;
        var (type, ns, name, version) = p.Value;
        version ??= c.Version;
        if (string.IsNullOrEmpty(version)) yield break;
        string? key = type switch
        {
            "nuget" => VulnDbBuilder.OsvKey("NuGet", name),
            "npm" => VulnDbBuilder.OsvKey("npm", ns != null ? ns + "/" + name : name),
            "pypi" => VulnDbBuilder.OsvKey("PyPI", name),
            "maven" => ns != null ? VulnDbBuilder.OsvKey("Maven", ns + ":" + name) : null,
            _ => null,
        };
        if (key == null || !_db.Osv.TryGetValue(key, out var rules)) yield break;
        foreach (var r in rules)
        {
            var (hit, fixedIn, detail) = OsvAffects(r, version);
            if (!hit) continue;
            var cve = r.Aliases?.FirstOrDefault(a => a.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase));
            var f = NewFinding(c, cve ?? r.Id, "OSV", Confidence.High);
            f.Aliases = (r.Aliases ?? new()).Append(r.Id).Distinct().Where(a => a != f.Id).ToList();
            f.Score = r.Score; f.Severity = r.Severity; f.Vector = r.Vector; f.Summary = r.Summary;
            f.FixedVersion = fixedIn; f.MatchDetail = $"{c.Purl} {detail}";
            f.Url = r.Id.StartsWith("GHSA") ? $"https://github.com/advisories/{r.Id}" : $"https://osv.dev/vulnerability/{r.Id}";
            yield return f;
        }
    }

    public static (bool Hit, string? FixedIn, string Detail) OsvAffects(OsvRule r, string version)
    {
        if (r.Versions != null && r.Versions.Any(v => Cmp.Compare(v, version) == 0))
            return (true, r.Ranges?.Select(x => x[1]).FirstOrDefault(x => x != null && Cmp.Compare(x, version) > 0), "listed version");
        foreach (var range in r.Ranges ?? new())
        {
            var intro = range[0]; var fix = range[1]; var last = range[2];
            if (intro != null && intro != "0" && Cmp.Compare(version, intro) < 0) continue;
            if (fix != null && Cmp.Compare(version, fix) >= 0) continue;
            if (last != null && Cmp.Compare(version, last) > 0) continue;
            return (true, fix, $"range [{intro ?? "0"}, {(fix != null ? fix + ")" : last != null ? last + "]" : "∞)")}");
        }
        return (false, null, "");
    }

    // ----------------------------------------------------------------- NVD / CPE

    private IEnumerable<Finding> MatchCpe(Component c)
    {
        var parts = Cpe.Parse(c.Cpe);
        if (parts == null) yield break;
        var vendor = Cpe.Unescape(parts[3]).ToLowerInvariant();
        var product = Cpe.Unescape(parts[4]).ToLowerInvariant();
        var hw = parts[11];
        var cpeSource = c.GetProperty(Props.CpeSource);
        var derived = cpeSource == "derived";
        var mapped = cpeSource == "mapped"; // known C/C++ library mapped to its NVD vendor:product
        var version = c.Version!;
        if (parts[5] != "*" && parts[5] != "-") version = Cpe.Unescape(parts[5]);

        var candidates = new List<(string Key, Confidence Conf)>();
        var exactKey = vendor + ":" + product;
        if (_db.Cpe.ContainsKey(exactKey)) candidates.Add((exactKey, derived || mapped ? Confidence.High : Confidence.Medium));
        else if (!derived)
        {
            // Loose: same product token, vendor token appears in publisher/name
            var supplierLoose = Cpe.LooseKey((c.Supplier ?? "") + " " + c.Name);
            if (_productIndex.TryGetValue(Cpe.LooseKey(product), out var keys))
                foreach (var k in keys)
                {
                    var v = Cpe.LooseKey(k[..k.IndexOf(':')]);
                    if (v.Length >= 3 && supplierLoose.Contains(v)) candidates.Add((k, Confidence.Low));
                }
        }

        foreach (var (key, conf) in candidates)
        {
            foreach (var rule in _db.Cpe[key])
            {
                if (rule.TargetHw != null && hw is not ("*" or "-") && !rule.TargetHw.Equals(hw, StringComparison.OrdinalIgnoreCase)) continue;
                var (hit, unbounded, fixedIn) = CpeAffects(rule, version);
                if (!hit) continue;
                // "all versions" rules on heuristically identified products are too noisy above low
                var f = NewFinding(c, rule.Cve, "NVD-CPE", unbounded ? Confidence.Low : conf);
                f.MatchDetail = $"cpe {key}:{rule.Version ?? "*"}{(rule.TargetHw != null ? " (" + rule.TargetHw + ")" : "")} {RangeText(rule)}".Trim();
                f.FixedVersion = fixedIn;
                f.Url = $"https://nvd.nist.gov/vuln/detail/{rule.Cve}";
                yield return f;
            }
        }
    }

    public static (bool Hit, bool Unbounded, string? FixedIn) CpeAffects(CpeRule r, string version)
    {
        if (r.Version != null)
            return (Cmp.Compare(r.Version, version) == 0, false, null);
        var hasRange = r.StartIncluding != null || r.StartExcluding != null || r.EndIncluding != null || r.EndExcluding != null;
        if (!hasRange) return (true, true, null);
        if (r.StartIncluding != null && Cmp.Compare(version, r.StartIncluding) < 0) return (false, false, null);
        if (r.StartExcluding != null && Cmp.Compare(version, r.StartExcluding) <= 0) return (false, false, null);
        if (r.EndIncluding != null && Cmp.Compare(version, r.EndIncluding) > 0) return (false, false, null);
        if (r.EndExcluding != null && Cmp.Compare(version, r.EndExcluding) >= 0) return (false, false, null);
        return (true, false, r.EndExcluding);
    }

    private static string RangeText(CpeRule r)
    {
        var s = new List<string>();
        if (r.StartIncluding != null) s.Add(">=" + r.StartIncluding);
        if (r.StartExcluding != null) s.Add(">" + r.StartExcluding);
        if (r.EndIncluding != null) s.Add("<=" + r.EndIncluding);
        if (r.EndExcluding != null) s.Add("<" + r.EndExcluding);
        return string.Join(" ", s);
    }

    // ----------------------------------------------------------------- CSAF

    private static readonly HashSet<string> Stop = new(StringComparer.OrdinalIgnoreCase)
    { "the", "for", "and", "of", "with", "all", "versions", "version", "x64", "x86", "build", "gmbh", "co", "kg" };
    private static readonly Dictionary<string, string> Synonyms = new(StringComparer.OrdinalIgnoreCase)
    { ["xae"] = "engineering", ["xar"] = "runtime", ["eng"] = "engineering", ["rt"] = "runtime" };

    private IEnumerable<Finding> MatchCsaf(Component c)
    {
        if (_db.Csaf.Count == 0) yield break;
        var compText = $"{c.Supplier} {c.Group} {c.Name} {c.GetProperty(Props.ProductName)}";
        var compTokens = Tokens(c.Name + " " + c.GetProperty(Props.ProductName) + " " + c.GetProperty("beckhoff:product-code"));
        if (compTokens.Count == 0) yield break;
        var cpeParts = Cpe.Parse(c.Cpe);

        foreach (var adv in _db.Csaf)
        {
            foreach (var p in adv.Affected)
            {
                // Vendor gate
                var vendorTok = Cpe.NormalizeVendor(p.Vendor ?? adv.Publisher ?? "");
                if (vendorTok.Length == 0 || !compText.Contains(vendorTok, StringComparison.OrdinalIgnoreCase)) continue;

                var conf = Confidence.Medium;
                var pCpe = Cpe.Parse(p.Cpe);
                if (pCpe != null && cpeParts != null)
                {
                    if (!pCpe[3].Equals(cpeParts[3], StringComparison.OrdinalIgnoreCase) || !pCpe[4].Equals(cpeParts[4], StringComparison.OrdinalIgnoreCase)) continue;
                    conf = Confidence.High;
                }
                else if (!NameMatches(p, compTokens)) continue;

                var (hit, detail) = CsafVersionMatches(p, c.Version!);
                if (hit == null) conf = Confidence.Low;      // product matched, version unknown
                else if (hit == false) continue;

                var f = NewFinding(c, adv.Id, "CSAF", conf);
                if (adv.AdvisoryId != adv.Id) f.Aliases.Add(adv.AdvisoryId);
                f.Score = adv.Score; f.Severity = adv.Severity; f.Vector = adv.Vector;
                f.Summary = adv.Title != null && adv.Summary != null && !adv.Summary.StartsWith(adv.Title) ? adv.Title + ": " + adv.Summary : adv.Summary ?? adv.Title;
                f.Url = adv.Url;
                f.MatchDetail = $"{adv.AdvisoryId}: {p.FullName ?? p.Name} {detail}".Trim();
                f.FixedVersion = adv.Fixed.Where(x => x.Name == p.Name && x.Version != null).Select(x => x.Version).OrderBy(x => x, Cmp).FirstOrDefault();
                yield return f;
                break; // one product hit per advisory is enough
            }
        }
    }

    private static bool NameMatches(CsafProduct p, HashSet<string> compTokens)
    {
        var codes = Regex.Matches(p.Name + " " + p.FullName, @"\b(T[CEF]\d{4})\b", RegexOptions.IgnoreCase).Select(m => m.Value.ToLowerInvariant()).ToHashSet();
        if (codes.Count > 0 && codes.Overlaps(compTokens)) return true;
        var pTokens = Tokens(p.Name);
        if (pTokens.Count == 0) return false;
        var common = pTokens.Count(compTokens.Contains);
        return common >= Math.Max(1, (int)Math.Ceiling(pTokens.Count * 0.67)) && pTokens.Where(compTokens.Contains).Any(t => t.Length >= 4);
    }

    private static HashSet<string> Tokens(string? s)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrEmpty(s)) return set;
        foreach (Match m in Regex.Matches(s.ToLowerInvariant(), @"[a-z][a-z0-9]*|\d+[a-z]+\w*"))
        {
            var t = m.Value;
            if (Stop.Contains(t) || t == "beckhoff") continue;
            set.Add(Synonyms.GetValueOrDefault(t, t));
        }
        return set;
    }

    /// <summary>Returns true/false when versions can be compared, null when the advisory carries no usable version.</summary>
    public static (bool? Hit, string Detail) CsafVersionMatches(CsafProduct p, string version)
    {
        if (!string.IsNullOrEmpty(p.Range))
        {
            var r = ParseRange(p.Range);
            if (r == null) return (null, "range " + p.Range);
            return (r.All(c => Satisfies(version, c.Op, c.Ver)), "range " + p.Range);
        }
        if (!string.IsNullOrEmpty(p.Version))
        {
            var v = p.Version.Trim();
            var opMatch = Regex.Match(v, @"^(<=|>=|<|>|=)\s*(.+)$");
            if (opMatch.Success) return (Satisfies(version, opMatch.Groups[1].Value, opMatch.Groups[2].Value.Trim()), "version " + v);
            if (!VersionComparer.IsVersionLike(v)) return (null, "version " + v);
            // product_version like "3.1.4024" covers 3.1.4024.x
            var cleaned = VersionComparer.Clean(v);
            var exact = Cmp.Compare(cleaned, version) == 0 || version.StartsWith(cleaned + ".", StringComparison.Ordinal);
            return (exact, "version " + v);
        }
        return (null, "");
    }

    /// <summary>Parses "vers:intdot/&gt;=1.0|&lt;2.0", "&lt;= 3.1.4024.55", "&gt;=1.0, &lt;2.0".</summary>
    public static List<(string Op, string Ver)>? ParseRange(string range)
    {
        var s = range.Trim();
        if (s.StartsWith("vers:", StringComparison.OrdinalIgnoreCase))
        {
            var slash = s.IndexOf('/');
            if (slash < 0) return null;
            s = s[(slash + 1)..];
            if (s == "*") return new();
        }
        var result = new List<(string, string)>();
        foreach (var part in s.Split(new[] { '|', ',', '&' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var m = Regex.Match(part, @"^(<=|>=|<|>|=|!=)?\s*v?(\d[\w.\-]*)$");
            if (!m.Success) return null;
            result.Add((m.Groups[1].Success && m.Groups[1].Value.Length > 0 ? m.Groups[1].Value : "=", m.Groups[2].Value));
        }
        // "vers" uses '|' as OR between discrete versions; with only '=' constraints treat as OR
        if (result.Count > 1 && result.All(r => r.Item1 == "=")) return null;
        return result.Count == 0 ? null : result;
    }

    private static bool Satisfies(string version, string op, string bound)
    {
        var c = Cmp.Compare(version, bound);
        return op switch
        {
            "<" => c < 0, "<=" => c <= 0, ">" => c > 0, ">=" => c >= 0, "!=" => c != 0, _ => c == 0,
        };
    }

    // ----------------------------------------------------------------- helpers

    private static Finding NewFinding(Component c, string id, string source, Confidence conf) => new()
    {
        Id = id, ComponentRef = c.BomRef, ComponentKey = c.Key, ComponentName = c.Group != null && !c.Name.Contains(c.Group) ? $"{c.Group}/{c.Name}" : c.Name,
        ComponentVersion = c.Version, Source = source, Confidence = conf,
    };

    private void Enrich(Finding f)
    {
        foreach (var id in new[] { f.Id }.Concat(f.Aliases))
        {
            if (!_db.Cves.TryGetValue(id, out var info)) continue;
            if (info.Score != null && (f.Source.StartsWith("NVD") || f.Score == null)) { f.Score = info.Score; f.Severity = info.Severity; f.Vector = info.Vector; }
            f.Summary ??= info.Description;
            f.Published ??= info.Published;
            if (info.Kev) { f.Kev = true; f.KevDateAdded = info.KevDateAdded; }
            if (info.EuExploited) f.EuExploited = true;
            if (info.EuvdId != null) { f.EuvdId = info.EuvdId; if (!f.Aliases.Contains(info.EuvdId)) f.Aliases.Add(info.EuvdId); }
            f.Epss ??= info.Epss;
        }
        f.Severity ??= f.Score != null ? Finding.SeverityFromScore(f.Score) : "UNKNOWN";
        f.Url ??= f.Id.StartsWith("CVE-") ? $"https://nvd.nist.gov/vuln/detail/{f.Id}" : null;
    }
}
