using System.Net;
using System.Text;
using WinSbom.Core.Model;
using WinSbom.Core.Vuln;

namespace WinSbom.Core.Reports;

public static class CsvExporter
{
    public static void Components(Inventory inv, string path)
    {
        var sb = new StringBuilder();
        sb.AppendLine("Type;Group;Name;Version;Supplier;Purl;Cpe;Path;InstallLocation;Signer;Sha256;Parent;Collector;BomRef");
        var parent = new Dictionary<string, string>();
        foreach (var c in inv.All)
            foreach (var d in c.DependsOn) parent.TryAdd(d, c.Name);
        foreach (var c in inv.Components)
            sb.AppendLine(string.Join(';', new[]
            {
                c.Type, c.Group, c.Name, c.Version, c.Supplier, c.Purl, c.Cpe, c.GetProperty(Props.Path), c.GetProperty(Props.InstallLocation),
                c.GetProperty(Props.Signer), c.Sha256, parent.GetValueOrDefault(c.BomRef), c.GetProperty(Props.Collector), c.BomRef,
            }.Select(Esc)));
        File.WriteAllText(path, sb.ToString(), new UTF8Encoding(true)); // BOM so Excel detects UTF-8
    }

    public static void Findings(IEnumerable<Finding> findings, TriageStore? triage, string path)
    {
        var sb = new StringBuilder();
        sb.AppendLine("Severity;Score;Id;Aliases;KEV;Component;Version;FixedIn;Source;Confidence;Status;Justification;Comment;Summary;Url");
        foreach (var f in findings)
        {
            var t = triage?.Get(f);
            sb.AppendLine(string.Join(';', new[]
            {
                f.Severity, f.Score?.ToString("0.0", System.Globalization.CultureInfo.InvariantCulture), f.Id, string.Join(" ", f.Aliases),
                f.Kev ? "yes" : "", f.ComponentName, f.ComponentVersion, f.FixedVersion, f.Source, f.Confidence.ToString(),
                (t?.Status ?? TriageStatus.Open).ToString(), t?.Justification, t?.Comment, f.Summary, f.Url,
            }.Select(Esc)));
        }
        File.WriteAllText(path, sb.ToString(), new UTF8Encoding(true));
    }

    public static string Esc(string? s)
    {
        if (string.IsNullOrEmpty(s)) return "";
        if (s.IndexOfAny(new[] { ';', '"', '\n', '\r', ',' }) >= 0) return "\"" + s.Replace("\"", "\"\"") + "\"";
        return s;
    }
}

/// <summary>Self-contained HTML report (no external assets) for audits and customers.</summary>
public static class HtmlReport
{
    public static void Write(Inventory inv, List<Finding>? findings, TriageStore? triage, string path, VulnDb? db = null)
    {
        var sb = new StringBuilder();
        string H(string? s) => WebUtility.HtmlEncode(s ?? "");
        var root = inv.Root;
        var os = inv.Components.FirstOrDefault(c => c.Type == ComponentTypes.OperatingSystem);
        var tc = inv.Components.FirstOrDefault(c => c.GetProperty(Props.Key) == "twincat|twincat3");

        sb.Append("""
<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>WinSbom report</title>
<style>
:root{--fg:#1d2430;--muted:#5f6b7a;--line:#e3e7ec;--bg:#f7f8fa;--crit:#8b1a1a;--high:#c2410c;--med:#b7791f;--low:#2f6f4f}
*{box-sizing:border-box}body{font:14px/1.45 "Segoe UI",system-ui,sans-serif;color:var(--fg);margin:0;background:#fff}
header{padding:28px 36px;border-bottom:1px solid var(--line);background:var(--bg)}h1{margin:0 0 4px;font-size:22px}
.sub{color:var(--muted)}main{padding:24px 36px;max-width:1400px}h2{font-size:17px;margin:28px 0 10px}
.cards{display:flex;gap:12px;flex-wrap:wrap}.card{border:1px solid var(--line);border-radius:8px;padding:12px 16px;min-width:150px}
.card b{display:block;font-size:22px}.card span{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{background:var(--bg);position:sticky;top:0}td.num{font-variant-numeric:tabular-nums}
.sev{font-weight:600;border-radius:4px;padding:1px 6px;color:#fff;font-size:12px}
.CRITICAL{background:var(--crit)}.HIGH{background:var(--high)}.MEDIUM{background:var(--med)}.LOW{background:var(--low)}.UNKNOWN,.NONE{background:#888}
.kev{background:#000;color:#fff;border-radius:4px;padding:1px 5px;font-size:11px}.muted{color:var(--muted)}
input{padding:6px 10px;border:1px solid var(--line);border-radius:6px;width:320px;margin-bottom:8px}
details{margin:6px 0}summary{cursor:pointer;font-weight:600}
</style></head><body>
""");
        sb.Append($"<header><h1>Software Bill of Materials — {H(root.Name)}</h1><div class=\"sub\">Generated {inv.Timestamp:yyyy-MM-dd HH:mm} UTC by WinSbom {H(inv.ToolVersion)} · serial {H(inv.SerialNumber)}</div></header><main>");

        sb.Append("<div class=\"cards\">");
        Card(sb, inv.Components.Count.ToString("N0"), "components");
        Card(sb, inv.Components.Count(c => c.Type is ComponentTypes.Application or ComponentTypes.Framework && c.GetProperty(Props.Collector) is "installed-apps" or "appx" or "runtimes").ToString("N0"), "installed products");
        Card(sb, inv.Components.Count(c => c.Purl != null).ToString("N0"), "packages (purl)");
        Card(sb, H(os?.Name + " " + os?.GetProperty("winsbom:os-display-version")), "operating system");
        if (tc != null) Card(sb, H(tc.Version ?? "?"), "TwinCAT");
        if (findings != null)
        {
            Card(sb, findings.Select(f => f.Id).Distinct().Count().ToString(), "vulnerabilities");
            Card(sb, findings.Where(f => f.SeverityRank >= 3).Select(f => f.Id).Distinct().Count().ToString(), "critical / high");
            Card(sb, findings.Where(f => f.Kev).Select(f => f.Id).Distinct().Count().ToString(), "known exploited");
        }
        sb.Append("</div>");

        if (findings != null)
        {
            sb.Append("<h2>Vulnerabilities</h2>");
            if (db != null) sb.Append($"<p class=\"muted\">Database: {H(db.Describe())}</p>");
            sb.Append("<input placeholder=\"Filter…\" oninput=\"f(this,'vt')\"><table id=\"vt\"><thead><tr><th>Severity</th><th>Score</th><th>ID</th><th>Component</th><th>Version</th><th>Fixed in</th><th>Source / confidence</th><th>Status</th><th>Summary</th></tr></thead><tbody>");
            foreach (var f in findings)
            {
                var t = triage?.Get(f);
                var status = t?.Status ?? TriageStatus.Open;
                sb.Append("<tr>");
                sb.Append($"<td><span class=\"sev {H(f.Severity)}\">{H(f.Severity)}</span>{(f.Kev ? " <span class=\"kev\">KEV</span>" : "")}</td>");
                sb.Append($"<td class=\"num\">{f.Score?.ToString("0.0", System.Globalization.CultureInfo.InvariantCulture)}</td>");
                sb.Append($"<td>{(f.Url != null ? $"<a href=\"{H(f.Url)}\">{H(f.Id)}</a>" : H(f.Id))}<div class=\"muted\">{H(string.Join(" ", f.Aliases))}</div></td>");
                sb.Append($"<td>{H(f.ComponentName)}</td><td>{H(f.ComponentVersion)}</td><td>{H(f.FixedVersion)}</td>");
                sb.Append($"<td>{H(f.Source)}<div class=\"muted\">{f.Confidence}</div></td>");
                sb.Append($"<td>{status}{(t?.Justification != null ? "<div class=\"muted\">" + H(t.Justification) + "</div>" : "")}{(t?.Comment != null ? "<div class=\"muted\">" + H(t.Comment) + "</div>" : "")}</td>");
                sb.Append($"<td>{H(f.Summary)}</td></tr>");
            }
            sb.Append("</tbody></table>");
        }

        sb.Append("<h2>Components</h2><input placeholder=\"Filter…\" oninput=\"f(this,'ct')\"><table id=\"ct\"><thead><tr><th>Type</th><th>Name</th><th>Version</th><th>Supplier</th><th>Identifier</th><th>Location</th></tr></thead><tbody>");
        foreach (var c in inv.Components.OrderBy(c => TypeOrder(c.Type)).ThenBy(c => c.Name, StringComparer.OrdinalIgnoreCase))
        {
            sb.Append($"<tr><td>{H(c.Type)}</td><td>{H(c.Group != null ? c.Group + "/" + c.Name : c.Name)}</td><td>{H(c.Version)}</td><td>{H(c.Supplier)}</td>");
            sb.Append($"<td class=\"muted\">{H(c.Purl ?? c.Cpe)}</td><td class=\"muted\">{H(c.GetProperty(Props.Path) ?? c.GetProperty(Props.InstallLocation))}</td></tr>");
        }
        sb.Append("</tbody></table>");

        sb.Append("<h2>Scan details</h2><table><thead><tr><th>Collector</th><th>Status</th><th>Components</th><th>Seconds</th><th>Message</th></tr></thead><tbody>");
        foreach (var s in inv.Collectors)
            sb.Append($"<tr><td>{H(s.Name)}</td><td>{H(s.Status)}</td><td class=\"num\">{s.Components}</td><td class=\"num\">{s.Seconds}</td><td>{H(s.Message)}</td></tr>");
        sb.Append("</tbody></table>");
        sb.Append("""
</main><script>
function f(i,id){const q=i.value.toLowerCase();for(const r of document.querySelectorAll('#'+id+' tbody tr')){r.style.display=r.textContent.toLowerCase().includes(q)?'':'none'}}
</script></body></html>
""");
        File.WriteAllText(path, sb.ToString(), Encoding.UTF8);
    }

    private static void Card(StringBuilder sb, string value, string label) =>
        sb.Append($"<div class=\"card\"><b>{value}</b><span>{label}</span></div>");

    private static int TypeOrder(string t) => t switch
    {
        ComponentTypes.OperatingSystem => 0, ComponentTypes.Framework => 1, ComponentTypes.Application => 2, ComponentTypes.DeviceDriver => 3,
        ComponentTypes.Library => 4, ComponentTypes.Firmware => 5, _ => 6,
    };
}
