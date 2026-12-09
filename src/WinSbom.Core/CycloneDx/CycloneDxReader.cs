using System.Text.Json;
using WinSbom.Core.Model;

namespace WinSbom.Core.CycloneDx;

/// <summary>Reads CycloneDX JSON (1.4–1.6; WinSbom output or other tools) into an <see cref="Inventory"/>.</summary>
public static class CycloneDxReader
{
    public static Inventory Read(string path)
    {
        using var fs = File.OpenRead(path);
        return Read(fs);
    }

    public static Inventory Read(Stream stream)
    {
        using var doc = JsonDocument.Parse(stream, new JsonDocumentOptions { AllowTrailingCommas = true });
        var r = doc.RootElement;
        if (!r.TryGetProperty("bomFormat", out var bf) || bf.GetString() != "CycloneDX")
            throw new InvalidDataException("Not a CycloneDX JSON document");
        var inv = new Inventory();
        if (r.TryGetProperty("serialNumber", out var sn) && sn.GetString() is { } s) inv.SerialNumber = s;

        if (r.TryGetProperty("metadata", out var md))
        {
            if (md.TryGetProperty("timestamp", out var ts) && DateTimeOffset.TryParse(ts.GetString(), out var t)) inv.Timestamp = t;
            if (md.TryGetProperty("lifecycles", out var lc) && lc.ValueKind == JsonValueKind.Array)
            {
                inv.Lifecycles.Clear();
                foreach (var l in lc.EnumerateArray()) if (Str(l, "phase") is { } ph) inv.Lifecycles.Add(ph);
            }
            if (md.TryGetProperty("manufacturer", out var mf))
            {
                inv.Creator = new Party { Name = Str(mf, "name") };
                if (mf.TryGetProperty("url", out var mu) && mu.ValueKind == JsonValueKind.Array) inv.Creator.Url = mu.EnumerateArray().Select(x => x.GetString()).FirstOrDefault();
                if (mf.TryGetProperty("contact", out var mc) && mc.ValueKind == JsonValueKind.Array) inv.Creator.Email = mc.EnumerateArray().Select(x => Str(x, "email")).FirstOrDefault(x => x != null);
            }
            if (md.TryGetProperty("component", out var root))
            {
                inv.Root = ReadComponent(root, "machine");
            }
            if (md.TryGetProperty("properties", out var mp))
                foreach (var p in mp.EnumerateArray())
                {
                    var name = Str(p, "name"); var value = Str(p, "value");
                    if (name == null || value == null) continue;
                    if (name == "winsbom:collector-status")
                    {
                        var parts = value.Split('|');
                        inv.Collectors.Add(new CollectorStatus
                        {
                            Name = parts.ElementAtOrDefault(0) ?? "", Status = parts.ElementAtOrDefault(1) ?? "",
                            Components = int.TryParse(parts.ElementAtOrDefault(2), out var n) ? n : 0,
                            Seconds = double.TryParse(parts.ElementAtOrDefault(3), System.Globalization.CultureInfo.InvariantCulture, out var sec) ? sec : 0,
                            Message = parts.Length > 4 ? string.Join('|', parts[4..]) : null,
                        });
                    }
                    else inv.MetadataProperties.Add(new(name, value));
                }
        }

        var counter = 0;
        if (r.TryGetProperty("components", out var comps))
            foreach (var c in Flatten(comps))
                inv.Components.Add(ReadComponent(c, "component-" + (++counter)));

        if (r.TryGetProperty("compositions", out var comps2) && comps2.ValueKind == JsonValueKind.Array)
            foreach (var cmp in comps2.EnumerateArray())
                if (Str(cmp, "aggregate") == "incomplete" && cmp.TryGetProperty("assemblies", out var asm))
                    foreach (var a in asm.EnumerateArray()) if (a.GetString() is { } ar) inv.Incomplete.Add(ar);
        if (r.TryGetProperty("vulnerabilities", out var vv) && vv.ValueKind == JsonValueKind.Array && vv.GetArrayLength() > 0)
            inv.MetadataProperties.Add(new("winsbom:contains-vulnerabilities", vv.GetArrayLength().ToString()));
        if (r.TryGetProperty("specVersion", out var sv)) inv.MetadataProperties.Add(new("winsbom:read-spec-version", sv.GetString() ?? ""));
        if (r.TryGetProperty("dependencies", out var deps))
        {
            var byRef = inv.All.ToDictionary(c => c.BomRef);
            foreach (var d in deps.EnumerateArray())
            {
                var reff = Str(d, "ref");
                if (reff == null || !byRef.TryGetValue(reff, out var from)) continue;
                if (d.TryGetProperty("dependsOn", out var on))
                    foreach (var x in on.EnumerateArray())
                        if (x.GetString() is { } dref) from.AddDependency(dref);
            }
        }
        else
        {
            foreach (var c in inv.Components) inv.Root.AddDependency(c.BomRef);
        }
        inv.Reindex();
        return inv;
    }

    private static IEnumerable<JsonElement> Flatten(JsonElement arr)
    {
        foreach (var c in arr.EnumerateArray())
        {
            yield return c;
            if (c.TryGetProperty("components", out var nested))
                foreach (var n in Flatten(nested)) yield return n;
        }
    }

    private static Component ReadComponent(JsonElement e, string fallbackRef)
    {
        var c = new Component
        {
            BomRef = Str(e, "bom-ref") ?? fallbackRef,
            Type = Str(e, "type") ?? ComponentTypes.Library,
            Name = Str(e, "name") ?? "",
            Version = Str(e, "version"),
            Group = Str(e, "group"),
            Description = Str(e, "description"),
            Purl = Str(e, "purl"),
            Cpe = Str(e, "cpe"),
        };
        if (e.TryGetProperty("supplier", out var sup)) c.Supplier = Str(sup, "name");
        if (e.TryGetProperty("manufacturer", out var man))
        {
            c.Supplier ??= Str(man, "name");
            if (man.TryGetProperty("url", out var mu) && mu.ValueKind == JsonValueKind.Array) c.SupplierUrl = mu.EnumerateArray().Select(x => x.GetString()).FirstOrDefault();
            if (man.TryGetProperty("contact", out var mc) && mc.ValueKind == JsonValueKind.Array) c.SupplierEmail = mc.EnumerateArray().Select(x => Str(x, "email")).FirstOrDefault(x => x != null);
        }
        if (c.SupplierUrl == null && e.TryGetProperty("supplier", out var sup2) && sup2.TryGetProperty("url", out var su) && su.ValueKind == JsonValueKind.Array)
            c.SupplierUrl = su.EnumerateArray().Select(x => x.GetString()).FirstOrDefault();
        if (e.TryGetProperty("externalReferences", out var refs))
            foreach (var r in refs.EnumerateArray())
            {
                var er = new ExternalRef { Type = Str(r, "type") ?? "other", Url = Str(r, "url") ?? "", Comment = Str(r, "comment") };
                if (r.TryGetProperty("hashes", out var rh))
                    foreach (var h in rh.EnumerateArray())
                        if (Str(h, "alg") is { } a && Str(h, "content") is { } hc) er.Hashes.Add(new HashValue { Alg = a, Content = hc });
                c.ExternalReferences.Add(er);
            }
        c.Supplier ??= Str(e, "publisher") ?? Str(e, "author");
        if (e.TryGetProperty("hashes", out var hashes))
            foreach (var h in hashes.EnumerateArray())
                if (Str(h, "alg") is { } alg && Str(h, "content") is { } content) c.Hashes.Add(new HashValue { Alg = alg, Content = content });
        if (e.TryGetProperty("licenses", out var lics))
            foreach (var l in lics.EnumerateArray())
            {
                string? value; string? ack;
                if (l.TryGetProperty("license", out var li)) { value = Str(li, "id") ?? Str(li, "name"); ack = Str(li, "acknowledgement"); }
                else { value = Str(l, "expression"); ack = Str(l, "acknowledgement"); }
                if (value == null) continue;
                if (ack == "concluded") c.ConcludedLicenses.Add(value); else c.Licenses.Add(value);
            }
        if (e.TryGetProperty("properties", out var props))
            foreach (var p in props.EnumerateArray())
                if (Str(p, "name") is { } n && Str(p, "value") is { } v) c.Properties.Add(new(n, v));
        return c;
    }

    private static string? Str(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
}
