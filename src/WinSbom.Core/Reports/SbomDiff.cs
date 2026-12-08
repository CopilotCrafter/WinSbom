using System.Text;
using System.Text.Json;
using WinSbom.Core.Model;

namespace WinSbom.Core.Reports;

public enum ChangeKind { Added, Removed, VersionChanged, ContentChanged }

public sealed class DiffEntry
{
    public ChangeKind Change { get; set; }
    public string Type { get; set; } = "";
    public string Name { get; set; } = "";
    public string? Group { get; set; }
    public string? OldVersion { get; set; }
    public string? NewVersion { get; set; }
    public string? Supplier { get; set; }
    public string? Path { get; set; }
    public string Key { get; set; } = "";
}

/// <summary>Compares two inventories by component identity (winsbom:key, else type|group|name).</summary>
public static class SbomDiff
{
    public static List<DiffEntry> Compare(Inventory oldInv, Inventory newInv)
    {
        var oldMap = Index(oldInv);
        var newMap = Index(newInv);
        var result = new List<DiffEntry>();

        foreach (var (key, newList) in newMap)
        {
            if (!oldMap.TryGetValue(key, out var oldList))
            {
                result.AddRange(newList.Select(c => Entry(ChangeKind.Added, c, null, c.Version)));
                continue;
            }
            var oldVersions = oldList.Select(c => c.Version ?? "").ToHashSet();
            var newVersions = newList.Select(c => c.Version ?? "").ToHashSet();
            if (!oldVersions.SetEquals(newVersions))
            {
                result.Add(Entry(ChangeKind.VersionChanged, newList[0],
                    string.Join(", ", oldVersions.Order()), string.Join(", ", newVersions.Order())));
            }
            else
            {
                var oh = oldList[0].Sha256; var nh = newList[0].Sha256;
                if (oh != null && nh != null && oh != nh)
                    result.Add(Entry(ChangeKind.ContentChanged, newList[0], oldList[0].Version, newList[0].Version));
            }
        }
        foreach (var (key, oldList) in oldMap)
            if (!newMap.ContainsKey(key))
                result.AddRange(oldList.Select(c => Entry(ChangeKind.Removed, c, c.Version, null)));

        return result.OrderBy(e => e.Change).ThenBy(e => e.Type).ThenBy(e => e.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static Dictionary<string, List<Component>> Index(Inventory inv) =>
        inv.Components.GroupBy(c => c.Key, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);

    private static DiffEntry Entry(ChangeKind k, Component c, string? oldV, string? newV) => new()
    {
        Change = k, Type = c.Type, Name = c.Name, Group = c.Group, Supplier = c.Supplier, Key = c.Key, Path = c.GetProperty(Props.Path),
        OldVersion = k == ChangeKind.Added ? null : oldV, NewVersion = k == ChangeKind.Removed ? null : newV,
    };

    public static string ToText(List<DiffEntry> d, string oldName, string newName, bool markdown)
    {
        var sb = new StringBuilder();
        if (markdown) sb.AppendLine($"# SBOM diff\n\n`{oldName}` → `{newName}`\n");
        else sb.AppendLine($"SBOM diff: {oldName} -> {newName}");
        foreach (var g in d.GroupBy(x => x.Change))
        {
            sb.AppendLine(markdown ? $"\n## {g.Key} ({g.Count()})\n" : $"\n{g.Key.ToString().ToUpperInvariant()} ({g.Count()})");
            if (markdown) sb.AppendLine("| Type | Name | Old | New | Supplier |\n|---|---|---|---|---|");
            foreach (var e in g)
            {
                var name = e.Group != null ? $"{e.Group}/{e.Name}" : e.Name;
                if (markdown) sb.AppendLine($"| {e.Type} | {Md(name)} | {Md(e.OldVersion)} | {Md(e.NewVersion)} | {Md(e.Supplier)} |");
                else sb.AppendLine($"  [{e.Type}] {name}  {e.OldVersion ?? "-"} -> {e.NewVersion ?? "-"}");
            }
        }
        if (d.Count == 0) sb.AppendLine("No differences.");
        return sb.ToString();
    }

    public static string ToJson(List<DiffEntry> d) =>
        JsonSerializer.Serialize(d, new JsonSerializerOptions { WriteIndented = true, Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() } });

    private static string Md(string? s) => (s ?? "").Replace("|", "\\|");
}
