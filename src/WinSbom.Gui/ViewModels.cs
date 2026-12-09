using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using WinSbom.Core.Model;
using WinSbom.Core.Vuln;
using Component = WinSbom.Core.Model.Component;

namespace WinSbom.Gui;

public abstract class Observable : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;
    protected void Raise([CallerMemberName] string? name = null) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}

/// <summary>Lazy-loading tree node over the component dependency graph.</summary>
public sealed class ComponentNode : Observable
{
    private static readonly ComponentNode Placeholder = new();
    private readonly Inventory? _inv;
    private readonly HashSet<string> _ancestors;
    private bool _expanded;
    private bool _loaded;

    private ComponentNode() { Component = new Component { Name = "…" }; _ancestors = new(); }

    public ComponentNode(Inventory inv, Component c, HashSet<string> ancestors)
    {
        _inv = inv; Component = c; _ancestors = ancestors;
        if (c.DependsOn.Count > 0 && !ancestors.Contains(c.BomRef)) Children.Add(Placeholder);
    }

    public Component Component { get; }
    public ObservableCollection<ComponentNode> Children { get; } = new();

    public string Display
    {
        get
        {
            var c = Component;
            var name = c.Group != null && !c.Name.Contains(c.Group) ? $"{c.Group}/{c.Name}" : c.Name;
            var count = c.DependsOn.Count > 0 ? $"  ({c.DependsOn.Count})" : "";
            return $"{name} {c.Version}{count}";
        }
    }

    public string TypeLabel => Component.Type switch
    {
        ComponentTypes.OperatingSystem => "OS",
        ComponentTypes.Framework => "FW",
        ComponentTypes.Application => "APP",
        ComponentTypes.Library => "LIB",
        ComponentTypes.DeviceDriver => "DRV",
        ComponentTypes.Device => "PC",
        ComponentTypes.Firmware => "BOOT",
        _ => "FILE",
    };

    public bool IsExpanded
    {
        get => _expanded;
        set
        {
            if (_expanded == value) return;
            _expanded = value;
            Raise();
            if (value && !_loaded) Load();
        }
    }

    private void Load()
    {
        _loaded = true;
        Children.Clear();
        if (_inv == null) return;
        var path = new HashSet<string>(_ancestors) { Component.BomRef };
        foreach (var child in _inv.Children(Component)
                     .OrderBy(c => TypeOrder(c.Type)).ThenBy(c => c.Name, StringComparer.OrdinalIgnoreCase))
            Children.Add(new ComponentNode(_inv, child, path));
    }

    private static int TypeOrder(string t) => t switch
    {
        ComponentTypes.OperatingSystem => 0, ComponentTypes.Framework => 1, ComponentTypes.Application => 2,
        ComponentTypes.DeviceDriver => 3, ComponentTypes.Firmware => 4, ComponentTypes.Library => 5, _ => 6,
    };
}

/// <summary>Finding plus its current triage verdict, for the grid.</summary>
public sealed class FindingRow : Observable
{
    public FindingRow(Finding f, TriageEntry? t, bool stale)
    {
        Finding = f;
        _status = t?.Status ?? TriageStatus.Open;
        _comment = t?.Comment;
        _justification = t?.Justification;
        _stale = stale;
    }

    private TriageStatus _status;
    private string? _comment;
    private string? _justification;
    private bool _stale;

    public Finding Finding { get; }
    public string Id => Finding.Id;
    public string Severity => Finding.Severity ?? "UNKNOWN";
    public int SeverityRank => Finding.SeverityRank;
    public string Score => Finding.Score?.ToString("0.0", System.Globalization.CultureInfo.InvariantCulture) ?? "";
    public string Kev => Finding.Kev && Finding.EuExploited ? "KEV+EU" : Finding.Kev ? "KEV" : Finding.EuExploited ? "EUVD" : "";
    public bool Exploited => Finding.Exploited;
    public string EpssText => Finding.Epss is { } e ? (e * 100).ToString("0.#", System.Globalization.CultureInfo.InvariantCulture) + "%" : "";
    public string Component => Finding.ComponentName;
    public string? Version => Finding.ComponentVersion;
    public string? FixedIn => Finding.FixedVersion;
    public string Source => Finding.Source;
    public Confidence Confidence => Finding.Confidence;
    public string Aliases => string.Join(", ", Finding.Aliases);

    public TriageStatus Status { get => _status; set { _status = value; Raise(); Raise(nameof(StatusText)); } }
    public string? Comment { get => _comment; set { _comment = value; Raise(); } }
    public string? Justification { get => _justification; set { _justification = value; Raise(); } }
    public bool Stale { get => _stale; set { _stale = value; Raise(); Raise(nameof(StatusText)); } }
    public string StatusText => Status switch
    {
        TriageStatus.NotAffected => "Not affected",
        TriageStatus.FalsePositive => "False positive",
        _ => Status.ToString(),
    } + (Stale && Status != TriageStatus.Open ? " (older version)" : "");
}

public sealed class PropertyRow
{
    public PropertyRow(string name, string? value) { Name = name; Value = value ?? ""; }
    public string Name { get; }
    public string Value { get; }
}

public sealed class FieldSummaryRow
{
    public FieldSummaryRow(string level, string field, int count) { Level = level; Field = field; Count = count; }
    public string Level { get; }
    public string Field { get; }
    public int Count { get; }
}
