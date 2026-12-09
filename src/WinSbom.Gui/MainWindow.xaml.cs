using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using WinSbom.Core.Collectors;
using WinSbom.Core.CycloneDx;
using WinSbom.Core.Model;
using WinSbom.Core.Reports;
using WinSbom.Core.Vuln;
using Component = WinSbom.Core.Model.Component;

namespace WinSbom.Gui;

public partial class MainWindow : Window
{
    private Inventory? _inv;
    private string? _sbomPath;
    private VulnDb? _db;
    private string? _dbPath;
    private TriageStore? _triage;
    private List<Finding> _findings = new();
    private readonly ObservableCollection<FindingRow> _rows = new();
    private readonly ObservableCollection<string> _paths = new();
    private readonly ObservableCollection<string> _sources = new();
    private List<DiffEntry> _diff = new();
    private CancellationTokenSource? _cts;
    private readonly StringBuilder _log = new();
    private Settings _settings = Settings.Load();

    private const string JsonFilter = "CycloneDX JSON (*.json)|*.json|All files (*.*)|*.*";
    private const string DbFilter = "WinSbom vulnerability DB (*.json.gz)|*.json.gz;*.gz|All files (*.*)|*.*";

    public MainWindow()
    {
        InitializeComponent();
        PathList.ItemsSource = _paths;
        SourceList.ItemsSource = _sources;
        VulnGrid.ItemsSource = _rows;
        TStatus.ItemsSource = new[] { "Open", "Affected", "Not affected", "False positive", "Resolved" };
        TJustification.ItemsSource = new[] { "" }.Concat(TriageStore.Justifications).ToList();
        InvType.ItemsSource = new[] { "All", ComponentTypes.OperatingSystem, ComponentTypes.Framework, ComponentTypes.Application, ComponentTypes.Library,
            ComponentTypes.DeviceDriver, ComponentTypes.Firmware, ComponentTypes.File };
        InvType.SelectedIndex = 0;
        var version = typeof(Inventory).Assembly.GetName().Version?.ToString(3);
        Title = $"WinSbom {version} – SBOM & vulnerability tool";
    }

    // ================================================================== lifecycle

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        AdminBanner.Visibility = Scanner.IsElevated() ? Visibility.Collapsed : Visibility.Visible;
        var dir = string.IsNullOrEmpty(_settings.OutputDir) ? Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments) : _settings.OutputDir;
        OutputPath.Text = Path.Combine(dir, $"{Environment.MachineName}-{DateTime.Now:yyyyMMdd-HHmm}.cdx.json");
        foreach (var p in _settings.ExtraPaths.Where(Directory.Exists)) _paths.Add(p);
        foreach (var p in _settings.SourcePaths.Where(Directory.Exists)) _sources.Add(p);

        // Command line: WinSbom.exe <sbom.json>
        var args = Environment.GetCommandLineArgs().Skip(1).ToList();
        if (args.Count > 0 && File.Exists(args[0])) _ = OpenSbomAsync(args[0]);

        // Database: last used, or vulndb.json.gz next to the exe
        var candidate = _settings.DbPath;
        if (string.IsNullOrEmpty(candidate) || !File.Exists(candidate))
            candidate = Path.Combine(AppContext.BaseDirectory, "vulndb.json.gz");
        if (File.Exists(candidate)) { _dbPath = candidate; DbText.Text = "Vulnerability DB: " + Path.GetFileName(candidate) + " (loads on first check)"; }

        if (App.SmokeTest) RunSmokeTest();
    }

    /// <summary>CI check: render every tab, fill the inventory from a scan-less SBOM, then exit with code 0.</summary>
    private async void RunSmokeTest()
    {
        foreach (var i in Enumerable.Range(0, Tabs.Items.Count)) { Tabs.SelectedIndex = i; await Task.Delay(300); }
        var sbom = Environment.GetEnvironmentVariable("WINSBOM_SMOKETEST_SBOM");
        if (!string.IsNullOrEmpty(sbom) && File.Exists(sbom))
        {
            await OpenSbomAsync(sbom);
            ViewList.IsChecked = true; await Task.Delay(300);
            ViewTree.IsChecked = true; await Task.Delay(300);
            Tabs.SelectedIndex = 2; await Task.Delay(300);
        }
        Console.WriteLine("SMOKETEST OK");
        Application.Current.Shutdown(0);
    }

    private void OnClosing(object? sender, CancelEventArgs e)
    {
        _cts?.Cancel();
        _settings.ExtraPaths = _paths.ToList();
        _settings.SourcePaths = _sources.ToList();
        try { _settings.OutputDir = Path.GetDirectoryName(OutputPath.Text) ?? ""; } catch { }
        _settings.DbPath = _dbPath;
        _settings.Save();
    }

    private void OnExit(object sender, RoutedEventArgs e) => Close();

    private void OnRestartElevated(object sender, RoutedEventArgs e)
    {
        try
        {
            Process.Start(new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = true, Verb = "runas" });
            Close();
        }
        catch (Exception ex) { Status("Elevation cancelled: " + ex.Message); }
    }

    private void Status(string s) => StatusText.Text = s;

    // ================================================================== scan

    private void OnAddPath(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFolderDialog { Title = "Folder to scan (software, PLC projects, ...)", Multiselect = true };
        if (dlg.ShowDialog(this) == true)
            foreach (var f in dlg.FolderNames) if (!_paths.Contains(f)) _paths.Add(f);
    }

    private void OnRemovePath(object sender, RoutedEventArgs e)
    {
        if (PathList.SelectedItem is string s) _paths.Remove(s);
    }

    private void OnAddSource(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFolderDialog { Title = "Source code folder (solution / repository root)", Multiselect = true };
        if (dlg.ShowDialog(this) == true)
            foreach (var f in dlg.FolderNames) if (!_sources.Contains(f)) _sources.Add(f);
        if (OptSourceOnly.IsChecked == true) SuggestSourceOutputName();
    }

    private void OnRemoveSource(object sender, RoutedEventArgs e)
    {
        if (SourceList.SelectedItem is string s) _sources.Remove(s);
    }

    private void OnSourceOnlyChanged(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded) return;
        var only = OptSourceOnly.IsChecked == true;
        MachineOptions.IsEnabled = !only;
        PathList.IsEnabled = !only;
        if (only) SuggestSourceOutputName();
    }

    private void SuggestSourceOutputName()
    {
        if (_sources.Count == 0) return;
        try
        {
            var dir = Path.GetDirectoryName(OutputPath.Text) ?? Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
            OutputPath.Text = Path.Combine(dir, $"{Path.GetFileName(_sources[0].TrimEnd('\\', '/'))}-source-{DateTime.Now:yyyyMMdd-HHmm}.cdx.json");
        }
        catch { }
    }

    private void OnBrowseOutput(object sender, RoutedEventArgs e)
    {
        var dlg = new SaveFileDialog { Filter = JsonFilter, FileName = Path.GetFileName(OutputPath.Text), DefaultExt = ".cdx.json" };
        try { dlg.InitialDirectory = Path.GetDirectoryName(OutputPath.Text); } catch { }
        if (dlg.ShowDialog(this) == true) OutputPath.Text = dlg.FileName;
    }

    private async void OnStartScan(object sender, RoutedEventArgs e)
    {
        var output = OutputPath.Text.Trim();
        if (output.Length == 0) { MessageBox.Show(this, "Choose where to save the SBOM.", "WinSbom"); return; }
        var opts = new ScanOptions
        {
            Deep = OptDeep.IsChecked == true,
            TwinCat = OptTwinCat.IsChecked == true,
            Hotfixes = OptHotfixes.IsChecked == true,
            IncludeMicrosoftDrivers = OptMsDrivers.IsChecked == true,
            IncludeSystemAppx = OptSystemAppx.IsChecked == true,
            IncludeMicrosoftAppFiles = OptMsFiles.IsChecked == true,
            Files = (FileScanMode)OptFiles.SelectedIndex,
            Hash = OptHash.IsChecked == true,
            Signers = OptSigners.IsChecked == true,
            GenerateCpe = OptCpe.IsChecked == true,
            Paths = OptSourceOnly.IsChecked == true ? new List<string>() : _paths.ToList(),
            SourcePaths = _sources.ToList(),
            SourceOnly = OptSourceOnly.IsChecked == true,
            SourceVersion = string.IsNullOrWhiteSpace(SourceVersion.Text) ? null : SourceVersion.Text.Trim(),
        };
        if (opts.SourceOnly && opts.SourcePaths.Count == 0)
        {
            MessageBox.Show(this, "Add at least one source code folder.", "WinSbom");
            return;
        }

        _log.Clear(); LogBox.Clear();
        StartButton.IsEnabled = false; CancelButton.IsEnabled = true;
        ScanProgress.Value = 0;
        _cts = new CancellationTokenSource();
        var ct = _cts.Token;
        var progress = new Progress<(int Done, int Total, string Step)>(p =>
        {
            ScanProgress.Value = p.Total == 0 ? 0 : (double)p.Done / p.Total;
            ScanStep.Text = p.Step == "done" ? "Finished" : $"Step {p.Done + 1} of {p.Total}: {p.Step}";
        });
        void Log(string line) => Dispatcher.InvokeAsync(() => { LogBox.AppendText($"{DateTime.Now:HH:mm:ss} {line}\n"); LogBox.ScrollToEnd(); });

        try
        {
            Status("Scanning…");
            var inv = await Task.Run(() => new Scanner().Run(opts, Log, progress, ct), ct);
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(output))!);
            await Task.Run(() => CycloneDxWriter.Write(inv, output));
            Log($"SBOM written: {output}");
            foreach (var s in inv.Collectors.Where(s => s.Status == "error")) Log($"WARNING: {s.Name} failed: {s.Message}");
            SetInventory(inv, output);
            Status($"Scan finished: {inv.Components.Count} components");
            Tabs.SelectedIndex = 1;
        }
        catch (OperationCanceledException) { Status("Scan cancelled"); Log("cancelled"); }
        catch (Exception ex) { Status("Scan failed"); Log("ERROR " + ex); MessageBox.Show(this, ex.Message, "Scan failed", MessageBoxButton.OK, MessageBoxImage.Error); }
        finally
        {
            StartButton.IsEnabled = true; CancelButton.IsEnabled = false;
            _cts?.Dispose(); _cts = null;
        }
    }

    private void OnCancelScan(object sender, RoutedEventArgs e) => _cts?.Cancel();

    // ================================================================== open / save

    private async void OnOpenSbom(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog { Filter = JsonFilter };
        if (dlg.ShowDialog(this) == true) await OpenSbomAsync(dlg.FileName);
    }

    private async Task OpenSbomAsync(string path)
    {
        try
        {
            Status("Loading " + Path.GetFileName(path) + "…");
            var inv = await Task.Run(() => CycloneDxReader.Read(path));
            SetInventory(inv, path);
            Status($"Loaded {inv.Components.Count} components");
            Tabs.SelectedIndex = 1;
        }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "Cannot open SBOM", MessageBoxButton.OK, MessageBoxImage.Error); Status("Ready"); }
    }

    private void SetInventory(Inventory inv, string path)
    {
        _inv = inv;
        _sbomPath = path;
        _triage = TriageStore.Load(TriageStore.DefaultPathFor(path));
        _findings.Clear(); _rows.Clear();
        VSummary.Text = "Press 'Check vulnerabilities' to match this SBOM against the offline database.";
        SbomText.Text = $"{Path.GetFileName(path)} · {inv.Root.Name} · {inv.Components.Count} components · {inv.Timestamp.LocalDateTime:yyyy-MM-dd HH:mm}";
        MenuSave.IsEnabled = MenuExport.IsEnabled = true;
        RefreshInventory();
    }

    private void OnSaveSbom(object sender, RoutedEventArgs e)
    {
        if (_inv == null) return;
        var path = AskSave(JsonFilter, Stem() + ".cdx.json");
        if (path == null) return;
        CycloneDxWriter.Write(_inv, path);
        Status("Saved " + path);
    }

    // ================================================================== inventory

    private void RefreshInventory()
    {
        if (!IsLoaded || _inv == null) return;
        var filtered = FilteredComponents().ToList();
        InvCount.Text = $"{filtered.Count:N0} of {_inv.Components.Count:N0} components";
        var useList = ViewList.IsChecked == true || IsFilterActive();
        InvTree.Visibility = useList ? Visibility.Collapsed : Visibility.Visible;
        InvGrid.Visibility = useList ? Visibility.Visible : Visibility.Collapsed;
        if (useList) InvGrid.ItemsSource = filtered;
        else
        {
            var root = new ComponentNode(_inv, _inv.Root, new HashSet<string>());
            InvTree.ItemsSource = new[] { root };
            root.IsExpanded = true;
        }
    }

    private bool IsFilterActive() =>
        InvSearch.Text.Length > 0 || InvType.SelectedIndex > 0 || InvBeckhoff.IsChecked == true || InvUnsigned.IsChecked == true || InvPackages.IsChecked == true;

    private IEnumerable<Component> FilteredComponents()
    {
        if (_inv == null) return Enumerable.Empty<Component>();
        IEnumerable<Component> q = _inv.Components;
        var text = InvSearch.Text.Trim();
        if (text.Length > 0)
            q = q.Where(c => Contains(c.Name, text) || Contains(c.Group, text) || Contains(c.Supplier, text) || Contains(c.Purl, text)
                             || Contains(c.Version, text) || Contains(c.GetProperty(Props.Path), text));
        if (InvType.SelectedIndex > 0 && InvType.SelectedItem is string t) q = q.Where(c => c.Type == t);
        if (InvBeckhoff.IsChecked == true) q = q.Where(IsBeckhoff);
        if (InvUnsigned.IsChecked == true) q = q.Where(c => c.GetProperty(Props.Signed) == "false");
        if (InvPackages.IsChecked == true) q = q.Where(c => c.Purl != null);
        return q.OrderBy(c => c.Type).ThenBy(c => c.Name, StringComparer.OrdinalIgnoreCase);
    }

    private static bool IsBeckhoff(Component c) =>
        c.GetProperty(Props.VendorFamily) == "beckhoff" || Contains(c.Supplier, "Beckhoff") || Contains(c.Group, "Beckhoff");

    private static bool Contains(string? s, string q) => s != null && s.Contains(q, StringComparison.OrdinalIgnoreCase);

    private void OnInventoryFilterChanged(object sender, RoutedEventArgs e) => RefreshInventory();
    private void OnInventoryViewChanged(object sender, RoutedEventArgs e) => RefreshInventory();

    private void OnTreeSelected(object sender, RoutedPropertyChangedEventArgs<object> e)
    {
        if (e.NewValue is ComponentNode n) ShowDetails(n.Component);
    }

    private void OnGridSelected(object sender, SelectionChangedEventArgs e)
    {
        if (InvGrid.SelectedItem is Component c) ShowDetails(c);
    }

    private void ShowDetails(Component c)
    {
        DetailTitle.Text = (c.Group != null ? c.Group + "/" : "") + c.Name + (c.Version != null ? "  " + c.Version : "");
        DetailSub.Text = $"{c.Type}{(c.Supplier != null ? " · " + c.Supplier : "")}";
        var rows = new List<PropertyRow>
        {
            new("bom-ref", c.BomRef), new("type", c.Type), new("name", c.Name), new("version", c.Version),
            new("group", c.Group), new("supplier", c.Supplier), new("description", c.Description),
            new("purl", c.Purl), new("cpe", c.Cpe),
        };
        rows.AddRange(c.Hashes.Select(h => new PropertyRow(h.Alg, h.Content)));
        rows.AddRange(c.Licenses.Select(l => new PropertyRow("license", l)));
        rows.AddRange(c.Properties.Select(p => new PropertyRow(p.Key.Replace("winsbom:", ""), p.Value)));
        if (_inv != null)
        {
            rows.AddRange(_inv.Parents(c).Select(p => new PropertyRow("used by", $"{p.Name} {p.Version}")));
            rows.Add(new PropertyRow("depends on", c.DependsOn.Count.ToString()));
        }
        if (_findings.Count > 0)
            rows.AddRange(_findings.Where(f => f.ComponentRef == c.BomRef).Select(f => new PropertyRow("vulnerability", $"{f.Id} {f.Severity} ({f.Source}/{f.Confidence})")));
        DetailGrid.ItemsSource = rows.Where(r => r.Value.Length > 0).ToList();
    }

    // ================================================================== vulnerabilities

    private async void OnLoadDb(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog { Filter = DbFilter };
        if (dlg.ShowDialog(this) != true) return;
        _dbPath = dlg.FileName;
        _db = null;
        await EnsureDbAsync();
    }

    private async Task<bool> EnsureDbAsync()
    {
        if (_db != null) return true;
        if (_dbPath == null || !File.Exists(_dbPath))
        {
            MessageBox.Show(this, "No vulnerability database loaded.\n\nUse File → Load vulnerability database, or see Help → How to build the offline vulnerability database.",
                "WinSbom", MessageBoxButton.OK, MessageBoxImage.Information);
            return false;
        }
        try
        {
            Status("Loading vulnerability database (this can take a moment)…");
            CheckButton.IsEnabled = false;
            var path = _dbPath;
            _db = await Task.Run(() => VulnDb.Load(path));
            var age = (DateTimeOffset.UtcNow - _db.Created).TotalDays;
            DbText.Text = $"Vulnerability DB: {Path.GetFileName(path)} · {_db.Created.LocalDateTime:yyyy-MM-dd} · {_db.Cves.Count:N0} CVEs";
            DbText.Foreground = age > 31 ? System.Windows.Media.Brushes.DarkOrange : (System.Windows.Media.Brush)FindResource("Muted");
            if (age > 31) DbText.Text += $" · {age:0} days old – update recommended";
            Status("Vulnerability database loaded");
            return true;
        }
        catch (Exception ex)
        {
            _db = null;
            MessageBox.Show(this, ex.Message, "Cannot load vulnerability database", MessageBoxButton.OK, MessageBoxImage.Error);
            return false;
        }
        finally { CheckButton.IsEnabled = true; }
    }

    private async void OnCheck(object sender, RoutedEventArgs e)
    {
        if (_inv == null) { MessageBox.Show(this, "Scan this machine or open an SBOM first.", "WinSbom"); return; }
        if (!await EnsureDbAsync()) return;
        Status("Matching…");
        var inv = _inv; var db = _db!;
        _findings = await Task.Run(() => new VulnMatcher(db).Match(inv));
        RebuildRows();
        Status($"{_findings.Count} findings");
    }

    private void RebuildRows()
    {
        _rows.Clear();
        if (_triage == null) return;
        foreach (var f in _findings) _rows.Add(new FindingRow(f, _triage.Get(f), _triage.IsStale(f)));
        ApplyVulnFilter();
    }

    private void OnVulnFilterChanged(object sender, RoutedEventArgs e) => ApplyVulnFilter();

    private void ApplyVulnFilter()
    {
        if (!IsLoaded) return;
        var minSev = VSeverity.SelectedIndex;               // 0 = all, 1 = low ... 4 = critical
        var minConf = (Confidence)Math.Max(0, VConfidence.SelectedIndex);
        var kev = VKev.IsChecked == true;
        var beckhoff = VBeckhoff.IsChecked == true;
        var hide = VHideTriaged.IsChecked == true;
        var text = VSearch.Text.Trim();
        var view = System.Windows.Data.CollectionViewSource.GetDefaultView(_rows);
        view.Filter = o =>
        {
            if (o is not FindingRow r) return false;
            if (r.SeverityRank < minSev) return false;
            if (r.Confidence < minConf) return false;
            if (kev && !r.Finding.Kev) return false;
            if (hide && r.Status is TriageStatus.NotAffected or TriageStatus.FalsePositive or TriageStatus.Resolved) return false;
            if (beckhoff && (_inv?.FindByRef(r.Finding.ComponentRef) is not { } c || !IsBeckhoff(c))) return false;
            if (text.Length > 0 && !(Contains(r.Id, text) || Contains(r.Component, text) || Contains(r.Aliases, text) || Contains(r.Finding.Summary, text))) return false;
            return true;
        };
        var visible = view.Cast<FindingRow>().ToList();
        var distinct = _findings.Select(f => f.Id).Distinct().Count();
        VSummary.Text = _findings.Count == 0
            ? (_db == null ? "Load a vulnerability database and press 'Check vulnerabilities'." : "No vulnerabilities found for this SBOM.")
            : $"{_findings.Count} findings ({distinct} distinct)  ·  critical {Count(4)}  ·  high {Count(3)}  ·  medium {Count(2)}  ·  low {Count(1)}  ·  " +
              $"known exploited {_findings.Count(f => f.Kev)}  ·  open {_rows.Count(r => r.Status is TriageStatus.Open)}  ·  showing {visible.Count}";
        int Count(int rank) => _findings.Count(f => f.SeverityRank == rank);
    }

    private FindingRow? Selected => VulnGrid.SelectedItem as FindingRow;

    private void OnVulnSelected(object sender, SelectionChangedEventArgs e)
    {
        var r = Selected;
        VDetail.IsEnabled = r != null;
        TSaved.Text = "";
        if (r == null) return;
        var f = r.Finding;
        VTitle.Text = f.Id + (f.Kev ? "   ⚠ known exploited (CISA KEV" + (f.KevDateAdded != null ? ", added " + f.KevDateAdded : "") + ")" : "");
        VSub.Text = $"{f.Severity} {r.Score}  ·  {f.ComponentName} {f.ComponentVersion}  ·  {f.Source} / {f.Confidence} confidence" +
                    (f.Aliases.Count > 0 ? "\nAliases: " + string.Join(", ", f.Aliases) : "") +
                    (f.FixedVersion != null ? "\nFixed in: " + f.FixedVersion : "") +
                    (f.Published != null ? "\nPublished: " + f.Published : "");
        VLinkText.Text = f.Url ?? "";
        VLink.NavigateUri = f.Url != null && Uri.TryCreate(f.Url, UriKind.Absolute, out var u) ? u : null;
        VDesc.Text = f.Summary ?? "";
        VMatch.Text = (f.MatchDetail ?? "") + (f.Vector != null ? "\n" + f.Vector : "");
        TStatus.SelectedIndex = (int)r.Status;
        TJustification.SelectedItem = r.Justification ?? "";
        TComment.Text = r.Comment ?? "";
        VStale.Visibility = r.Stale && r.Status != TriageStatus.Open ? Visibility.Visible : Visibility.Collapsed;
        UpdateJustificationEnabled();
    }

    private void OnTriageStatusChanged(object sender, SelectionChangedEventArgs e) => UpdateJustificationEnabled();

    private void UpdateJustificationEnabled()
    {
        var notAffected = TStatus.SelectedIndex == (int)TriageStatus.NotAffected;
        TJustification.IsEnabled = TJustLabel.IsEnabled = notAffected;
    }

    private void OnSaveTriage(object sender, RoutedEventArgs e)
    {
        var r = Selected;
        if (r == null || _triage == null) return;
        var status = (TriageStatus)Math.Max(0, TStatus.SelectedIndex);
        var just = TJustification.SelectedItem as string;
        if (string.IsNullOrEmpty(just)) just = null;
        var entry = _triage.Set(r.Finding, status, TComment.Text, just);
        // Apply to every row of the same vulnerability on the same component identity
        foreach (var other in _rows.Where(x => x.Finding.Id == r.Finding.Id && x.Finding.ComponentKey == r.Finding.ComponentKey))
        {
            other.Status = entry.Status; other.Comment = entry.Comment; other.Justification = entry.Justification; other.Stale = false;
        }
        try
        {
            _triage.Save();
            TSaved.Text = "Saved to " + Path.GetFileName(_triage.FilePath);
        }
        catch (Exception ex) { TSaved.Text = "Could not save: " + ex.Message; }
        VStale.Visibility = Visibility.Collapsed;
        ApplyVulnFilter();
    }

    private void OnOpenLink(object sender, RoutedEventArgs e)
    {
        if (VLink.NavigateUri != null) Process.Start(new ProcessStartInfo(VLink.NavigateUri.AbsoluteUri) { UseShellExecute = true });
    }

    // ================================================================== diff

    private void OnBrowseDiffOld(object sender, RoutedEventArgs e) { if (AskOpen(JsonFilter) is { } p) DiffOld.Text = p; }
    private void OnBrowseDiffNew(object sender, RoutedEventArgs e) { if (AskOpen(JsonFilter) is { } p) DiffNew.Text = p; }

    private void OnCompare(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded || DiffOld.Text.Trim().Length == 0) return;
        try
        {
            var oldInv = CycloneDxReader.Read(DiffOld.Text.Trim());
            Inventory? newInv = DiffNew.Text.Trim().Length > 0 ? CycloneDxReader.Read(DiffNew.Text.Trim()) : _inv;
            if (newInv == null) { MessageBox.Show(this, "Choose a new SBOM, or scan/open one first.", "WinSbom"); return; }
            _diff = SbomDiff.Compare(oldInv, newInv);
            var shown = DiffHideFiles.IsChecked == true
                ? _diff.Where(d => d.Type != ComponentTypes.File && !d.Key.Contains("|file|")).ToList()
                : _diff;
            DiffGrid.ItemsSource = shown;
            DiffSummary.Text = $"added {_diff.Count(d => d.Change == ChangeKind.Added)} · removed {_diff.Count(d => d.Change == ChangeKind.Removed)} · " +
                               $"version changed {_diff.Count(d => d.Change == ChangeKind.VersionChanged)} · content changed {_diff.Count(d => d.Change == ChangeKind.ContentChanged)}" +
                               (shown.Count != _diff.Count ? $"  (showing {shown.Count})" : "");
        }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "Diff failed", MessageBoxButton.OK, MessageBoxImage.Error); }
    }

    private void OnExportDiff(object sender, RoutedEventArgs e)
    {
        if (_diff.Count == 0) return;
        var path = AskSave("Markdown (*.md)|*.md", "sbom-diff.md");
        if (path == null) return;
        File.WriteAllText(path, SbomDiff.ToText(_diff, Path.GetFileName(DiffOld.Text), DiffNew.Text.Length > 0 ? Path.GetFileName(DiffNew.Text) : Path.GetFileName(_sbomPath ?? "current"), true));
        Status("Diff exported: " + path);
    }

    // ================================================================== export

    private void OnExportSbomVex(object sender, RoutedEventArgs e)
    {
        if (_inv == null || !RequireFindings()) return;
        var path = AskSave(JsonFilter, Stem() + ".sbom-vex.cdx.json");
        if (path == null) return;
        CycloneDxWriter.Write(_inv, path, _findings, _triage);
        Status("Exported " + path);
    }

    private void OnExportVex(object sender, RoutedEventArgs e)
    {
        if (_inv == null || !RequireFindings()) return;
        var path = AskSave(JsonFilter, Stem() + ".vex.cdx.json");
        if (path == null) return;
        CycloneDxWriter.WriteVex(_inv, _findings, _triage, path);
        Status("Exported " + path);
    }

    private void OnExportComponentsCsv(object sender, RoutedEventArgs e)
    {
        if (_inv == null) return;
        var path = AskSave("CSV (*.csv)|*.csv", Stem() + ".components.csv");
        if (path == null) return;
        CsvExporter.Components(_inv, path);
        Status("Exported " + path);
    }

    private void OnExportFindingsCsv(object sender, RoutedEventArgs e)
    {
        if (!RequireFindings()) return;
        var path = AskSave("CSV (*.csv)|*.csv", Stem() + ".findings.csv");
        if (path == null) return;
        CsvExporter.Findings(_findings, _triage, path);
        Status("Exported " + path);
    }

    private void OnExportHtml(object sender, RoutedEventArgs e)
    {
        if (_inv == null) return;
        var path = AskSave("HTML (*.html)|*.html", Stem() + ".html");
        if (path == null) return;
        HtmlReport.Write(_inv, _findings.Count > 0 ? _findings : null, _triage, path, _db);
        Status("Exported " + path);
        try { Process.Start(new ProcessStartInfo(path) { UseShellExecute = true }); } catch { }
    }

    private bool RequireFindings()
    {
        if (_findings.Count > 0 || _db != null) return true;
        MessageBox.Show(this, "Run 'Check vulnerabilities' first.", "WinSbom");
        return false;
    }

    // ================================================================== help

    private void OnHelpDb(object sender, RoutedEventArgs e) => MessageBox.Show(this,
        "The vulnerability database is built on a PC with internet access and then copied to the machine:\n\n" +
        "  WinSbomCli.exe vulndb update --out vulndb.json.gz\n\n" +
        "It contains NVD (CVE/CPE), OSV (NuGet, npm, PyPI, Maven), the CISA Known Exploited Vulnerabilities catalog " +
        "and Beckhoff / CERT@VDE CSAF advisories.\n\n" +
        "Alternatively download the 'vulndb' artifact produced weekly by the GitHub workflow.\n\n" +
        "Place vulndb.json.gz next to WinSbom.exe to load it automatically, or use File → Load vulnerability database.",
        "Offline vulnerability database", MessageBoxButton.OK, MessageBoxImage.Information);

    private void OnAbout(object sender, RoutedEventArgs e) => MessageBox.Show(this,
        $"WinSbom {typeof(Inventory).Assembly.GetName().Version?.ToString(3)}\n\nOffline SBOM generator for Windows equipment PCs, including Beckhoff TwinCAT.\n" +
        "Output: CycloneDX 1.6 JSON, VEX, CSV, HTML.\n\nThe scan does not use the network.",
        "About WinSbom", MessageBoxButton.OK, MessageBoxImage.Information);

    // ================================================================== helpers

    private string Stem()
    {
        var name = Path.GetFileName(_sbomPath ?? Environment.MachineName);
        foreach (var s in new[] { ".cdx.json", ".bom.json", ".json" })
            if (name.EndsWith(s, StringComparison.OrdinalIgnoreCase)) return name[..^s.Length];
        return name;
    }

    private string? AskSave(string filter, string fileName)
    {
        var dlg = new SaveFileDialog { Filter = filter, FileName = fileName };
        try { if (_sbomPath != null) dlg.InitialDirectory = Path.GetDirectoryName(Path.GetFullPath(_sbomPath)); } catch { }
        return dlg.ShowDialog(this) == true ? dlg.FileName : null;
    }

    private string? AskOpen(string filter)
    {
        var dlg = new OpenFileDialog { Filter = filter };
        return dlg.ShowDialog(this) == true ? dlg.FileName : null;
    }
}

/// <summary>Small per-user settings file (%APPDATA%\WinSbom\settings.json).</summary>
public sealed class Settings
{
    public string? DbPath { get; set; }
    public string OutputDir { get; set; } = "";
    public List<string> ExtraPaths { get; set; } = new();
    public List<string> SourcePaths { get; set; } = new();

    private static string FilePath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "WinSbom", "settings.json");

    public static Settings Load()
    {
        try { return File.Exists(FilePath) ? JsonSerializer.Deserialize<Settings>(File.ReadAllText(FilePath)) ?? new() : new(); }
        catch { return new(); }
    }

    public void Save()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
            File.WriteAllText(FilePath, JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true }));
        }
        catch { }
    }
}
