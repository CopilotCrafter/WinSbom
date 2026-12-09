using System.Net;
using System.Text.Json;

namespace WinSbom.Core.Vuln;

/// <summary>
/// Downloads the raw feeds into a cache folder laid out as <see cref="VulnDbBuilder"/> expects.
/// This is the only part of WinSbom that needs internet access; run it on a connected PC.
/// </summary>
public sealed class FeedDownloader
{
    public const string NvdFeedUrl = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{0}.json.gz";
    public const string OsvUrl = "https://osv-vulnerabilities.storage.googleapis.com/{0}/all.zip";
    public const string KevUrl = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
    public static readonly string[] DefaultCsafProviders =
    {
        "https://beckhoff.csaf-tp.certvde.com/.well-known/csaf/provider-metadata.json",
    };
    public static readonly string[] OsvEcosystems = { "NuGet", "npm", "PyPI", "Maven" };

    private readonly HttpClient _http;
    private readonly Action<string>? _log;

    public FeedDownloader(Action<string>? log = null)
    {
        _log = log;
        _http = new HttpClient(new HttpClientHandler { AutomaticDecompression = DecompressionMethods.None, UseProxy = true })
        {
            Timeout = TimeSpan.FromMinutes(20),
        };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("WinSbom/1.0 (+offline SBOM tool)");
    }

    public bool Nvd { get; set; } = true;
    public bool Osv { get; set; } = true;
    public bool Kev { get; set; } = true;
    public bool Csaf { get; set; } = true;
    public bool Euvd { get; set; } = true;
    public const string EuvdBase = "https://euvdservices.enisa.europa.eu/api";
    public int NvdFromYear { get; set; } = 2002;
    public List<string> CsafProviders { get; } = new(DefaultCsafProviders);
    public List<string> Ecosystems { get; } = new(OsvEcosystems);

    public async Task DownloadAllAsync(string folder, CancellationToken ct = default)
    {
        Directory.CreateDirectory(folder);
        var errors = new List<string>();
        async Task Try(string what, Func<Task> a)
        {
            try { await a(); }
            catch (Exception ex) when (ex is not OperationCanceledException) { errors.Add($"{what}: {ex.Message}"); _log?.Invoke($"FAILED {what}: {ex.Message}"); }
        }

        if (Nvd)
        {
            var dir = Directory.CreateDirectory(Path.Combine(folder, "nvd")).FullName;
            for (var y = NvdFromYear; y <= DateTime.UtcNow.Year; y++)
            {
                var year = y;
                await Try($"NVD {year}", () => DownloadFile(string.Format(NvdFeedUrl, year), Path.Combine(dir, $"nvdcve-2.0-{year}.json.gz"), ct));
            }
            await Try("NVD modified", () => DownloadFile(string.Format(NvdFeedUrl, "modified"), Path.Combine(dir, "nvdcve-2.0-zz-modified.json.gz"), ct));
        }
        if (Osv)
        {
            var dir = Directory.CreateDirectory(Path.Combine(folder, "osv")).FullName;
            foreach (var eco in Ecosystems)
                await Try($"OSV {eco}", () => DownloadFile(string.Format(OsvUrl, eco), Path.Combine(dir, eco + ".zip"), ct));
        }
        if (Kev) await Try("CISA KEV", () => DownloadFile(KevUrl, Path.Combine(folder, "kev.json"), ct));
        if (Euvd) await Try("ENISA EUVD exploited", () => DownloadEuvdExploited(Directory.CreateDirectory(Path.Combine(folder, "euvd")).FullName, ct));
        if (Csaf)
        {
            var dir = Directory.CreateDirectory(Path.Combine(folder, "csaf")).FullName;
            foreach (var p in CsafProviders)
                await Try($"CSAF {p}", () => DownloadCsafProvider(p, dir, ct));
        }
        if (errors.Count > 0) File.WriteAllLines(Path.Combine(folder, "download-errors.txt"), errors);
    }

    private async Task DownloadFile(string url, string target, CancellationToken ct)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                _log?.Invoke($"GET {url}");
                using var resp = await _http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
                if ((int)resp.StatusCode == 429 || (int)resp.StatusCode >= 500) throw new HttpRequestException($"HTTP {(int)resp.StatusCode}");
                resp.EnsureSuccessStatusCode();
                var tmp = target + ".part";
                await using (var fs = File.Create(tmp))
                    await resp.Content.CopyToAsync(fs, ct);
                File.Move(tmp, target, true);
                return;
            }
            catch (HttpRequestException) when (attempt < 4)
            {
                await Task.Delay(TimeSpan.FromSeconds(5 * attempt), ct);
            }
        }
    }

    /// <summary>
    /// CSAF provider-metadata.json -> distributions (directory_url with index.txt, or ROLIE feeds) -> advisory JSON files.
    /// </summary>
    private async Task DownloadCsafProvider(string metadataUrl, string dir, CancellationToken ct)
    {
        var host = new Uri(metadataUrl).Host;
        var target = Directory.CreateDirectory(Path.Combine(dir, host)).FullName;
        var meta = await GetJson(metadataUrl, ct);
        var docUrls = new List<string>();
        if (meta.TryGetProperty("distributions", out var dists))
        {
            foreach (var d in dists.EnumerateArray())
            {
                if (d.TryGetProperty("directory_url", out var du) && du.GetString() is { } dirUrl)
                {
                    var baseUrl = dirUrl.TrimEnd('/') + "/";
                    try
                    {
                        var index = await _http.GetStringAsync(baseUrl + "index.txt", ct);
                        docUrls.AddRange(index.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                            .Where(l => l.EndsWith(".json")).Select(l => l.StartsWith("http") ? l : baseUrl + l));
                    }
                    catch (Exception ex) { _log?.Invoke($"CSAF index {baseUrl}: {ex.Message}"); }
                }
                if (d.TryGetProperty("rolie", out var rolie) && rolie.TryGetProperty("feeds", out var feeds))
                {
                    foreach (var f in feeds.EnumerateArray())
                    {
                        if (f.TryGetProperty("url", out var fu) && fu.GetString() is { } feedUrl)
                        {
                            try
                            {
                                var feed = await GetJson(feedUrl, ct);
                                if (feed.TryGetProperty("feed", out var fe) && fe.TryGetProperty("entry", out var entries))
                                    foreach (var e in entries.EnumerateArray())
                                        if (e.TryGetProperty("content", out var c) && c.TryGetProperty("src", out var src) && src.GetString() is { } s)
                                            docUrls.Add(s);
                            }
                            catch (Exception ex) { _log?.Invoke($"CSAF feed {feedUrl}: {ex.Message}"); }
                        }
                    }
                }
            }
        }
        docUrls = docUrls.Distinct().ToList();
        _log?.Invoke($"CSAF {host}: {docUrls.Count} advisories");
        foreach (var u in docUrls)
        {
            var name = Path.GetFileName(new Uri(u).AbsolutePath);
            try { await DownloadFile(u, Path.Combine(target, name), ct); }
            catch (Exception ex) when (ex is not OperationCanceledException) { _log?.Invoke($"CSAF {u}: {ex.Message}"); }
        }
    }

    /// <summary>Pages through EUVD vulnerabilities flagged as exploited (max 100 per page).</summary>
    private async Task DownloadEuvdExploited(string dir, CancellationToken ct)
    {
        foreach (var old in Directory.GetFiles(dir, "*.json")) File.Delete(old);
        foreach (var endpoint in new[] { "search", "vulnerabilities" })
        {
            var page = 0; var got = 0; long total = long.MaxValue;
            try
            {
                while (got < total && page < 500)
                {
                    var url = $"{EuvdBase}/{endpoint}?exploited=true&size=100&page={page}";
                    _log?.Invoke($"GET {url}");
                    var text = await _http.GetStringAsync(url, ct);
                    using var doc = JsonDocument.Parse(text);
                    if (!doc.RootElement.TryGetProperty("items", out var items) || items.GetArrayLength() == 0) break;
                    if (doc.RootElement.TryGetProperty("total", out var t) && t.TryGetInt64(out var tv)) total = tv;
                    await File.WriteAllTextAsync(Path.Combine(dir, $"exploited-{page:0000}.json"), text, ct);
                    got += items.GetArrayLength();
                    page++;
                    await Task.Delay(300, ct); // be polite
                }
                if (got > 0) { _log?.Invoke($"EUVD: {got} exploited vulnerabilities"); return; }
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { _log?.Invoke($"EUVD {endpoint}: {ex.Message}"); }
        }
        throw new InvalidOperationException("EUVD returned no exploited vulnerabilities");
    }

    private async Task<JsonElement> GetJson(string url, CancellationToken ct)
    {
        var s = await _http.GetStringAsync(url, ct);
        using var doc = JsonDocument.Parse(s);
        return doc.RootElement.Clone();
    }
}
