using System.IO.Compression;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using WinSbom.Core.Model;
using WinSbom.Core.Util;

namespace WinSbom.Core.Compliance;

/// <summary>
/// Fills in licences and component-creator information from offline sources:
/// NuGet package cache (.nuspec), vcpkg SPDX documents and copyright files, Maven POMs in JARs,
/// LICENSE/COPYING files of vendored libraries, well-known library defaults and user overrides.
/// </summary>
public sealed class LicenceResolver
{
    private readonly WinSbomConfig _cfg;
    private readonly Action<string>? _log;
    private readonly string? _nugetRoot;

    public LicenceResolver(WinSbomConfig cfg, Action<string>? log = null)
    {
        _cfg = cfg; _log = log;
        var env = Environment.GetEnvironmentVariable("NUGET_PACKAGES");
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        foreach (var c in new[] { env, string.IsNullOrEmpty(home) ? null : Path.Combine(home, ".nuget", "packages") })
            if (!string.IsNullOrEmpty(c) && Directory.Exists(c)) { _nugetRoot = c; break; }
    }

    /// <summary>Well-known defaults (declared licence of the upstream project).</summary>
    private static string? KnownDefault(string lib, string? version) => lib switch
    {
        "zlib" => "Zlib",
        "openssl" => version != null && VersionComparer.Instance.Compare(version, "3.0.0") >= 0 ? "Apache-2.0" : "OpenSSL",
        "curl" => "curl",
        "sqlite3" => "blessing",
        "libpng" => "libpng-2.0",
        "expat" => "MIT",
        "libxml2" => "MIT",
        "boost" => "BSL-1.0",
        "nlohmann-json" => "MIT",
        "fmt" => "MIT",
        "spdlog" => "MIT",
        "protobuf" => "BSD-3-Clause",
        "grpc" => "Apache-2.0",
        "libjpeg-turbo" => "IJG AND BSD-3-Clause AND Zlib",
        "libtiff" => "libtiff",
        "freetype" => "FTL OR GPL-2.0-or-later",
        "lz4" => "BSD-2-Clause",
        "zstd" => "BSD-3-Clause OR GPL-2.0-only",
        "mbedtls" => "Apache-2.0 OR GPL-2.0-or-later",
        "libssh2" => "BSD-3-Clause",
        "libssh" => "LGPL-2.1-or-later",
        "pcre2" => "BSD-3-Clause",
        "opencv" => version != null && VersionComparer.Instance.Compare(version, "4.5.0") >= 0 ? "Apache-2.0" : "BSD-3-Clause",
        "poco" => "BSL-1.0",
        "qt" => "LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only",
        "tinyxml2" => "Zlib",
        "pugixml" => "MIT",
        "open62541" => "MPL-2.0",
        "libmodbus" => "LGPL-2.1-or-later",
        "yaml-cpp" => "MIT",
        "jsoncpp" => "MIT",
        "libuv" => "MIT",
        "c-ares" => "MIT",
        "libzip" => "BSD-3-Clause",
        "bzip2" => "bzip2-1.0.6",
        "xz" => "0BSD",
        "libarchive" => "BSD-2-Clause",
        "nghttp2" => "MIT",
        "icu" => "Unicode-3.0",
        "libevent" => "BSD-3-Clause",
        "rapidjson" => "MIT",
        "paho-mqtt" => "EPL-2.0 OR BSD-3-Clause",
        "mosquitto" => "EPL-2.0 OR BSD-3-Clause",
        "libusb" => "LGPL-2.1-or-later",
        "hdf5" => "BSD-3-Clause",
        "cjson" => "MIT",
        "zeromq" => "MPL-2.0",
        "googletest" => "BSD-3-Clause",
        "eigen" => "MPL-2.0",
        "tbb" => "Apache-2.0",
        "libserialport" => "LGPL-3.0-or-later",
        _ => null,
    };

    /// <summary>Public, well-known component creators (URL used as BSI "Component creator" contact).</summary>
    private static readonly (string Prefix, string Url)[] KnownSuppliers =
    {
        ("Microsoft", "https://www.microsoft.com"), ("Beckhoff", "https://www.beckhoff.com"), ("Intel", "https://www.intel.com"),
        ("Oracle", "https://www.oracle.com"), ("Google", "https://about.google"), ("Siemens", "https://www.siemens.com"),
        ("NVIDIA", "https://www.nvidia.com"), ("Realtek", "https://www.realtek.com"), ("Adobe", "https://www.adobe.com"),
        ("Mozilla", "https://www.mozilla.org"), ("Apache Software Foundation", "https://www.apache.org"), ("Igor Pavlov", "https://www.7-zip.org"),
        ("Notepad++", "https://notepad-plus-plus.org"), ("Python Software Foundation", "https://www.python.org"), ("Eclipse", "https://www.eclipse.org"),
        ("Advantech", "https://www.advantech.com"), ("Hilscher", "https://www.hilscher.com"), ("CODESYS", "https://www.codesys.com"),
        ("3S-Smart Software Solutions", "https://www.codesys.com"), ("National Instruments", "https://www.ni.com"), ("Cognex", "https://www.cognex.com"),
        ("Keyence", "https://www.keyence.com"), ("Rockwell", "https://www.rockwellautomation.com"), ("Schneider Electric", "https://www.se.com"),
        ("Phoenix Contact", "https://www.phoenixcontact.com"), ("Moxa", "https://www.moxa.com"), ("PEAK-System", "https://www.peak-system.com"),
        ("Kvaser", "https://www.kvaser.com"), ("HMS", "https://www.hms-networks.com"), ("Dell", "https://www.dell.com"), ("HP", "https://www.hp.com"),
        ("Lenovo", "https://www.lenovo.com"), ("AMD", "https://www.amd.com"), ("Advanced Micro Devices", "https://www.amd.com"),
        ("Broadcom", "https://www.broadcom.com"), ("Qualcomm", "https://www.qualcomm.com"), ("Synaptics", "https://www.synaptics.com"),
        ("Logitech", "https://www.logitech.com"), ("Zoom", "https://zoom.us"), ("Citrix", "https://www.citrix.com"), ("VMware", "https://www.vmware.com"),
        ("Docker", "https://www.docker.com"), ("GitHub", "https://github.com"), ("JetBrains", "https://www.jetbrains.com"), ("OPC Foundation", "https://opcfoundation.org"),
    };

    private static readonly Dictionary<string, string> Homepages = new(StringComparer.OrdinalIgnoreCase)
    {
        ["zlib"] = "https://zlib.net", ["openssl"] = "https://www.openssl.org", ["curl"] = "https://curl.se", ["sqlite3"] = "https://www.sqlite.org",
        ["libpng"] = "http://www.libpng.org", ["expat"] = "https://libexpat.github.io", ["libxml2"] = "https://gitlab.gnome.org/GNOME/libxml2",
        ["boost"] = "https://www.boost.org", ["nlohmann-json"] = "https://github.com/nlohmann/json", ["fmt"] = "https://fmt.dev",
        ["spdlog"] = "https://github.com/gabime/spdlog", ["protobuf"] = "https://protobuf.dev", ["grpc"] = "https://grpc.io",
        ["libjpeg-turbo"] = "https://libjpeg-turbo.org", ["libtiff"] = "https://libtiff.gitlab.io/libtiff", ["freetype"] = "https://freetype.org",
        ["lz4"] = "https://lz4.org", ["zstd"] = "https://facebook.github.io/zstd", ["mbedtls"] = "https://www.trustedfirmware.org/projects/mbed-tls",
        ["libssh2"] = "https://libssh2.org", ["libssh"] = "https://www.libssh.org", ["pcre2"] = "https://www.pcre.org", ["opencv"] = "https://opencv.org",
        ["ffmpeg"] = "https://ffmpeg.org", ["libwebp"] = "https://developers.google.com/speed/webp", ["poco"] = "https://pocoproject.org", ["qt"] = "https://www.qt.io",
        ["tinyxml2"] = "https://github.com/leethomason/tinyxml2", ["pugixml"] = "https://pugixml.org", ["open62541"] = "https://www.open62541.org",
        ["libmodbus"] = "https://libmodbus.org", ["yaml-cpp"] = "https://github.com/jbeder/yaml-cpp", ["jsoncpp"] = "https://github.com/open-source-parsers/jsoncpp",
        ["libuv"] = "https://libuv.org", ["c-ares"] = "https://c-ares.org", ["libzip"] = "https://libzip.org", ["bzip2"] = "https://sourceware.org/bzip2",
        ["xz"] = "https://tukaani.org/xz", ["libarchive"] = "https://www.libarchive.org", ["nghttp2"] = "https://nghttp2.org", ["icu"] = "https://icu.unicode.org",
        ["libevent"] = "https://libevent.org", ["rapidjson"] = "https://rapidjson.org", ["paho-mqtt"] = "https://eclipse.dev/paho", ["mosquitto"] = "https://mosquitto.org",
        ["libusb"] = "https://libusb.info", ["hdf5"] = "https://www.hdfgroup.org", ["cjson"] = "https://github.com/DaveGamble/cJSON", ["gsoap"] = "https://www.genivia.com",
        ["zeromq"] = "https://zeromq.org", ["googletest"] = "https://github.com/google/googletest", ["eigen"] = "https://eigen.tuxfamily.org",
        ["tbb"] = "https://github.com/uxlfoundation/oneTBB", ["libserialport"] = "https://sigrok.org/wiki/Libserialport",
    };

    public void Resolve(Inventory inv)
    {
        int lic = 0, sup = 0;
        foreach (var c in inv.All)
        {
            var before = c.Licenses.Count + c.ConcludedLicenses.Count;
            var hadSupplier = c.SupplierUrl != null || c.SupplierEmail != null;
            try { ResolveOne(c); }
            catch (Exception ex) { _log?.Invoke($"[licences] {c.Name}: {ex.Message}"); }
            if (c.Licenses.Count + c.ConcludedLicenses.Count > before) lic++;
            if (!hadSupplier && (c.SupplierUrl != null || c.SupplierEmail != null)) sup++;
        }
        _log?.Invoke($"[licences] licence information added for {lic} components, creator contact for {sup}");
    }

    private void ResolveOne(Component c)
    {
        var purl = Purl.Parse(c.Purl);

        // 1. Package metadata (offline)
        if (purl is { Type: "nuget" } && c.Version != null) NuSpec(c, purl.Value.Name, c.Version);
        if (c.GetProperty("winsbom:vcpkg-installed-root") is { } vroot) Vcpkg(c, vroot);

        // 2. Licence files in the component's folder (vendored libraries, submodules, npm/pypi folders, app install dirs)
        if (c.Licenses.Count == 0)
        {
            var dir = c.GetProperty(Props.Path) ?? c.GetProperty(Props.InstallLocation);
            if (dir != null && File.Exists(dir)) dir = Path.GetDirectoryName(dir);
            if (dir == null && c.GetProperty("winsbom:detected-from") is { } hdr) dir = Path.GetDirectoryName(hdr);
            if (dir != null && Directory.Exists(dir))
            {
                var (id, file) = Spdx.FromFolder(dir, c.GetProperty("winsbom:detected-from") != null ? 2 : 1);
                if (id != null) { c.Licenses.Add(id); c.SetProperty("winsbom:licence-source", "licence file " + file); }
            }
        }

        // 3. Well-known library defaults
        if (c.Licenses.Count == 0)
        {
            var lib = c.GetProperty("winsbom:known-library") ?? (WinSbom.Core.Collectors.Source.KnownLibraries.Find(c.Name)?.Name);
            if (lib != null && KnownDefault(lib, c.Version) is { } d)
            {
                c.Licenses.Add(d);
                c.SetProperty("winsbom:licence-source", "known upstream licence of " + lib + " (verify for modified copies)");
            }
        }

        // 4. User overrides (always win)
        var ov = Override(c, purl);
        if (ov != null)
        {
            c.ConcludedLicenses.Clear();
            c.ConcludedLicenses.Add(Spdx.Normalize(ov, _cfg.Licences.LicenseRefPrefix)!);
            if (c.Licenses.Count == 0) c.Licenses.Add(ov);
            c.SetProperty("winsbom:licence-source", "winsbom.json override");
        }

        // 5. Distribution licence (BSI "concluded"): normalised declared licence unless set explicitly
        if (c.ConcludedLicenses.Count == 0 && c.Licenses.Count > 0 && _cfg.Licences.ConcludedFromDeclared)
        {
            var ids = c.Licenses.Select(l => Spdx.Normalize(l, _cfg.Licences.LicenseRefPrefix)).Where(x => x != null).Distinct().ToList();
            if (ids.Count > 0)
            {
                c.ConcludedLicenses.Add(ids.Count == 1 ? ids[0]! : string.Join(" AND ", ids.Select(i => Spdx.IsExpression(i!) ? $"({i})" : i)));
                c.SetProperty("winsbom:licence-concluded-basis", "declared licence (no modification, distributed as received)");
            }
        }

        // Original licences as SPDX ids / expressions / LicenseRefs (raw text kept as property)
        if (c.Licenses.Count > 0)
        {
            var raw = c.Licenses.ToList();
            var norm = raw.Select(l => Spdx.Normalize(l, _cfg.Licences.LicenseRefPrefix)).Where(x => x != null).Select(x => x!).Distinct().ToList();
            if (!norm.SequenceEqual(raw)) c.SetProperty("winsbom:licence-raw", string.Join(" | ", raw));
            c.Licenses.Clear(); c.Licenses.AddRange(norm);
        }

        // Component creator contact: upstream project of known libraries, otherwise the package page
        if (c.SupplierUrl == null && c.SupplierEmail == null)
        {
            var lib = c.GetProperty("winsbom:known-library") ?? WinSbom.Core.Collectors.Source.KnownLibraries.Find(c.Name)?.Name;
            if (lib != null && Homepages.TryGetValue(lib, out var hp)) { c.SupplierUrl = hp; c.Supplier ??= lib + " project"; c.SetProperty("winsbom:creator-source", "upstream project"); }
            else if (purl is { } pp && c.Supplier == null || purl is { } && c.Supplier != null && !_cfg.Suppliers.Keys.Any(k => c.Supplier!.StartsWith(k, StringComparison.OrdinalIgnoreCase)) && !KnownSuppliers.Any(k => c.Supplier!.StartsWith(k.Prefix, StringComparison.OrdinalIgnoreCase)))
            {
                var p2 = purl!.Value;
                var page = p2.Type switch
                {
                    "nuget" => $"https://www.nuget.org/packages/{p2.Name}",
                    "npm" => $"https://www.npmjs.com/package/{(p2.Namespace != null ? p2.Namespace + "/" : "")}{p2.Name}",
                    "pypi" => $"https://pypi.org/project/{p2.Name}/",
                    "maven" => $"https://central.sonatype.com/artifact/{p2.Namespace}/{p2.Name}",
                    "github" => $"https://github.com/{p2.Namespace}/{p2.Name}",
                    "conan" => $"https://conan.io/center/recipes/{p2.Name}",
                    _ => null,
                };
                if (page != null) { c.SupplierUrl = page; c.SetProperty("winsbom:creator-source", "package registry page (no creator contact in the package metadata)"); }
            }
        }
        if (c.SupplierUrl == null && c.SupplierEmail == null && !string.IsNullOrWhiteSpace(c.Supplier))
        {
            var match = _cfg.Suppliers.FirstOrDefault(kv => c.Supplier!.StartsWith(kv.Key, StringComparison.OrdinalIgnoreCase));
            if (match.Value != null) { c.SupplierUrl = match.Value.Url; c.SupplierEmail = match.Value.Email; }
            else
            {
                var k = KnownSuppliers.FirstOrDefault(s => c.Supplier!.StartsWith(s.Prefix, StringComparison.OrdinalIgnoreCase));
                if (k.Url != null) c.SupplierUrl = k.Url;
            }
        }
    }

    private string? Override(Component c, (string Type, string? Namespace, string Name, string? Version)? purl)
    {
        var o = _cfg.Licences.Overrides;
        if (o.Count == 0) return null;
        if (c.Purl != null)
        {
            var at = c.Purl.LastIndexOf('@');
            var noVer = at > 0 ? c.Purl[..at] : c.Purl;
            if (o.TryGetValue(noVer, out var v1)) return v1;
            if (o.TryGetValue(c.Purl, out var v2)) return v2;
        }
        if (o.TryGetValue("key:" + c.Key, out var v3)) return v3;
        if (o.TryGetValue(c.Name, out var v4)) return v4;
        if (c.Supplier != null)
            foreach (var (k, v) in o)
                if (k.StartsWith("publisher:", StringComparison.OrdinalIgnoreCase) && c.Supplier.StartsWith(k[10..], StringComparison.OrdinalIgnoreCase))
                    return v;
        return null;
    }

    // ------------------------------------------------------------------ NuGet

    private void NuSpec(Component c, string id, string version)
    {
        if (_nugetRoot == null) return;
        var dir = Path.Combine(_nugetRoot, id.ToLowerInvariant(), version.ToLowerInvariant());
        var nuspec = Path.Combine(dir, id.ToLowerInvariant() + ".nuspec");
        if (!File.Exists(nuspec))
        {
            nuspec = Directory.Exists(dir) ? Directory.GetFiles(dir, "*.nuspec").FirstOrDefault() ?? "" : "";
            if (!File.Exists(nuspec)) return;
        }
        var doc = XDocument.Load(nuspec);
        string? E(string n) => doc.Descendants().FirstOrDefault(x => x.Name.LocalName == n)?.Value?.Trim();
        var licEl = doc.Descendants().FirstOrDefault(x => x.Name.LocalName == "license");
        if (licEl != null && c.Licenses.Count == 0)
        {
            var type = licEl.Attribute("type")?.Value;
            if (type == "expression") c.Licenses.Add(licEl.Value.Trim());
            else if (type == "file")
            {
                var f = Path.Combine(dir, licEl.Value.Trim().Replace('/', Path.DirectorySeparatorChar));
                if (File.Exists(f) && Spdx.FromText(File.ReadAllText(f)) is { } fid) c.Licenses.Add(fid);
            }
        }
        if (c.Licenses.Count == 0 && E("licenseUrl") is { } lu && Spdx.Normalize(lu) is { } nid && !nid.StartsWith("LicenseRef-WinSbom")) c.Licenses.Add(nid);
        if (c.Licenses.Count > 0) c.SetProperty("winsbom:licence-source", "nuspec");
        c.Supplier ??= E("authors");
        if (E("projectUrl") is { } pu) { c.AddExternalRef("website", pu); c.SupplierUrl ??= pu; }
        var repo = doc.Descendants().FirstOrDefault(x => x.Name.LocalName == "repository");
        if (repo?.Attribute("url")?.Value is { } ru)
        {
            var commit = repo.Attribute("commit")?.Value;
            c.AddExternalRef("vcs", ru, commit != null ? "commit " + commit : null);
            c.AddExternalRef("source-distribution", commit != null && ru.Contains("github.com") ? ru.TrimEnd('/').Replace(".git", "") + "/tree/" + commit : ru);
        }
        c.Description ??= E("description") is { } d && d.Length < 300 ? d : null;
        // the .nupkg in the cache is the deployable form: SHA-512 per BSI
        var nupkg = Directory.GetFiles(dir, "*.nupkg").FirstOrDefault();
        if (nupkg != null && c.Sha512 == null) FileInspector.AddHashes(c, nupkg);
    }

    // ------------------------------------------------------------------ vcpkg

    private static void Vcpkg(Component c, string installedRoot)
    {
        var triplet = c.GetProperty("winsbom:vcpkg-triplet");
        if (triplet == null) return;
        var share = Path.Combine(installedRoot, triplet, "share", c.Name);
        // deployable form: the port's DLL (or static library) from the vcpkg install list
        if (c.Sha512 == null)
        {
            var info = Path.Combine(installedRoot, "vcpkg", "info");
            var list = Directory.Exists(info) ? Directory.GetFiles(info, $"{c.Name}_*_{triplet}.list").FirstOrDefault() : null;
            if (list != null)
            {
                var files = File.ReadAllLines(list).Select(l => l.Trim()).Where(l => l.Length > 0).ToList();
                var pick = files.FirstOrDefault(l => l.Contains("/bin/") && l.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
                           ?? files.FirstOrDefault(l => l.Contains("/lib/") && !l.Contains("/debug/") && (l.EndsWith(".lib", StringComparison.OrdinalIgnoreCase) || l.EndsWith(".a")));
                var full = pick != null ? Path.Combine(installedRoot, pick.Replace('/', Path.DirectorySeparatorChar)) : null;
                if (full != null && File.Exists(full)) { FileInspector.AddHashes(c, full); c.SetProperty("winsbom:deployable-file", full); }
            }
        }
        var spdx = Path.Combine(share, "vcpkg.spdx.json");
        if (File.Exists(spdx))
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(spdx));
            if (doc.RootElement.TryGetProperty("packages", out var pk))
                foreach (var p in pk.EnumerateArray())
                {
                    string? S(string n) => p.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
                    var concluded = S("licenseConcluded"); var declared = S("licenseDeclared");
                    var useful = (string? x) => !string.IsNullOrEmpty(x) && x != "NOASSERTION" && x != "NONE";
                    if (useful(declared) && c.Licenses.Count == 0) c.Licenses.Add(declared!);
                    if (useful(concluded) && c.ConcludedLicenses.Count == 0) c.ConcludedLicenses.Add(concluded!);
                    if (S("downloadLocation") is { } dl && dl != "NOASSERTION" && dl.StartsWith("git+")) c.AddExternalRef("vcs", dl[4..]);
                    if (c.Licenses.Count > 0) { c.SetProperty("winsbom:licence-source", "vcpkg.spdx.json"); break; }
                }
        }
        if (c.Licenses.Count == 0)
        {
            var copyright = Path.Combine(share, "copyright");
            if (File.Exists(copyright) && Spdx.FromText(File.ReadAllText(copyright)) is { } id)
            {
                c.Licenses.Add(id);
                c.SetProperty("winsbom:licence-source", "vcpkg copyright file");
            }
        }
    }

    // ------------------------------------------------------------------ Maven (called from the JAR detector)

    public static IEnumerable<string> PomLicences(ZipArchive zip, string group, string artifact)
    {
        var pom = zip.GetEntry($"META-INF/maven/{group}/{artifact}/pom.xml");
        if (pom == null) yield break;
        XDocument doc;
        try { using var s = pom.Open(); doc = XDocument.Load(s); } catch { yield break; }
        foreach (var l in doc.Descendants().Where(e => e.Name.LocalName == "license"))
        {
            var name = l.Elements().FirstOrDefault(e => e.Name.LocalName == "name")?.Value?.Trim();
            var url = l.Elements().FirstOrDefault(e => e.Name.LocalName == "url")?.Value?.Trim();
            var id = Spdx.Normalize(name);
            if ((id == null || id.StartsWith("LicenseRef-WinSbom")) && url != null && Spdx.Normalize(url) is { } byUrl && !byUrl.StartsWith("LicenseRef-WinSbom")) id = byUrl;
            if (id != null) yield return id;
        }
    }
}
