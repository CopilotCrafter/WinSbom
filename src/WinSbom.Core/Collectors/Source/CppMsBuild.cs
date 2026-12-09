using System.Text.RegularExpressions;
using System.Xml.Linq;
using WinSbom.Core.Model;
using WinSbom.Core.Util;

namespace WinSbom.Core.Collectors.Source;

/// <summary>
/// Visual C++ (.vcxproj) dependency analysis without building:
/// property sheets (.props) → include / library directories → third-party library folders,
/// linked .lib files, toolset / Windows SDK / CRT / MFC, and #include usage in the project's sources.
/// </summary>
internal sealed class CppMsBuild
{
    private readonly SourceContext _s;
    private readonly ThirdPartyLibs _libs;

    public CppMsBuild(SourceContext s, ThirdPartyLibs libs) { _s = s; _libs = libs; }

    // Windows SDK / CRT import libraries: recorded, not listed as components
    private static readonly HashSet<string> SystemLibs = new(StringComparer.OrdinalIgnoreCase)
    {
        "kernel32", "user32", "gdi32", "winspool", "comdlg32", "advapi32", "shell32", "ole32", "oleaut32", "uuid", "odbc32", "odbccp32",
        "ws2_32", "wsock32", "version", "winmm", "setupapi", "crypt32", "bcrypt", "ncrypt", "iphlpapi", "shlwapi", "comctl32", "dbghelp",
        "psapi", "secur32", "netapi32", "userenv", "wininet", "winhttp", "rpcrt4", "mpr", "wtsapi32", "imm32", "dwmapi", "uxtheme",
        "dxgi", "d3d9", "d3d11", "d3d12", "d2d1", "dwrite", "d3dcompiler", "opengl32", "glu32", "hid", "cfgmgr32", "wbemuuid", "pdh",
        "powrprof", "msimg32", "normaliz", "ntdll", "legacy_stdio_definitions", "delayimp", "ucrt", "ucrtd", "vcruntime", "vcruntimed",
        "msvcrt", "msvcrtd", "libcmt", "libcmtd", "libucrt", "libucrtd", "libvcruntime", "libvcruntimed", "msvcprt", "msvcprtd",
        "libcpmt", "libcpmtd", "comsuppw", "comsuppwd", "comsupp", "oldnames", "runtimeobject", "windowsapp", "mincore", "onecore",
        "wevtapi", "taskschd", "mfplat", "mfuuid", "strmiids", "winusb", "newdev", "sensapi", "wlanapi", "dnsapi", "fwpuclnt",
        "credui", "authz", "activeds", "adsiid", "htmlhelp", "nafxcw", "nafxcwd", "uafxcw", "uafxcwd", "mfc140", "mfc140u", "mfcs140", "mfcs140u",
    };

    /// <summary>Include prefixes → library (for "which libraries does the code actually use").</summary>
    private static readonly (Regex Pattern, string Lib)[] IncludeMap =
    {
        (new(@"^boost/"), "boost"), (new(@"^opencv2?/|^cv\.h$|^opencv\.hpp$"), "opencv"), (new(@"^openssl/"), "openssl"),
        (new(@"^Qt\w*/|^Q[A-Z]\w+$"), "qt"), (new(@"^curl/"), "curl"), (new(@"^zlib\.h$|^zconf\.h$"), "zlib"), (new(@"^sqlite3\.h$"), "sqlite3"),
        (new(@"^nlohmann/"), "nlohmann-json"), (new(@"^fmt/"), "fmt"), (new(@"^spdlog/"), "spdlog"), (new(@"^open62541"), "open62541"),
        (new(@"^modbus(\.h|/)"), "libmodbus"), (new(@"^libxml/"), "libxml2"), (new(@"^json/json\.h$"), "jsoncpp"),
        (new(@"^google/protobuf/"), "protobuf"), (new(@"^grpcpp?/"), "grpc"), (new(@"^png\.h$"), "libpng"), (new(@"^jpeglib\.h$|^turbojpeg\.h$"), "libjpeg-turbo"),
        (new(@"^tiffio\.h$"), "libtiff"), (new(@"^gtest/|^gmock/"), "googletest"), (new(@"^Eigen/"), "eigen"), (new(@"^tinyxml2\.h$"), "tinyxml2"),
        (new(@"^pugixml\.hpp$"), "pugixml"), (new(@"^rapidjson/"), "rapidjson"), (new(@"^yaml-cpp/"), "yaml-cpp"), (new(@"^mosquitto\.h$"), "mosquitto"),
        (new(@"^MQTT(Client|Async)\.h$|^mqtt/"), "paho-mqtt"), (new(@"^hdf5\.h$|^H5Cpp\.h$"), "hdf5"), (new(@"^cJSON\.h$"), "cjson"),
        (new(@"^stdsoap2\.h$"), "gsoap"), (new(@"^libusb(-1\.0)?/|^libusb\.h$"), "libusb"), (new(@"^uv\.h$"), "libuv"), (new(@"^event2/"), "libevent"),
        (new(@"^zmq\.h(pp)?$"), "zeromq"), (new(@"^lz4\.h$"), "lz4"), (new(@"^zstd\.h$"), "zstd"), (new(@"^archive\.h$"), "libarchive"),
        (new(@"^expat\.h$"), "expat"), (new(@"^mbedtls/"), "mbedtls"), (new(@"^libssh2\.h$"), "libssh2"), (new(@"^libssh/"), "libssh"),
        (new(@"^pcre2\.h$"), "pcre2"), (new(@"^ft2build\.h$|^freetype/"), "freetype"), (new(@"^unicode/"), "icu"), (new(@"^tbb/|^oneapi/tbb"), "tbb"),
        (new(@"^libserialport\.h$"), "libserialport"), (new(@"^ares\.h$"), "c-ares"), (new(@"^zip\.h$"), "libzip"),
    };

    public void Enrich(Component proj, XDocument doc, string projFile, Dictionary<string, string> props)
    {
        var projDir = Path.GetDirectoryName(projFile)!;
        var vars = BuildVariables(projFile, props);

        // Property sheets: Import Project="..\props\ThirdParty.props" (recursively, max depth 4)
        var docs = new List<(XDocument Doc, string File)> { (doc, projFile) };
        CollectImports(doc, projFile, vars, docs, 0);
        foreach (var (d, f) in docs.Skip(1))
        {
            proj.AddProperty("winsbom:property-sheet", f);
            foreach (var pg in d.Descendants().Where(e => e.Name.LocalName == "PropertyGroup"))
                foreach (var e in pg.Elements())
                    vars.TryAdd(e.Name.LocalName, e.Value.Trim().Replace("$(MSBuildThisFileDirectory)", Path.GetDirectoryName(f) + Path.DirectorySeparatorChar));
        }

        string Expand(string v, string file) => Resolve(v.Replace("$(MSBuildThisFileDirectory)", Path.GetDirectoryName(file) + Path.DirectorySeparatorChar), vars);

        // Toolset, SDK, CRT, MFC / ATL / CLR
        var toolset = Get(vars, "PlatformToolset");
        var sdk = Get(vars, "WindowsTargetPlatformVersion");
        proj.SetProperty("winsbom:platform-toolset", toolset);
        proj.SetProperty("winsbom:windows-sdk", sdk);
        if (toolset != null && Regex.Match(toolset, @"^v(\d)(\d)(\d)") is { Success: true } tm)
        {
            var c = Framework($"MSVC toolset {toolset}", $"{tm.Groups[1].Value}{tm.Groups[2].Value}.{tm.Groups[3].Value}", "Microsoft Corporation",
                $"Visual C++ build tools {toolset} ({VsName(toolset)}); the C/C++ runtime (VC++ redistributable) ships with the application", "msvc-toolset|" + toolset);
            proj.AddDependency(c.BomRef);
        }
        if (sdk != null && VersionComparer.IsVersionLike(sdk))
            proj.AddDependency(Framework("Windows SDK", sdk, "Microsoft Corporation", "Windows SDK headers and import libraries", "windows-sdk|" + sdk).BomRef);
        var mfc = Get(vars, "UseOfMfc"); if (mfc is "Dynamic" or "Static") { proj.SetProperty("winsbom:mfc", mfc); proj.AddDependency(Framework("MFC", toolset, "Microsoft Corporation", $"Microsoft Foundation Classes ({mfc})", "mfc|" + toolset).BomRef); }
        var atl = Get(vars, "UseOfAtl"); if (atl is "Dynamic" or "Static") { proj.SetProperty("winsbom:atl", atl); proj.AddDependency(Framework("ATL", toolset, "Microsoft Corporation", $"Active Template Library ({atl})", "atl|" + toolset).BomRef); }
        var clr = Get(vars, "CLRSupport"); if (!string.IsNullOrEmpty(clr) && clr != "false") proj.SetProperty("winsbom:cpp-cli", clr);
        var rt = docs.SelectMany(x => x.Doc.Descendants()).FirstOrDefault(e => e.Name.LocalName == "RuntimeLibrary")?.Value;
        proj.SetProperty("winsbom:runtime-library", rt);

        // Include / library directories → third-party library folders
        var includeDirs = new List<string>(); var libDirs = new List<string>();
        foreach (var (d, f) in docs)
            foreach (var e in d.Descendants())
            {
                var n = e.Name.LocalName;
                var list = n is "AdditionalIncludeDirectories" or "IncludePath" or "ExternalIncludePath" ? includeDirs
                    : n is "AdditionalLibraryDirectories" or "LibraryPath" ? libDirs : null;
                if (list == null) continue;
                foreach (var raw in Split(e.Value))
                {
                    var p = Expand(raw, f);
                    if (p.Contains("$(") || p.Contains("%(")) { proj.AddProperty("winsbom:unresolved-path", raw); continue; }
                    var full = Path.IsPathRooted(p) ? p : Path.Combine(Path.GetDirectoryName(f)!, p);
                    try { full = Path.GetFullPath(full.Replace('\\', Path.DirectorySeparatorChar)); } catch { continue; }
                    if (!list.Contains(full, StringComparer.OrdinalIgnoreCase)) list.Add(full);
                }
            }
        foreach (var dir in includeDirs)
        {
            if (!Directory.Exists(dir)) { proj.AddProperty("winsbom:missing-include-dir", dir); continue; }
            if (_libs.ForDirectory(dir, projDir, "include dir of " + proj.Name) is { } lib) proj.AddDependency(lib.BomRef);
        }
        foreach (var dir in libDirs)
        {
            if (!Directory.Exists(dir)) { proj.AddProperty("winsbom:missing-library-dir", dir); continue; }
            if (_libs.ForDirectory(dir, projDir, "library dir of " + proj.Name) is { } lib) proj.AddDependency(lib.BomRef);
        }

        // Linked libraries
        var linked = docs.SelectMany(x => x.Doc.Descendants().Where(e => e.Name.LocalName is "AdditionalDependencies" or "DelayLoadDLLs").Select(e => (e, x.File)))
            .SelectMany(t => Split(t.e.Value).Select(v => Expand(v, t.File)))
            .Where(v => !v.Contains("$(") && (v.EndsWith(".lib", StringComparison.OrdinalIgnoreCase) || v.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)))
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        // #pragma comment(lib, "...") in sources
        var sources = SourceFiles(projDir).ToList();
        var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var src in sources)
        {
            string text;
            try { if (new FileInfo(src).Length > 1_500_000) continue; text = File.ReadAllText(src); } catch { continue; }
            foreach (Match m in Regex.Matches(text, @"#\s*pragma\s+comment\s*\(\s*lib\s*,\s*""([^""]+)""\s*\)"))
                if (!linked.Contains(m.Groups[1].Value, StringComparer.OrdinalIgnoreCase)) linked.Add(m.Groups[1].Value);
            foreach (Match m in Regex.Matches(text, @"^\s*#\s*include\s*[<""]([^>""]+)[>""]", RegexOptions.Multiline))
            {
                var inc = m.Groups[1].Value.Replace('\\', '/');
                foreach (var (rx, lib) in IncludeMap)
                    if (rx.IsMatch(inc)) { used.Add(lib); break; }
            }
        }

        var system = new List<string>();
        foreach (var lib in linked)
        {
            var stem = Path.GetFileNameWithoutExtension(Path.GetFileName(lib));
            if (SystemLibs.Contains(stem) || stem.StartsWith("api-ms-", StringComparison.OrdinalIgnoreCase)) { system.Add(stem); continue; }
            // output of another project in the tree (covered by ProjectReference / the project itself)
            var sibling = _s.Projects.Values.FirstOrDefault(p => p.Name.Equals(stem, StringComparison.OrdinalIgnoreCase));
            if (sibling != null) { if (sibling != proj) proj.AddDependency(sibling.BomRef); continue; }
            // Find the .lib in the library directories → that library folder
            Component? owner = null;
            foreach (var dir in libDirs.Where(Directory.Exists))
            {
                var candidate = Path.IsPathRooted(lib) ? lib : Path.Combine(dir, lib);
                if (File.Exists(candidate)) { owner = _libs.ForDirectory(Path.GetDirectoryName(candidate)!, projDir, "linked " + Path.GetFileName(lib)); break; }
            }
            if (owner == null && Path.IsPathRooted(lib) && File.Exists(lib)) owner = _libs.ForDirectory(Path.GetDirectoryName(lib)!, projDir, "linked " + Path.GetFileName(lib));
            if (owner != null)
            {
                owner.AddProperty("winsbom:linked-as", Path.GetFileName(lib));
                // the linked import/static library is what goes into the linker run: use it as deployable form
                var libFile = libDirs.Where(Directory.Exists).Select(d => Path.IsPathRooted(lib) ? lib : Path.Combine(d, lib)).FirstOrDefault(File.Exists);
                if (libFile != null && owner.Sha512 == null) { FileInspector.AddHashes(owner, libFile); owner.SetProperty("winsbom:deployable-file", libFile); }
                proj.AddDependency(owner.BomRef);
                continue;
            }
            // Not found on disk: name the library from the .lib file name
            var lc = LinkLibrary(stem, projFile);
            if (lc != null) proj.AddDependency(lc.BomRef);
        }
        if (system.Count > 0) proj.SetProperty("winsbom:system-libraries", string.Join(";", system.Distinct(StringComparer.OrdinalIgnoreCase)));
        proj.SetProperty("winsbom:source-files", sources.Count.ToString());

        // Libraries the code includes that no other source (include dir, vcpkg, Conan, vendored) resolved
        foreach (var lib in used)
        {
            var resolved = _s.Ctx.Inventory.Children(proj).Any(c => SameLib(c, lib));
            if (resolved) continue;
            var existing = _s.Ctx.Inventory.Components.FirstOrDefault(c => SameLib(c, lib) && c.Version != null);
            if (existing != null) { proj.AddDependency(existing.BomRef); continue; }
            var known = KnownLibraries.Find(lib);
            var c = new Component
            {
                Type = ComponentTypes.Library, Name = known?.Name ?? lib, Description = "Used by #include in the sources; version not found in the source tree",
            };
            c.SetProperty(Props.Key, $"cpp-include-only|{lib}".ToLowerInvariant());
            c.SetProperty("winsbom:version-source", "unknown (installed outside the source tree, e.g. via an environment variable or system path)");
            c.SetProperty("winsbom:language", "C/C++");
            proj.AddDependency(_s.Add(c, null).BomRef);
        }
        _s.Log($"[source-scan] {Path.GetFileName(projFile)}: {includeDirs.Count} include dirs, {libDirs.Count} lib dirs, {linked.Count} linked libs ({system.Count} system), " +
               $"{sources.Count} sources, uses {string.Join(", ", used.OrderBy(x => x))}");
    }

    private static bool SameLib(Component c, string lib) =>
        string.Equals(c.GetProperty("winsbom:known-library"), lib, StringComparison.OrdinalIgnoreCase) || string.Equals(c.Name, lib, StringComparison.OrdinalIgnoreCase);

    private Component? LinkLibrary(string stem, string projFile)
    {
        string name = stem; string? version = null;
        // opencv_world451 → opencv 4.5.1
        var cv = Regex.Match(stem, @"^opencv_\w+?(\d)(\d)(\d{1,2})d?$", RegexOptions.IgnoreCase);
        // boost_filesystem-vc143-mt-x64-1_82 / libboost_system-vc142-mt-gd-x64-1_75
        var bo = Regex.Match(stem, @"^(?:lib)?boost_\w+?-.*?(\d+)_(\d+)(?:_(\d+))?$", RegexOptions.IgnoreCase);
        if (cv.Success) { name = "opencv"; version = $"{cv.Groups[1].Value}.{cv.Groups[2].Value}.{cv.Groups[3].Value}"; }
        else if (bo.Success) { name = "boost"; version = $"{bo.Groups[1].Value}.{bo.Groups[2].Value}" + (bo.Groups[3].Success ? "." + bo.Groups[3].Value : ""); }
        else
        {
            var clean = Regex.Replace(stem, @"(_static|_dll|_mt|_md|_d|d)$", "", RegexOptions.IgnoreCase);
            var k = KnownLibraries.Find(clean) ?? KnownLibraries.Find(Regex.Replace(clean, "^lib", "", RegexOptions.IgnoreCase))
                    ?? (stem.StartsWith("libssl", StringComparison.OrdinalIgnoreCase) || stem.StartsWith("libcrypto", StringComparison.OrdinalIgnoreCase) || stem.StartsWith("ssleay", StringComparison.OrdinalIgnoreCase) || stem.StartsWith("libeay", StringComparison.OrdinalIgnoreCase) ? KnownLibraries.Find("openssl") : null)
                    ?? (stem.StartsWith("zlib", StringComparison.OrdinalIgnoreCase) ? KnownLibraries.Find("zlib") : null)
                    ?? (stem.StartsWith("Qt5", StringComparison.OrdinalIgnoreCase) || stem.StartsWith("Qt6", StringComparison.OrdinalIgnoreCase) ? KnownLibraries.Find("qt") : null);
            if (k != null) name = k.Name;
        }
        var known = KnownLibraries.Find(name);
        // already resolved elsewhere (vendored folder / vcpkg)?
        var existing = _s.Ctx.Inventory.Components.FirstOrDefault(c => known != null && SameLib(c, known.Name) && c.Version != null && (version == null || c.Version == version));
        if (existing != null) { existing.AddProperty("winsbom:linked-as", stem + ".lib"); return existing; }
        var c = new Component
        {
            Type = ComponentTypes.Library, Name = known?.Name ?? stem, Version = version,
            Description = "Linked import/static library " + stem + ".lib (not found in the project's library directories)",
        };
        if (known != null && version != null && _s.Options.GenerateCpe)
        {
            c.Cpe = Cpe.Build("a", known.CpeVendor, known.CpeProduct, version);
            c.SetProperty(Props.CpeSource, "mapped");
            c.SetProperty("winsbom:known-library", known.Name);
        }
        c.SetProperty(Props.Key, version != null ? $"cpp-link|{c.Name}|{version}".ToLowerInvariant() : $"cpp-link|{stem}".ToLowerInvariant());
        c.SetProperty("winsbom:linked-as", stem + ".lib");
        c.SetProperty("winsbom:declared-in", projFile);
        c.SetProperty("winsbom:version-source", version != null ? "library file name" : "unknown");
        c.SetProperty("winsbom:language", "C/C++");
        return _s.Add(c, null);
    }

    private Component Framework(string name, string? version, string supplier, string description, string key)
    {
        var c = new Component { Type = ComponentTypes.Framework, Name = name, Version = version, Supplier = supplier, Description = description };
        c.SetProperty(Props.Key, key.ToLowerInvariant());
        c.SetProperty("winsbom:scope", "build toolchain");
        return _s.Add(c, null);
    }

    private static string VsName(string toolset) => toolset switch
    {
        var t when t.StartsWith("v143") => "Visual Studio 2022",
        var t when t.StartsWith("v142") => "Visual Studio 2019",
        var t when t.StartsWith("v141") => "Visual Studio 2017",
        var t when t.StartsWith("v140") => "Visual Studio 2015",
        var t when t.StartsWith("v120") => "Visual Studio 2013",
        var t when t.StartsWith("v110") => "Visual Studio 2012",
        var t when t.StartsWith("v100") => "Visual Studio 2010",
        _ => "Visual Studio",
    };

    // ---------------------------------------------------------------- MSBuild variables & imports

    private Dictionary<string, string> BuildVariables(string projFile, Dictionary<string, string> props)
    {
        var projDir = Path.GetDirectoryName(projFile)! + Path.DirectorySeparatorChar;
        var vars = new Dictionary<string, string>(props, StringComparer.OrdinalIgnoreCase);
        var sln = _s.SolutionDirFor(projFile) ?? FindUp(Path.GetDirectoryName(projFile)!, "*.sln") ?? _s.Root;
        vars["SolutionDir"] = sln.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        vars["ProjectDir"] = projDir;
        vars["MSBuildProjectDirectory"] = projDir.TrimEnd(Path.DirectorySeparatorChar);
        vars["MSBuildThisFileDirectory"] = projDir;
        vars["ProjectName"] = Path.GetFileNameWithoutExtension(projFile);
        vars["MSBuildProjectName"] = Path.GetFileNameWithoutExtension(projFile);
        vars.TryAdd("Configuration", "Release");
        vars.TryAdd("Platform", "x64");
        vars.TryAdd("PlatformTarget", "x64");
        vars.TryAdd("PlatformShortName", "x64");
        vars.TryAdd("PlatformArchitecture", "64");
        if (!vars.ContainsKey("PlatformToolset"))
        {
            var ts = XDocument.Load(projFile).Descendants().FirstOrDefault(e => e.Name.LocalName == "PlatformToolset")?.Value;
            if (ts != null) vars["PlatformToolset"] = ts;
        }
        return vars;
    }

    private static string? FindUp(string dir, string pattern)
    {
        var d = new DirectoryInfo(dir);
        for (var i = 0; d != null && i < 6; i++, d = d.Parent)
            try { if (d.EnumerateFiles(pattern).Any()) return d.FullName; } catch { }
        return null;
    }

    private void CollectImports(XDocument doc, string file, Dictionary<string, string> vars, List<(XDocument, string)> acc, int depth)
    {
        if (depth > 4) return;
        foreach (var imp in doc.Descendants().Where(e => e.Name.LocalName == "Import"))
        {
            var raw = imp.Attribute("Project")?.Value;
            if (string.IsNullOrEmpty(raw)) continue;
            if (raw.Contains("$(VCTargetsPath)") || raw.Contains("$(UserRootDir)") || raw.Contains("Microsoft.Cpp") || raw.Contains("$(MSBuildExtensionsPath")) continue;
            var p = Resolve(raw.Replace("$(MSBuildThisFileDirectory)", Path.GetDirectoryName(file) + Path.DirectorySeparatorChar), vars);
            if (p.Contains("$(")) continue;
            var full = Path.IsPathRooted(p) ? p : Path.Combine(Path.GetDirectoryName(file)!, p);
            try { full = Path.GetFullPath(full.Replace('\\', Path.DirectorySeparatorChar)); } catch { continue; }
            if (!File.Exists(full) || acc.Any(a => a.Item2.Equals(full, StringComparison.OrdinalIgnoreCase))) continue;
            if (Regex.IsMatch(full, @"[\\/]packages[\\/]", RegexOptions.IgnoreCase)) continue; // NuGet build targets are handled as packages
            try
            {
                var d = XDocument.Load(full);
                acc.Add((d, full));
                CollectImports(d, full, vars, acc, depth + 1);
            }
            catch { }
        }
    }

    private static string Resolve(string value, Dictionary<string, string> vars, int depth = 0)
    {
        if (depth > 6) return value;
        var r = Regex.Replace(value, @"\$\(([\w.]+)\)", m =>
        {
            var key = m.Groups[1].Value;
            if (vars.TryGetValue(key, out var v)) return Resolve(v, vars, depth + 1);
            var env = Environment.GetEnvironmentVariable(key); // e.g. $(BOOST_ROOT), $(OPENCV_DIR)
            return env ?? m.Value;
        });
        return r.Trim().Trim('"');
    }

    private static string? Get(Dictionary<string, string> vars, string key) =>
        vars.TryGetValue(key, out var v) && !string.IsNullOrWhiteSpace(v) ? v.Trim() : null;

    private static IEnumerable<string> Split(string v) =>
        v.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Where(x => !x.StartsWith("%("));

    /// <summary>Own source files of the project (excluding third-party containers and build output).</summary>
    private static IEnumerable<string> SourceFiles(string projDir)
    {
        var exts = new[] { ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp" };
        var stack = new Stack<(string, int)>();
        stack.Push((projDir, 0));
        var n = 0;
        while (stack.Count > 0)
        {
            var (d, depth) = stack.Pop();
            string[] files, dirs;
            try { files = Directory.GetFiles(d); dirs = Directory.GetDirectories(d); } catch { continue; }
            foreach (var f in files)
                if (exts.Any(e => f.EndsWith(e, StringComparison.OrdinalIgnoreCase)))
                {
                    if (++n > 20000) yield break;
                    yield return f;
                }
            if (depth >= 8) continue;
            foreach (var s in dirs)
            {
                var name = Path.GetFileName(s);
                if (name.StartsWith('.') || ThirdPartyLibs.Containers.Contains(name) || SourceScanCollector.IsBuildOutput(s, name)) continue;
                if (depth > 0 && Directory.EnumerateFiles(s, "*.vcxproj").Any()) continue; // another project
                stack.Push((s, depth + 1));
            }
        }
    }
}
