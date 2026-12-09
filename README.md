# WinSbom

Offline SBOM generator for Windows equipment PCs, including Beckhoff TwinCAT 3, with an offline CVE check.

* **Scan:** a single self-contained `.exe`. The scan never uses the network and changes nothing on the machine.
* **Output:** CycloneDX 1.6 JSON, plus VEX, CSV and an HTML report.
* **Two programs:** `WinSbom.exe` is the WPF GUI and `WinSbomCli.exe` is the command line. Both use the same engine.

## Download

Ready-to-run executables (no install, no .NET needed):

* **Versioned releases** (`v1.1.0`, …) are on the [Releases](../../releases) page. The build creates one automatically when the `<Version>` in `Directory.Build.props` changes.
* The rolling **[latest](../../releases/tag/latest)** pre-release is rebuilt on every push to `main`.

Each release contains:

* `WinSbom.exe` is the GUI.
* `WinSbomCli.exe` is the command line.
* `WinSbom-win-x64.zip` contains both plus this README.

The offline vulnerability database is on the **[vulndb](../../releases/tag/vulndb)** release.

## What is collected

| Area | Source | Notes |
|---|---|---|
| Operating system | Registry, `Get-HotFix` | Edition, build + UBR, display version (21H2…), installed KBs. Generates the NVD CPE (`windows_10_21h2`, …). |
| Installed programs | Uninstall keys: HKLM 64/32-bit and every loaded user hive | Publisher, version, install folder, MSI product code. |
| Appx / MSIX | `Get-AppxPackage` | Inbox system packages are skipped unless `--system-appx`. |
| Runtimes | Registry and `dotnet\shared` | .NET Framework 4.x; .NET / ASP.NET Core / Windows Desktop runtimes (with NuGet purl, so GitHub advisories match). VC++ redistributables come from installed programs. |
| Drivers | Services registry (kernel/FS drivers) and `Win32_PnPSignedDriver` | Version, SHA-256, Authenticode signer. Microsoft inbox drivers only with `--ms-drivers`. |
| **Beckhoff TwinCAT** | Registry, boot folder, `tcpkg` | See below. |
| Deep scan (`--deep`, `--path`) | Application folders | EXE/DLL/SYS: version, hash, signer, .NET assembly references. Dependencies from `*.deps.json`, `packages.config`, `node_modules`, Python `*.dist-info`, JAR `pom.properties` (incl. shaded), TwinCAT `.plcproj`/`.tsproj`. |

### Source-code SBOM (C#/.NET and C/C++)

`WinSbomCli source <dir>`, or in the GUI: add folders under *Source code* and optionally tick *Source code only*. This produces an SBOM of your own software from its build files. Nothing is compiled or executed and no network is used. The SBOM lifecycle is `pre-build`.

**C# / .NET (also VB, F#)**

* **Projects:** `.sln` files and the projects they list (`.csproj`, `.vbproj`, `.fsproj`, `.vcxproj`), with ProjectReferences as dependency edges.
* **NuGet versions:** for each project the best available source is used, in this order:
  1. `packages.lock.json`: exact versions, transitive dependencies, content hashes.
  2. `obj/project.assets.json`: written by `dotnet restore`.
  3. `PackageReference` as declared. Versions are resolved through `Directory.Packages.props` (central package management), `VersionOverride` and `$(Properties)` from `Directory.Build.props`.
* **Legacy projects:** `packages.config` and `HintPath`/`Import` references into a `packages\Id.Version` folder.
* **Build-only packages** (`PrivateAssets="all"`, development dependencies) are flagged with `winsbom:dependency-scope=build-only`.
* **Tip:** enable `RestorePackagesWithLockFile` so the SBOM contains exact transitive versions.

**C / C++**

Build output (`x64/Release`, `Debug`, CMake build trees) is recognised and skipped; folders with those names that contain projects are still scanned.

| Source | What is read |
|---|---|
| vcpkg | `vcpkg.json`: dependencies, `overrides`, baseline. Plus the installed status database (`vcpkg_installed/vcpkg/status`) for the exact resolved versions, triplets and port dependencies. |
| Conan | `conan.lock` (v1 and v2), otherwise `conanfile.txt` / `conanfile.py`. Tool requirements are flagged as build-only. |
| CMake | `FetchContent_Declare`, `ExternalProject_Add`, `CPMAddPackage` (with tag or URL version and a GitHub purl), and `find_package` (declared; version resolved by vcpkg/Conan or headers). |
| Git submodules | `.gitmodules` plus the checked-out commit and tag, read straight from `.git` (no git needed). |
| Vendored libraries | Copied-in libraries are recognised by their own version headers: zlib, OpenSSL, SQLite, curl, libpng, expat, libxml2, Boost, nlohmann/json, fmt, spdlog, zstd, lz4, pugixml, tinyxml2, mbedTLS, open62541, libjpeg-turbo, protobuf, libssh/libssh2, PCRE2, libzip, libarchive, nghttp2, libuv, c-ares, libevent, FreeType, ICU, jsoncpp, libmodbus, Qt, xz, RapidJSON, Mosquitto, cJSON, HDF5, gSOAP. |
| `.vcxproj` (plain Visual Studio C++) | Follows **property sheets** (`.props`) and resolves `$(SolutionDir)`, `$(ProjectDir)`, user macros and environment variables (`$(BOOST_ROOT)` …). Every **include / library directory** is traced back to its library folder (`ThirdParty\opencv-4.5.1\build\x64\vc15\lib` → opencv). **Linked `.lib` files** and `#pragma comment(lib)` are mapped to their library (`opencv_world451.lib` → opencv 4.5.1, `libboost_*-1_82` → boost 1.82). Windows SDK and CRT libraries are listed separately. Also records the MSVC toolset, Windows SDK, MFC/ATL, runtime library and native NuGet imports. |
| Third-party folders | Every library under `ThirdParty/`, `3rdparty/`, `external/`, `extern/`, `vendor/`, `deps/`, `contrib/` … becomes one component. The version comes from its version header, a generic `*_VERSION "x.y.z"` macro, the folder name (`boost_1_82_0`), `VERSION` files, `CMakeLists project()`/`configure.ac`, or a bundled DLL's version resource. |
| `#include` usage | The project's own sources are scanned for `#include`s of about 50 known libraries, so a library the code uses is listed even when it's installed outside the repo; its version then shows as unknown. |

About 50 well-known C/C++ libraries are mapped to their NVD vendor/product, so they are checked for CVEs with **high** confidence.

### TwinCAT details

* **Version and build.** Read in this order: boot `CurrentConfig.xml` (`TcVersion`), the XAE/XAR uninstall entries, `TcSysSrv.exe`, then the registry.
* **Folder layouts.** Works with the classic `C:\TwinCAT` layout and with the 4026 layout (`Program Files (x86)\Beckhoff\TwinCAT`, `ProgramData\Beckhoff\TwinCAT`).
* **Beckhoff products.** XAE, XAR, TFxxxx functions, ADS, Device Manager and others come from the uninstall entries, with the product code (TFxxxx) extracted.
* **TwinCAT 4026 packages.** `tcpkg list` output is parsed, and the raw output is kept in the SBOM as `beckhoff:tcpkg-raw`.
* **PLC libraries.** Every `Managed Libraries` repository is listed (vendor / library / version) with hashes.
* **Boot project.** Every boot file is hashed, and the boot project gets one combined fingerprint, so a changed PLC program shows up in a diff.
* **Beckhoff drivers and services** are linked under the TwinCAT component.
* **PLC projects** (when scanned with `--path`): the library references (placeholders, pinned resolutions, plain references) become dependencies. `*` references are resolved to the newest installed library.

## Usage

### GUI

Start `WinSbom.exe`. For complete results, run it as administrator (the banner offers a restart).

1. **Scan:** choose the options and any extra folders (your own software, PLC projects), then start the scan.
2. **Inventory:** a dependency tree, or a filterable list (search, type, Beckhoff only, unsigned executables, packages only) with a details pane.
3. **Vulnerabilities:** load the offline DB and check. Filter by severity, confidence, known exploited or Beckhoff. Record a verdict per finding: *Affected / Not affected (with justification) / False positive / Resolved* and a comment.
4. **Diff:** compare two SBOMs (added, removed, version changed, content changed) and export it as Markdown.
5. **Export:** SBOM, SBOM + VEX, VEX only, CSV, HTML report.

Verdicts are stored next to the SBOM (`machine.cdx.json` → `machine.triage.json`). They are kept across rescans because they are keyed by vulnerability and component identity, not version. A verdict given for an older version is flagged for review.

### Command line

```text
WinSbomCli scan --out C:\sbom\machine.cdx.json --deep --path D:\MachineSoftware --csv --html
WinSbomCli source D:\repos\EquipmentControl --version 2.4.0 --out equipment-2.4.0-source.cdx.json
WinSbomCli scan --deep --source D:\repos\EquipmentControl          # machine + source in one SBOM
WinSbomCli diff old.cdx.json new.cdx.json --format md --out changes.md
WinSbomCli check machine.cdx.json --db vulndb.json.gz --html report.html --vex machine.vex.json --fail-on high
WinSbomCli triage machine.cdx.json --id CVE-2024-1234 --component "TwinCAT 3" --status not-affected --justification requires_configuration --comment "port closed"
WinSbomCli vulndb update --out vulndb.json.gz          # on a PC with internet access
WinSbomCli vulndb info vulndb.json.gz
```

Run `WinSbomCli --help` for all options. Exit codes: `0` ok, `1` error, `2` the `check --fail-on` threshold was reached.

## Offline vulnerability database

The scan machine stays offline. The database is built somewhere else and copied over:

* **From GitHub (recommended).** The `vulndb` workflow rebuilds it every Monday. Download `vulndb.json.gz` from the **vulndb** release (or the workflow artifact) and copy it next to `WinSbom.exe`; the GUI then loads it automatically.
* **Manually, on a connected PC:** `WinSbomCli vulndb update --out vulndb.json.gz --cache feeds`.
  * For air-gapped transfers, split it in two: run `vulndb download --cache feeds` online, then `vulndb build --cache feeds --out vulndb.json.gz` anywhere.

| Source | Used for | Confidence |
|---|---|---|
| NVD JSON 2.0 feeds | CPE matching: Windows, .NET, TwinCAT, installed programs | High for derived CPEs (OS/.NET/TwinCAT), Medium for CPEs guessed from publisher + name, Low for loose name matches or "all versions" rules |
| OSV (NuGet, npm, PyPI, Maven) | Exact package-URL matching of dependencies | High |
| CISA KEV | "Known exploited" flag | – |
| CSAF 2.0 (Beckhoff via CERT@VDE, extendable with `--csaf-provider`) | Vendor advisories, matched by vendor + product + version range | Medium (High when the advisory carries a CPE) |

CPEs guessed from installed-program names will sometimes be wrong. Treat Medium and Low findings as leads to verify, not facts, and use the verdicts to record what you checked.

## Building

Requires the .NET 8 SDK on Windows (the GUI needs the Windows Desktop SDK).

```powershell
dotnet build WinSbom.sln -c Release
dotnet publish src/WinSbom.Gui -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o out
dotnet publish src/WinSbom.Cli -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -o out
pwsh tests/selftest.ps1 -Cli out/WinSbomCli.exe
```

The `build` workflow does all of this on every push. The finished exes are in the **WinSbom-win-x64** artifact and on the `latest` pre-release. To publish a new version, bump `<Version>` in `Directory.Build.props` and push to `main`; the workflow then creates the `vX.Y.Z` release. Pushing a `v*` tag works too.

The core library has no NuGet dependencies, so it builds without internet access. `WinSbom.Core` and the CLI also build and run on Linux; there only the deep and folder scans are active, which is useful for checking SBOMs.

## Layout

```text
src/WinSbom.Core   engine: collectors, CycloneDX reader/writer, diff, vuln DB builder + matcher, triage, reports
src/WinSbom.Cli    WinSbomCli.exe
src/WinSbom.Gui    WinSbom.exe (WPF)
tests/             synthetic fixtures + selftest.ps1
```
