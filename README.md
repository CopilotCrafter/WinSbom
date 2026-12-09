# WinSbom

**Offline SBOM and vulnerability tooling for Windows equipment PCs (incl. Beckhoff TwinCAT 3) and C#/C++ source code, built for the EU Cyber Resilience Act (CRA).**

* Generates **CycloneDX 1.6** SBOMs that follow **BSI TR-03183-2 v2.1.0**, the most detailed SBOM guideline for the CRA so far.
* Checks components against an **offline vulnerability database**: NVD, OSV, CISA KEV, ENISA EUVD and Beckhoff/CERT@VDE CSAF advisories.
* Records your analysis as **VEX**, in **CSAF 2.0** (the format BSI recommends) and CycloneDX.
* Archives **one immutable SBOM per release**, monitors released versions, and flags new actively exploited vulnerabilities for CRA Art. 14 reporting.

**Background:** [Official SBOM requirements – overview with explanations and references](docs/SBOM-Requirements.md) (CRA, BSI TR-03183-2, CISA 2026 minimum elements, ENISA, FDA, CERT-In, METI, IEC 62443, SEMI E187/E188/E191; also as [Word](docs/SBOM-Requirements.docx)).

There are three ways to use it:

| | What | Needs |
|---|---|---|
| `WinSbom.exe` | WPF desktop application (GUI) | nothing – self-contained, **no .NET runtime installation** |
| `WinSbomCli.exe` | Command line (scripts, CI, scheduled tasks) | nothing – self-contained |
| `WinSbom-Viewer.html` | Single offline HTML page: view, validate, triage, match, diff | any current browser (Edge/Chrome/Firefox) – for PCs where no exe may run |

The scan never uses the network and never changes the machine. Only `vulndb update` (on an internet-connected PC or in CI) downloads data.

---

## Contents

1. [Download](#1-download)
2. [Quick start](#2-quick-start)
3. [CRA and BSI TR-03183-2: what WinSbom covers](#3-cra-and-bsi-tr-03183-2-what-winsbom-covers)
4. [Configuration: winsbom.json](#4-configuration-winsbomjson)
5. [Scanning a machine](#5-scanning-a-machine)
6. [Source-code SBOM (C#/.NET and C/C++)](#6-source-code-sbom-cnet-and-cc)
7. [Delivery SBOM of an equipment release](#7-delivery-sbom-of-an-equipment-release)
8. [BSI profile, licences and validation](#8-bsi-profile-licences-and-validation)
9. [Vulnerabilities: offline database, matching, triage](#9-vulnerabilities-offline-database-matching-triage)
10. [VEX and CSAF output](#10-vex-and-csaf-output)
11. [Release gate](#11-release-gate)
12. [Release registry and monitoring (CRA Art. 13/14)](#12-release-registry-and-monitoring-cra-art-1314)
13. [Signing](#13-signing)
14. [GUI](#14-gui)
15. [HTML viewer](#15-html-viewer)
16. [Command reference](#16-command-reference)
17. [Recommended CRA workflow](#17-recommended-cra-workflow)
18. [Building, testing, CI](#18-building-testing-ci)
19. [Limitations and FAQ](#19-limitations-and-faq)

---

## 1. Download

* **Versioned releases** (`v1.3.0`, …) are on the [Releases](../../releases) page. The build creates one automatically when `<Version>` in `Directory.Build.props` changes.
* **[latest](../../releases/tag/latest)** is a pre-release rebuilt on every push to `main`.
* **[vulndb](../../releases/tag/vulndb)** holds the offline vulnerability database, rebuilt every Monday.

A release contains `WinSbom.exe`, `WinSbomCli.exe`, `WinSbom-Viewer.html`, `winsbom.example.json` and this README. All exes are self-contained win-x64 single files: copy them to the PC and run.

## 2. Quick start

```powershell
# 1. one-time: describe your organisation and product (SBOM creator, contacts, licences)
WinSbomCli config init            # writes winsbom.json – edit it

# 2. SBOM of the equipment PC (run elevated for complete results)
WinSbomCli scan --deep --product "Etch Tool" --version 4.2.0 --out etch-4.2.0-machine.cdx.json

# 3. SBOM of your own software from source
WinSbomCli source D:\repos\EquipmentControl --version 4.2.0 --out etch-4.2.0-source.cdx.json

# 4. one delivery SBOM for the release
WinSbomCli assemble --product "Etch Tool" --version 4.2.0 --part etch-4.2.0-machine.cdx.json --part etch-4.2.0-source.cdx.json --out etch-4.2.0.cdx.json

# 5. vulnerabilities (vulndb.json.gz from the 'vulndb' release), VEX, release gate
WinSbomCli check etch-4.2.0.cdx.json --db vulndb.json.gz --csaf-vex etch-4.2.0.vex.csaf.json --html report.html --gate

# 6. archive and monitor
WinSbomCli release add etch-4.2.0.cdx.json --registry \\server\sbom-registry --support-end 2036-12-31
WinSbomCli monitor --registry \\server\sbom-registry --db vulndb.json.gz
```

Or start `WinSbom.exe` and use the Scan → Inventory → Vulnerabilities → Compliance → Releases tabs.

## 3. CRA and BSI TR-03183-2: what WinSbom covers

The CRA (Regulation (EU) 2024/2847) requires manufacturers to identify and document the product's components, including an SBOM in a commonly used, machine-readable format covering at least the top-level dependencies (Annex I Part II (1)). The SBOM belongs to the technical documentation (Annex VII). It must be available to market surveillance authorities for at least 10 years, and it does not have to be published. The CRA does not define fields or format; the Commission may do so by implementing act (Art. 13(24)). Until then, **BSI TR-03183-2** is the most concrete guideline, and WinSbom implements it. The harmonised standard for vulnerability handling (prEN 40000-1-3) is still a draft.

| CRA / BSI requirement | WinSbom |
|---|---|
| SBOM in a common machine-readable format (Annex I Part II (1)) | CycloneDX 1.6 JSON, schema-validated in CI |
| BSI: CycloneDX ≥ 1.6, one SBOM per software version | `--version`; the release registry keeps versions immutable (corrections only, old file kept) |
| BSI: creator of the SBOM (e-mail/URL), timestamp | `sbomCreator` in winsbom.json → `metadata.manufacturer` |
| BSI: component creator, name, version, filename, dependencies | `manufacturer`, `name`, `version`, `bsi:component:filename`, dependency graph |
| BSI: SHA-512 of the deployable component | SHA-512 of files, NuGet package hashes, vcpkg binaries, linked `.lib` files, own build outputs → `externalReferences[distribution].hashes` |
| BSI: distribution and original licences (SPDX ids, LicenseRef) | `licenses` with `acknowledgement` concluded/declared. Sources: NuGet cache, vcpkg SPDX, Maven POM, LICENSE texts, well-known defaults, overrides |
| BSI: executable / archive / structured properties | `bsi:component:executable`, `:archive`, `:structured`, each exactly once (BSI CycloneDX taxonomy) |
| BSI: dependency resolution at least to the first component outside the delivery | transitive NuGet (lock/assets), vcpkg port dependencies, vcxproj linker inputs; unresolved items marked in `compositions` as incomplete |
| BSI: **no vulnerability information inside the SBOM**; CSAF/VEX recommended | the SBOM stays clean; vulnerabilities go to separate CSAF 2.0 VEX/advisory or CycloneDX VEX documents |
| BSI optional: security.txt URL, source and download URIs, other identifiers | `rfc-9116`, `source-distribution`, `distribution` references; purl and CPE |
| No known exploitable vulnerabilities at release (Annex I Part I (2)(a)) | `check --gate` / GUI "Release gate" |
| Identify and handle vulnerabilities in components (Annex I Part II (1)–(2)) | offline matching (NVD/OSV/CSAF), triage with justification, VEX |
| Inform users about fixed vulnerabilities (Annex I Part II (4)) | CSAF security advisory export |
| Actively exploited vulnerabilities: report to ENISA SRP within 24 h (Art. 14, from 11 Sep 2026) | `monitor` re-checks every supported release and flags new CISA KEV / ENISA EUVD exploited items (exit code 3) |
| Technical documentation ≥ 10 years, support period (Art. 13(8), 13(13)) | release registry with SHA-512 integrity check, support end date, signatures |
| Vulnerability contact, CVD policy (Annex I Part II (5)–(6), Art. 13(17)) | `product.securityContact`, `cvdPolicy`, `securityTxt` → SBOM and CSAF publisher data |

**Not done by WinSbom (your process):** risk assessment, the CVD process itself, filing reports on the ENISA Single Reporting Platform (it has no API yet), CE marking and conformity assessment. WinSbom produces the evidence for these.

## 4. Configuration: winsbom.json

`WinSbomCli config init` writes an example ([docs/winsbom.example.json](docs/winsbom.example.json)). WinSbom looks for the file in this order: `--config <file>`, the current folder, next to the exe, then `%APPDATA%\WinSbom\winsbom.json` (the GUI's Compliance tab edits this one).

```jsonc
{
  "sbomCreator": { "name": "Acme Equipment GmbH", "email": "psirt@acme.example", "url": "https://www.acme.example" },
  "product": {
    "name": "Etch Tool",                      // name of the product (source/delivery SBOMs)
    "manufacturer": "Acme Equipment GmbH",
    "url": "https://www.acme.example/etch",
    "securityContact": "psirt@acme.example",  // CRA Art. 13(17) single point of contact
    "securityTxt": "https://www.acme.example/.well-known/security.txt",
    "cvdPolicy": "https://www.acme.example/security/cvd",
    "supportEnd": "2036-12-31"                // CRA Art. 13(8) support period
  },
  "suppliers": {                              // component creator contacts (BSI "Component creator")
    "Acme Equipment GmbH": { "url": "https://www.acme.example", "email": "psirt@acme.example" },
    "Vendor Motion AG":    { "url": "https://www.vendor-motion.example" }
  },
  "licences": {
    "concludedFromDeclared": true,            // distribution licence = declared licence if nothing else is known
    "licenseRefPrefix": "Acme",               // LicenseRef-Acme-<name> for licences without SPDX id
    "ownSoftware": "LicenseRef-Acme-Commercial",
    "overrides": {                            // key: purl without version, component name, key:<winsbom key>, publisher:<supplier>
      "pkg:nuget/Acme.Internal.Lib": "LicenseRef-Acme-Commercial",
      "VendorMotion": "LicenseRef-VendorMotion-SDK-EULA",
      "publisher:Microsoft Corporation": "LicenseRef-scancode-proprietary-license"
    }
  },
  "csaf": { "publisherName": "Acme Equipment GmbH", "publisherNamespace": "https://www.acme.example", "trackingPrefix": "ACME-SA" },
  "profile": "bsi"                            // "bsi" (default) or "basic"
}
```

About 45 well-known vendors (Microsoft, Beckhoff, Intel, Siemens, …) and about 50 open-source C/C++ libraries already have a built-in creator URL.

## 5. Scanning a machine

```powershell
WinSbomCli scan [--deep] [--path <dir>]... [--product <name>] [--version <v>] [--out file.cdx.json] [--csv] [--html]
```

Run it elevated: without admin rights, some drivers, other users' programs and Appx packages are missing.

| Area | Source |
|---|---|
| Windows | edition, build + UBR, display version (21H2…), KB updates; NVD CPE (`windows_10_21h2`, …) |
| Installed programs | Uninstall keys (64/32-bit, all loaded user hives), MSI product codes |
| Appx / MSIX | `Get-AppxPackage` (system packages only with `--system-appx`) |
| Runtimes | .NET Framework, .NET / ASP.NET Core / Windows Desktop (with NuGet purl for GitHub advisories) |
| Drivers | kernel/FS drivers (file version, SHA-256/512, signer) and PnP driver packages; Microsoft inbox drivers only with `--ms-drivers` |
| **Beckhoff TwinCAT 3** | version/build (boot `CurrentConfig.xml`, XAE/XAR entries, `TcSysSrv.exe`, registry); 4024 and 4026 layouts; TFxxxx functions; `tcpkg list` (4026); PLC Managed Libraries (vendor/library/version + hashes); boot project files with a combined fingerprint; Beckhoff drivers and services |
| `--deep` / `--path` | EXE/DLL/SYS of application folders (version, hashes, signer, .NET references) and dependency manifests: `*.deps.json`, `packages.config`, `node_modules`, Python `dist-info`, JAR `pom.properties`/`pom.xml`, TwinCAT `.plcproj`/`.tsproj` |

## 6. Source-code SBOM (C#/.NET and C/C++)

```powershell
WinSbomCli source D:\repos\EquipmentControl --version 4.2.0 [--product "Etch Tool"]
WinSbomCli scan --deep --source D:\repos\EquipmentControl        # machine + source in one SBOM
```

Only build files are read. Nothing is compiled or executed. Build output (`x64\Release`, `Debug`, CMake build trees) is recognised and skipped.

**C# / .NET:**
* **Projects:** `.sln` → `.csproj/.vbproj/.fsproj/.vcxproj`, with ProjectReference edges.
* **NuGet versions, per project, best source first:**
  1. `packages.lock.json`: exact, transitive, with SHA-512.
  2. `obj/project.assets.json`: written by `dotnet restore`.
  3. `PackageReference`, resolved through `Directory.Packages.props`, `VersionOverride` and `Directory.Build.props`.
* **Legacy projects:** `packages.config` and `HintPath` references into `packages\Id.Version`.
* **Build-only packages** (`PrivateAssets=all`, development dependencies) are flagged.
* **Own build outputs:** if `bin\…\<AssemblyName>.dll/.exe` exists, it is hashed as the deployable form of the project.

**C / C++:**

| Source | Read |
|---|---|
| Visual Studio `.vcxproj` | property sheets (`.props`) with `$(SolutionDir)`, user macros and environment variables. **Include and library directories** are traced to their library folders; **linked `.lib`** files and `#pragma comment(lib)` are mapped (`opencv_world451.lib` → opencv 4.5.1, `libboost_*-1_82` → boost 1.82). The linked `.lib` is hashed as the deployable form. Also toolset, Windows SDK, MFC/ATL, runtime library, native NuGet imports. Windows SDK/CRT import libraries are listed separately. |
| Third-party folders | `ThirdParty/`, `3rdparty/`, `external/`, `extern/`, `vendor/`, `deps/`, `contrib/` …: one component per library. The version comes from its version header, a `*_VERSION "x.y.z"` macro, the folder name (`boost_1_82_0`), `VERSION` files, `CMakeLists project()`/`configure.ac`, or a bundled DLL. |
| vcpkg | `vcpkg.json` (dependencies, overrides, baseline) plus `vcpkg_installed/vcpkg/status` (exact versions, triplets, port dependencies), `vcpkg.spdx.json` licences, and the installed DLL/LIB as deployable form |
| Conan | `conan.lock` (v1/v2), otherwise `conanfile.txt` / `conanfile.py` |
| CMake | `FetchContent_Declare`, `ExternalProject_Add`, `CPMAddPackage` (tag/URL version, GitHub purl), `find_package` (declared) |
| Git submodules | `.gitmodules` with the checked-out commit and tag, read from `.git` (no git needed) |
| Vendored copies | version headers of about 45 libraries (zlib, OpenSSL, SQLite, curl, Boost, OpenCV, nlohmann/json, fmt, spdlog, open62541, libmodbus, Qt, ZeroMQ, …) |
| `#include` usage | libraries the code includes (Boost, OpenCV, Qt, libmodbus, …) are listed even when installed outside the repo; their version shows as unknown |

About 50 C/C++ libraries are mapped to their NVD vendor/product, so CVE matching runs with high confidence.

## 7. Delivery SBOM of an equipment release

For equipment, the product is the whole machine: your software, Windows, TwinCAT and drivers. `assemble` builds one SBOM per release from parts:

```powershell
WinSbomCli assemble --product "Etch Tool" --version 4.2.0 --part machine.cdx.json --part source.cdx.json [--reference] --out etch-4.2.0.cdx.json
```

* **Merge (default):** all components in one document, de-duplicated. Each part's root becomes a component, and its SBOM's SHA-512 is recorded.
* **`--reference`:** each part stays a separate SBOM, linked by BOM-Link (`urn:cdx:<serial>/1`) and SHA-512. BSI allows referenced SBOMs if they are conformant themselves and kept available.

## 8. BSI profile, licences and validation

The BSI profile is on by default (`--profile bsi`; `basic` switches it off). It adds:

* **Creators:** SBOM creator, product manufacturer, component creators (config, nuspec authors/projectUrl, known vendors, upstream project pages, package registry pages as fallback).
* **Licences:**
  * Original licences (`declared`) come from, in order: NuGet `.nuspec` in the local NuGet cache (`%USERPROFILE%\.nuget\packages`, `NUGET_PACKAGES`), vcpkg `vcpkg.spdx.json`/`copyright`, Maven `pom.xml`, LICENSE/COPYING files (recognised by their text: MIT, Apache-2.0, BSD-2/3/4, BSL-1.0, GPL/LGPL with only/or-later, MPL-2.0, Zlib, ISC, curl, OpenSSL, EPL, Unlicense, CC0, …), then well-known upstream licences.
  * Distribution licences (`concluded`) are the normalised declared licence, unless overridden.
  * Licences without an SPDX id become `LicenseRef-<prefix>-…`. The raw text is kept as `winsbom:licence-raw`.
* **Deployable form:** SHA-512 of the deployable form, the filename, executable/archive/structured, and download/source URIs.
* **Completeness:** `compositions` marks components whose version or dependencies cannot be resolved from the scanned data as incomplete.

Check any CycloneDX SBOM, including ones from other tools:

```powershell
WinSbomCli validate sbom.cdx.json [--csv issues.csv] [--json issues.json]   # exit 2 = not conformant
WinSbomCli enrich other-tool.cdx.json --version 4.2.0 --out fixed.cdx.json   # apply the BSI profile to an existing SBOM
```

The report lists every BSI field (required / additional / optional) with the number of components missing it, plus a per-component list.

**Typical remaining gaps and how to close them:**

| Gap | Fix |
|---|---|
| Creator of the SBOM | `sbomCreator.email` in winsbom.json |
| Component creator | `suppliers` in winsbom.json (vendor SDKs, internal libraries) |
| Licences of NuGet packages | scan on a machine where the packages are restored (NuGet cache present) |
| SHA-512 of NuGet packages | enable `RestorePackagesWithLockFile` (lock files contain the package SHA-512) or restore before scanning |
| SHA-512 of header-only / source C++ libraries | BSI has not yet defined a hash for source trees; prefer vcpkg/Conan (binaries are hashed) or document the gap |
| Component version of `find_package` / include-only libraries | resolve through vcpkg/Conan or vendor the library with its version header |
| Licences of commercial Windows software | `licences.overrides` with `publisher:<vendor>` |

## 9. Vulnerabilities: offline database, matching, triage

### Database

On a PC with internet (or let the weekly `vulndb` workflow do it):

```powershell
WinSbomCli vulndb update --out vulndb.json.gz [--cache feeds]   # download + build (≈ 40–50 MB)
WinSbomCli vulndb download --cache feeds                        # air-gapped: download here …
WinSbomCli vulndb build --cache feeds --out vulndb.json.gz      # … build there
WinSbomCli vulndb info vulndb.json.gz
WinSbomCli vulndb extract --db vulndb.json.gz --sbom a.cdx.json --out small.json.gz   # subset for the HTML viewer / e-mail
```

| Source | Use |
|---|---|
| NVD JSON 2.0 feeds | CPE matching (Windows, .NET, TwinCAT, C/C++ libraries, installed programs) |
| OSV (NuGet, npm, PyPI, Maven) | exact package matching of dependencies |
| CISA KEV | "known exploited" flag |
| ENISA EUVD (exploited) | EU "exploited" flag (EU KEV is synchronised into EUVD), EUVD ids, EPSS |
| CSAF 2.0 providers (Beckhoff via CERT@VDE; add more with `--csaf-provider <provider-metadata.json>`) | vendor advisories, matched by vendor + product + version range |

### Matching and confidence

| Confidence | Meaning |
|---|---|
| High | exact package (purl) match, derived/mapped CPE (Windows, .NET, TwinCAT, known C/C++ libraries), CSAF with CPE |
| Medium | CPE guessed from an installed program's publisher and name, CSAF name match with version |
| Low | loose name match, "all versions" CPE rules, CSAF match without usable version |

```powershell
WinSbomCli check sbom.cdx.json --db vulndb.json.gz [--min-confidence medium] [--html report.html] [--csv findings.csv] [--json findings.json]
```

### Triage (verdicts)

A verdict is one of: **Open, Affected, Not affected** (with a CycloneDX justification such as `code_not_reachable` or `requires_configuration`), **False positive** or **Resolved**, plus a comment. Verdicts are stored next to the SBOM (`x.cdx.json` → `x.triage.json`) and keyed by vulnerability and component identity, not version. They survive rescans, and a verdict given for another version is flagged for review.

```powershell
WinSbomCli triage sbom.cdx.json --id CVE-2022-37434 --component zlib --status not-affected --justification code_not_reachable --comment "inflate of gzip headers not used"
```

## 10. VEX and CSAF output

```powershell
WinSbomCli check sbom.cdx.json --db vulndb.json.gz --csaf-vex product.vex.csaf.json --csaf-advisory product.advisory.csaf.json --vex product.vex.cdx.json
```

* **CSAF 2.0 VEX** (`csaf_vex`): the status of every matched vulnerability for the product.
  * Not affected → `known_not_affected` with a flag (justification mapping) and an impact statement.
  * Affected → `known_affected` with a remediation.
  * Resolved → `fixed`; Open → `under_investigation`.
  * Components appear as `default_component_of` the product, with purl, CPE and SHA-512 helpers.
* **CSAF 2.0 security advisory** (`csaf_security_advisory`): affected and fixed vulnerabilities, to inform users (CRA Annex I Part II (4)).
* **CycloneDX VEX**: a separate document with BOM-Link references to the SBOM.
* CI validates the CSAF output with the strict OASIS validator (`@secvisogram/csaf-validator-lib`, schema plus mandatory tests). CVSS scores are recomputed from the vector so they are always consistent.
* `--sbom-vex` (vulnerabilities embedded in the SBOM) still exists for tools that need it, but it is **not BSI-conformant** and prints a warning.

## 11. Release gate

```powershell
WinSbomCli check sbom.cdx.json --db vulndb.json.gz --gate      # exit 2 = gate failed
```

The gate (CRA Annex I Part I (2)(a), "no known exploitable vulnerabilities") fails if:

* an actively exploited vulnerability (CISA KEV / EUVD) is Open or Affected;
* a high/critical finding is marked Affected;
* a finding with medium or high confidence has no verdict;
* a "not affected" verdict was made for a different component version.

## 12. Release registry and monitoring (CRA Art. 13/14)

```powershell
WinSbomCli release add etch-4.2.0.cdx.json --registry \\server\sbom-registry --support-end 2036-12-31   # validates (BSI) first
WinSbomCli release add etch-4.2.0.cdx.json --registry … --correction "added missing licences"          # keeps the old file as .v1
WinSbomCli release list --registry …
WinSbomCli release verify --registry …          # SHA-512 integrity of all archived SBOMs
WinSbomCli monitor --registry … --db vulndb.json.gz [--csaf] [--out report.txt]
```

* **Layout:** `<registry>/index.json`, `<registry>/<product>/<version>/sbom.cdx.json` (read-only), plus `triage.json` and `vex.csaf.json`. A file share or a git repository works.
* **`monitor`:** re-checks every release still inside its support period against the newest database, and remembers what it has already reported.
  * Exit code **3** means a new actively exploited vulnerability hits a shipped version. Assess it at once. If the product is affected, the CRA requires an early warning on the **ENISA Single Reporting Platform within 24 hours** (Art. 14, since 11 September 2026).
* **Example: Windows scheduled task, daily**

  ```powershell
  WinSbomCli monitor --registry \\server\sbom-registry --db \\server\vulndb\vulndb.json.gz --out \\server\sbom-registry\monitor.txt
  ```

## 13. Signing

```powershell
WinSbomCli sign etch-4.2.0.cdx.json etch-4.2.0.vex.csaf.json --pfx codesign.pfx --password ****   # or --thumbprint <cert in Windows store>
WinSbomCli verify etch-4.2.0.cdx.json
```

* **What it writes:** a detached `<file>.sig.json`, with RSA-PSS or ECDSA over SHA-512 of the exact file bytes and the signer certificate embedded.
* **What `verify` reports:** a changed file and the certificate's validity period.
* The password can also come from `WINSBOM_PFX_PASSWORD`.

## 14. GUI

`WinSbom.exe` offers a restart as administrator when needed.

* **Scan:** what to scan, deep scan, extra folders, source folders (or source only), product version, BSI profile.
* **Inventory:** dependency tree or filterable list (search, type, Beckhoff only, unsigned executables, packages) with all properties.
* **Vulnerabilities:** load the database and check.
  * Filter by severity, confidence, exploited (CISA KEV / EUVD), Beckhoff.
  * Shows EPSS and verdicts (including stale ones).
  * Release gate button.
* **Compliance (CRA):** edit winsbom.json (creator, product, contacts, support end, licences), validate against BSI TR-03183-2, and apply the BSI profile to a loaded SBOM.
* **Releases:** registry folder, register the current SBOM as a release, monitor all releases, integrity check, open a release.
* **Diff:** two SBOMs, or a file against the loaded SBOM; Markdown export.
* **Export menu:** SBOM, CSAF VEX, CSAF advisory, CycloneDX VEX, component/finding/compliance CSV, HTML report.

Unexpected errors go to `%LOCALAPPDATA%\WinSbom\crash.log`.

## 15. HTML viewer

`WinSbom-Viewer.html` (also `WinSbomCli viewer --out …`) is one file with no external scripts and no network use, for PCs where executables are not allowed or for reviewers without WinSbom.

* **Load files** (drag & drop): SBOMs (any CycloneDX JSON), triage files, findings (`check --json`), `vulndb.json.gz` (decompressed in the browser), `winsbom.json`.
* **Overview:** metadata, creator, scan collectors.
* **Inventory:** tree/list, search and filters, all component details, CSV export.
* **Compliance:** the same BSI TR-03183-2 checks as `validate`, with CSV export.
* **Vulnerabilities:**
  * Matching in the browser (OSV, NVD CPE, KEV/EUVD), or findings from the CLI.
  * Verdicts are edited and saved as a triage file, in the same format as WinSbom.
  * CycloneDX VEX export, CSV export, release gate.
* **Diff:** against an older SBOM.

Scanning a PC still needs the exe. The exes are self-contained and need **no .NET installation**. If execution policies block unknown executables, sign them with your code-signing certificate or allow them by hash. The full database can be heavy for a browser (several hundred MB unpacked); for big SBOMs use `vulndb extract` or load `check --json` output.

## 16. Command reference

```text
scan      [--deep] [--path <dir>]... [--files none|pe|all] [--product <n>] [--version <v>] [--source <dir>]... [--source-only]
          [--no-hash] [--no-signers] [--no-cpe] [--no-twincat] [--no-hotfixes] [--ms-drivers] [--system-appx] [--ms-app-files]
          [--out <f>] [--csv] [--html] [--quiet]
source    <dir>... [--version <v>] [--product <n>] [--out <f>] [--csv] [--html]
assemble  --product <n> --version <v> --part <sbom>... [--reference] [--out <f>]
enrich    <sbom> [--product <n>] [--version <v>] [--out <f>]
validate  <sbom> [--csv <f>] [--json <f>]
diff      <old> <new> [--format text|md|json] [--out <f>]
check     <sbom> --db <vulndb> [--triage <f>] [--min-confidence low|medium|high] [--gate] [--fail-on critical|high|medium|low]
          [--csv <f>] [--html <f>] [--json <f>] [--vex <f>] [--csaf-vex <f>] [--csaf-advisory <f>] [--sbom-vex <f>]
triage    <sbom> --id <vuln> --component <name|key> --status open|affected|not-affected|false-positive|resolved [--justification <j>] [--comment <c>]
report    <sbom> --html <f> [--db <vulndb>] [--triage <f>]
vulndb    update --out <f> [--cache <dir>] | download --cache <dir> [--from-year N] [--no-nvd|--no-osv|--no-kev|--no-csaf] [--csaf-provider <url>]...
          | build --cache <dir> --out <f> | info <f> | extract --db <f> --sbom <s>... --out <f>
release   add <sbom> --registry <dir> [--product] [--version] [--support-end] [--date] [--correction <reason>] [--notes] [--no-validate]
          | list --registry <dir> | verify --registry <dir>
monitor   --registry <dir> --db <vulndb> [--all] [--out <f>] [--csaf]
sign      <file>... --pfx <f> [--password <pw>] | --thumbprint <t>
verify    <file>... [--sig <f.sig.json>]
config    init [--out <f>] | show [--config <f>]
viewer    [--out <f>]
global:   --config <winsbom.json>  --profile bsi|basic
exit:     0 ok · 1 error · 2 gate/threshold failed or not conformant · 3 monitor found new exploited vulnerabilities
```

`WinSbomCli help <command>` shows details.

## 17. Recommended CRA workflow

1. **Once:** `config init`, fill in creator, product, contacts, support end, supplier contacts, licence overrides. Publish `security.txt` and a CVD policy.
2. **Every build (CI):** `source <repo> --version $(Version)` with NuGet lock files enabled, then `check --gate --csaf-vex`.
3. **Every equipment release:**
   1. Machine scan of the golden image or reference tool: `scan --deep --product … --version …`.
   2. `assemble` the delivery SBOM.
   3. `validate`, `check --gate`, triage until the gate passes.
   4. `sign`, then `release add`.
   5. Publish the CSAF VEX/advisory if needed.
4. **Weekly or daily:** the `vulndb` workflow refreshes the database; a scheduled `monitor` checks all supported releases. Exit code 3 starts your PSIRT process (Art. 14: 24 h early warning to ENISA SRP, 72 h notification, final report).
5. **On request of a market surveillance authority:** hand over the SBOM from the registry (`release verify` proves integrity).

## 18. Building, testing, CI

```powershell
dotnet build WinSbom.sln -c Release
dotnet publish src/WinSbom.Gui -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -o out
dotnet publish src/WinSbom.Cli -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true -o out
pwsh tests/selftest.ps1 -Cli out/WinSbomCli.exe
```

* **Dependencies:** none from NuGet. The core builds offline; core and CLI also build and run on Linux (source and folder scans only).
* **Tests:** `tests/selftest.ps1` runs synthetic fixtures (machine app, .NET/C++ sources, plain Visual Studio C++ solution, feeds) through every command. It checks scanning, BSI fields, licences, CVE matching (incl. letter versions like OpenSSL 1.1.1k), CSAF flags, gate, registry, monitor, signing and the viewer export.
* **`build` workflow (Windows):**
  * Builds, self-tests, and validates all CycloneDX output against the 1.6 schema and the CSAF output with the strict OASIS validator.
  * Runs a GUI smoke test that opens all tabs.
  * Publishes the `latest` pre-release, plus a versioned release when the version changes.
* **`vulndb` workflow:** weekly database build → `vulndb` release.

## 19. Limitations and FAQ

* **Do I need .NET on the PC?** No. Both exes are self-contained single files. Use the HTML viewer where no exe may run.
* **Is the SBOM "CRA compliant"?** The CRA prescribes no field list yet. WinSbom implements BSI TR-03183-2 v2.1.0, the most detailed guideline, and `validate` shows exactly what is still missing. Machine scans can never reach full BSI conformance for every third-party Windows program (deployable file, licence and creator contact are often unknown). BSI itself notes that generating SBOMs outside the build is hard. Combine machine scans with build/source SBOMs and supplier SBOMs.
* **TwinCAT:** paths, keys and the `tcpkg` output format are partly assumptions. The raw output is kept in the SBOM (`beckhoff:tcpkg-raw`). Please report differences.
* **False positives:** CPEs guessed from installed program names (Medium/Low) can be wrong. Use triage (false positive) and `--min-confidence`.
* **C/C++:** `find_package` and system libraries without vcpkg/Conan or vendored headers have no exact version. Header-only and source libraries have no single deployable file to hash.
* **ENISA reporting:** there is no SRP API yet. WinSbom tells you what to report; the report itself goes through the SRP web portal.
* **Standards are moving:** the harmonised standards (prEN 40000-1-x) and a possible Commission implementing act on SBOM format may change details. The BSI profile is versioned (`winsbom:profile` in the SBOM).
