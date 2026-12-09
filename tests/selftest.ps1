# WinSbom self-test: runs the CLI against synthetic fixtures and checks the results.
# Usage: pwsh tests/selftest.ps1 -Cli <path to WinSbomCli(.exe|.dll)>
param([Parameter(Mandatory)] [string] $Cli)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$fx = Join-Path $PSScriptRoot 'fixtures'
$out = Join-Path $PSScriptRoot 'out'
New-Item -ItemType Directory -Force $out | Out-Null

function Run([string[]] $a) {
    if ($Cli.EndsWith('.dll')) { & dotnet $Cli @a | Out-Host } else { & $Cli @a | Out-Host }
    return $LASTEXITCODE
}
function Assert($cond, $msg) { if (-not $cond) { throw "FAILED: $msg" } else { Write-Host "ok  - $msg" } }

# a managed DLL inside the fixture app (exercises PE/.NET metadata reading)
$dll = Get-ChildItem -Recurse -Filter 'WinSbom.Core.dll' -Path (Join-Path $root 'src') | Select-Object -First 1
if ($dll) { Copy-Item $dll.FullName (Join-Path $fx 'app/bin/') -Force }

# 1. scan fixtures (on Windows this also runs every Windows collector against the real machine)
$sbom = Join-Path $out 'selftest.cdx.json'
$rc = Run @('scan', '--path', (Join-Path $fx 'app'), '--out', $sbom, '--csv', '--html', '--quiet')
Assert ($rc -eq 0) 'scan exits 0'
$bom = Get-Content $sbom -Raw | ConvertFrom-Json
$purls = $bom.components | Where-Object { $_.purl } | ForEach-Object { $_.purl }
foreach ($p in 'pkg:nuget/Newtonsoft.Json@12.0.1', 'pkg:npm/lodash@4.17.15', 'pkg:pypi/requests@2.25.0',
               'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1', 'pkg:nuget/log4net@2.0.8') {
    Assert ($purls -contains $p) "SBOM contains $p"
}
Assert (@($bom.components | Where-Object { $_.name -eq 'Tc2_MC2' -and $_.version -eq '3.3.48.0' }).Count -eq 1) 'PLC library reference Tc2_MC2 3.3.48.0 resolved from plcproj'
Assert ($bom.specVersion -eq '1.6') 'CycloneDX 1.6'
if ($IsWindows -or $env:OS -eq 'Windows_NT') {
    Assert (@($bom.components | Where-Object { $_.type -eq 'operating-system' }).Count -eq 1) 'Windows OS component present'
    $apps = @($bom.components | Where-Object { $_.properties | Where-Object { $_.name -eq 'winsbom:collector' -and $_.value -eq 'installed-apps' } })
    Assert ($apps.Count -gt 0) "installed apps collected ($($apps.Count))"
}

# 2. offline DB from fixture feeds
$db = Join-Path $out 'test-vulndb.json.gz'
Assert ((Run @('vulndb', 'build', '--cache', (Join-Path $fx 'feeds'), '--out', $db)) -eq 0) 'vulndb build exits 0'

# 3. check app SBOM
$json = Join-Path $out 'findings.json'
$rc = Run @('check', $sbom, '--db', $db, '--json', $json, '--vex', (Join-Path $out 'selftest.vex.json'), '--html', (Join-Path $out 'selftest-report.html'), '--fail-on', 'critical')
Assert ($rc -eq 2) 'check --fail-on critical returns 2 (log4shell present)'
$f = Get-Content $json -Raw | ConvertFrom-Json
foreach ($id in 'CVE-2021-44228', 'CVE-2024-21907', 'CVE-2020-8203', 'CVE-2023-32681', 'CVE-2018-1285') {
    Assert (@($f | Where-Object { $_.Id -eq $id }).Count -ge 1) "finding $id"
}
Assert (@($f | Where-Object { $_.Id -eq 'CVE-2021-44228' }).Kev -eq $true) 'Log4Shell flagged as known exploited'

# 4. Windows-like SBOM: CPE + CSAF matching, triage persistence
$w = Join-Path $out 'windows-like.cdx.json'
Copy-Item (Join-Path $fx 'windows-like.cdx.json') $w -Force
Remove-Item (Join-Path $out 'windows-like.triage.json') -ErrorAction SilentlyContinue
$wj = Join-Path $out 'w-findings.json'
Run @('check', $w, '--db', $db, '--json', $wj) | Out-Null
$wf = Get-Content $wj -Raw | ConvertFrom-Json
Assert (@($wf | Where-Object { $_.Id -eq 'CVE-2023-9999' -and $_.Confidence -eq 'High' }).Count -eq 1) 'Windows CPE range match (x64 only)'
Assert (@($wf | Where-Object { $_.Id -eq 'CVE-0000-0001' -and $_.Source -eq 'CSAF' }).Count -eq 1) 'Beckhoff CSAF advisory matched TwinCAT 3.1.4024.56'
Assert (@($wf | Where-Object { $_.Id -eq 'CVE-2020-9997' }).Count -eq 0) 'fixed 7-Zip CVE not reported'
Assert ((Run @('triage', $w, '--id', 'CVE-0000-0001', '--component', 'TwinCAT 3', '--status', 'not-affected', '--justification', 'requires_configuration', '--comment', 'selftest')) -eq 0) 'triage set'
$vex = Join-Path $out 'w.vex.json'
Run @('check', $w, '--db', $db, '--vex', $vex) | Out-Null
$v = Get-Content $vex -Raw | ConvertFrom-Json
Assert (($v.vulnerabilities | Where-Object { $_.id -eq 'CVE-0000-0001' }).analysis.state -eq 'not_affected') 'triage verdict exported to VEX'

# 5. source-code SBOM (C#/.NET + C/C++)
# git cannot store nested .git entries, so the submodule metadata is created here
$cpp = Join-Path $fx 'src/cpp'
New-Item -ItemType Directory -Force (Join-Path $cpp '.git/modules/extern/open62541') | Out-Null
[IO.File]::WriteAllText((Join-Path $cpp 'extern/open62541/.git'), "gitdir: ../../.git/modules/extern/open62541`n")
[IO.File]::WriteAllText((Join-Path $cpp '.git/modules/extern/open62541/HEAD'), "4a1c2a3e1b0f5d6c7e8f9a0b1c2d3e4f5a6b7c8d`n")
[IO.File]::WriteAllText((Join-Path $cpp '.git/modules/extern/open62541/packed-refs'), "# pack-refs with: peeled fully-peeled sorted`n4a1c2a3e1b0f5d6c7e8f9a0b1c2d3e4f5a6b7c8d refs/tags/v1.3.8`n")

$srcSbom = Join-Path $out 'source.cdx.json'
Assert ((Run @('source', (Join-Path $fx 'src'), '--out', $srcSbom, '--version', '1.3.0', '--quiet')) -eq 0) 'source scan exits 0'
$sb = Get-Content $srcSbom -Raw | ConvertFrom-Json
Assert ($sb.metadata.lifecycles.phase -contains 'pre-build') 'source SBOM lifecycle pre-build'
Assert ($sb.metadata.component.version -eq '1.3.0') 'source SBOM root version'
$sp = $sb.components | Where-Object { $_.purl } | ForEach-Object { $_.purl }
foreach ($p in 'pkg:nuget/Newtonsoft.Json@12.0.1', 'pkg:nuget/Serilog@2.10.0', 'pkg:nuget/System.Text.Encodings.Web@8.0.0', 'pkg:nuget/log4net@2.0.8',
               'pkg:generic/vcpkg/openssl@3.0.8', 'pkg:generic/vcpkg/fmt@10.1.1', 'pkg:conan/libmodbus@3.1.10',
               'pkg:github/nlohmann/json@v3.11.2', 'pkg:github/fmtlib/fmt@10.1.1', 'pkg:github/open62541/open62541@v1.3.8') {
    Assert ($sp -contains $p) "source SBOM contains $p"
}
Assert (@($sb.components | Where-Object { $_.name -eq 'sqlite3' -and $_.version -eq '3.39.2' }).Count -eq 1) 'vendored sqlite3 found via version header'
Assert (@($sb.components | Where-Object { $_.name -eq 'MachineApp' }).Count -eq 1) 'C# project from solution'
Assert (@($sb.components | Where-Object { $_.name -eq 'NativeDriver' }).Count -eq 1) 'C++ vcxproj from solution'
$sj = Join-Path $out 'source-findings.json'
Run @('check', $srcSbom, '--db', $db, '--json', $sj) | Out-Null
$sf = Get-Content $sj -Raw | ConvertFrom-Json
Assert (@($sf | Where-Object { $_.Id -eq 'CVE-2022-37434' -and $_.Confidence -eq 'High' }).Count -ge 1) 'zlib 1.2.11 CVE matched via mapped CPE'
Assert (@($sf | Where-Object { $_.Id -eq 'CVE-2024-30105' }).Count -eq 1) 'System.Text.Json 8.0.0 from packages.lock.json matched'
Assert (@($sf | Where-Object { $_.Id -in 'CVE-2023-0286', 'CVE-2022-35737', 'CVE-2023-38545' }).Count -eq 0) 'fixed versions (openssl 3.0.8, sqlite 3.39.2, curl 8.4.0) not reported'

# 5b. plain Visual Studio C++ solution (property sheets, include/lib dirs, linked libs, #include usage)
$vsSbom = Join-Path $out 'vsnative.cdx.json'
Assert ((Run @('source', (Join-Path $fx 'src/vsnative'), '--out', $vsSbom, '--quiet')) -eq 0) 'vcxproj source scan exits 0'
$vs = Get-Content $vsSbom -Raw | ConvertFrom-Json
function HasLib($n, $v) { @($vs.components | Where-Object { $_.name -eq $n -and $_.version -eq $v }).Count -ge 1 }
Assert (HasLib 'opencv' '4.5.1') 'opencv 4.5.1 from include dir via property sheet'
Assert (HasLib 'boost' '1.82.0') 'boost 1.82.0 from boost_1_82_0 folder'
Assert (HasLib 'openssl' '1.1.1k') 'openssl 1.1.1k from opensslv.h'
Assert (HasLib 'VendorMotion' '2.3.1') 'vendor SDK version from header macro'
Assert (HasLib 'Windows SDK' '10.0.22621.0') 'Windows SDK version'
Assert (@($vs.components | Where-Object { $_.name -eq 'libmodbus' }).Count -eq 1) '#include <modbus.h> reported as used library'
Assert (@($vs.components | Where-Object { $_.name -like 'lib64-msvc*' -or $_.name -eq 'Machine.obj' }).Count -eq 0) 'no layout folders / build output as components'
$vj = Join-Path $out 'vs-findings.json'
Run @('check', $vsSbom, '--db', $db, '--json', $vj) | Out-Null
Assert (@(Get-Content $vj -Raw | ConvertFrom-Json | Where-Object { $_.Id -eq 'CVE-2021-3711' -and $_.Confidence -eq 'High' }).Count -eq 1) 'openssl 1.1.1k matched CVE-2021-3711 (letter-suffix versions)'

# 6. diff
$d = Join-Path $out 'diff.json'
Assert ((Run @('diff', $w, $sbom, '--format', 'json', '--out', $d)) -eq 0) 'diff exits 0'
# 7. CRA / BSI TR-03183-2 profile, CSAF, releases, delivery SBOM, signing
$cfg = Join-Path $fx 'winsbom.json'
$bsi = Join-Path $out 'bsi-source.cdx.json'
Assert ((Run @('source', (Join-Path $fx 'src'), '--version', '1.3.0', '--config', $cfg, '--out', $bsi, '--quiet')) -eq 0) 'BSI-profile source scan exits 0'
$bb = Get-Content $bsi -Raw | ConvertFrom-Json
Assert (@($bb.metadata.manufacturer.contact.email) -contains 'psirt@example.com') 'SBOM creator e-mail (metadata.manufacturer)'
$stj = $bb.components | Where-Object { $_.name -eq 'System.Text.Json' } | Select-Object -First 1
Assert (@($stj.externalReferences | Where-Object { $_.type -eq 'distribution' -and $_.hashes.alg -contains 'SHA-512' }).Count -eq 1) 'SHA-512 of deployable NuGet package (distribution reference)'
Assert (@($stj.properties | Where-Object { $_.name -eq 'bsi:component:filename' -and $_.value -eq 'system.text.json.8.0.0.nupkg' }).Count -eq 1) 'bsi:component:filename'
foreach ($p in 'executable', 'archive', 'structured') { Assert (@($stj.properties | Where-Object { $_.name -eq "bsi:component:$p" }).Count -eq 1) "bsi:component:$p exactly once" }
$zl = $bb.components | Where-Object { $_.name -eq 'zlib' -and $_.version -eq '1.2.11' -and ($_.properties | Where-Object { $_.name -eq 'winsbom:ecosystem' -and $_.value -eq 'vcpkg' }) } | Select-Object -First 1
Assert (@($zl.licenses | Where-Object { $_.license.id -eq 'Zlib' -and $_.license.acknowledgement -eq 'concluded' }).Count -eq 1) 'vcpkg licence from vcpkg.spdx.json (concluded)'
Assert (@($zl.hashes | Where-Object { $_.alg -eq 'SHA-512' }).Count -eq 1) 'vcpkg deployable DLL hashed (SHA-512)'
$own = $bb.components | Where-Object { $_.name -eq 'MachineApp' } | Select-Object -First 1
Assert (@($own.manufacturer.url) -contains 'https://www.example.com') 'own project creator = manufacturer'
Assert (@($bb.compositions | Where-Object { $_.aggregate -eq 'incomplete' }).Count -ge 1) 'compositions mark unresolved components incomplete'
$vrc = Run @('validate', $bsi, '--csv', (Join-Path $out 'bsi-issues.csv'))
Assert ($vrc -eq 2) 'validate reports non-conformance with exit code 2 (fixtures lack NuGet cache / creators)'

# CSAF + gate
Remove-Item (Join-Path $out 'bsi-source.triage.json') -ErrorAction SilentlyContinue
Run @('triage', $bsi, '--id', 'CVE-2022-37434', '--component', 'zlib', '--status', 'not-affected', '--justification', 'code_not_reachable', '--comment', 'inflate of gzip headers not used') | Out-Null
Run @('triage', $bsi, '--id', 'CVE-2021-3711', '--component', 'openssl', '--status', 'affected', '--comment', 'Update OpenSSL to 1.1.1w') | Out-Null
$vexC = Join-Path $out 'vex.csaf.json'; $advC = Join-Path $out 'advisory.csaf.json'; $vexX = Join-Path $out 'bsi.vex.cdx.json'
$grc = Run @('check', $bsi, '--db', $db, '--config', $cfg, '--csaf-vex', $vexC, '--csaf-advisory', $advC, '--vex', $vexX, '--gate')
Assert ($grc -eq 2) 'release gate fails (affected critical + undecided findings)'
$csafDoc = Get-Content $vexC -Raw | ConvertFrom-Json
Assert ($csafDoc.document.category -eq 'csaf_vex') 'CSAF VEX written'
Assert (@($csafDoc.vulnerabilities | Where-Object { $_.cve -eq 'CVE-2022-37434' -and $_.flags.label -contains 'vulnerable_code_not_in_execute_path' }).Count -eq 1) 'not-affected verdict → CSAF flag'

# delivery SBOM, release registry, monitor
$machine = Join-Path $out 'machine-app.cdx.json'
Run @('scan', '--path', (Join-Path $fx 'app'), '--product', 'Example Etch Tool', '--version', '4.2.0', '--config', $cfg, '--no-hotfixes', '--out', $machine, '--quiet') | Out-Null
$delivery = Join-Path $out 'delivery.cdx.json'
Assert ((Run @('assemble', '--product', 'Example Etch Tool', '--version', '4.2.0', '--part', $machine, '--part', $bsi, '--config', $cfg, '--out', $delivery)) -eq 0) 'assemble delivery SBOM'
$reg = Join-Path $out 'registry'; Remove-Item -Recurse -Force $reg -ErrorAction SilentlyContinue
Assert ((Run @('release', 'add', $delivery, '--registry', $reg, '--no-validate')) -eq 0) 'release add'
Assert ((Run @('release', 'add', $delivery, '--registry', $reg, '--no-validate')) -ne 0) 'release add refuses to overwrite a version'
Assert ((Run @('release', 'verify', '--registry', $reg)) -eq 0) 'release verify (integrity)'
Assert ((Run @('monitor', '--registry', $reg, '--db', $db, '--csaf')) -eq 3) 'monitor flags new actively exploited vulnerability (exit 3)'
Assert ((Run @('monitor', '--registry', $reg, '--db', $db)) -eq 0) 'second monitor run: nothing new'

# signing (Windows: self-signed test certificate)
if ($IsWindows -or $env:OS -eq 'Windows_NT') {
    $cert = New-SelfSignedCertificate -Subject 'CN=WinSbom Selftest' -CertStoreLocation Cert:\CurrentUser\My -KeyAlgorithm RSA -KeyLength 2048 -NotAfter (Get-Date).AddDays(2)
    $pfx = Join-Path $out 'selftest.pfx'
    $pw = ConvertTo-SecureString -String 'selftest' -Force -AsPlainText
    Export-PfxCertificate -Cert $cert -FilePath $pfx -Password $pw | Out-Null
    Assert ((Run @('sign', $delivery, '--pfx', $pfx, '--password', 'selftest')) -eq 0) 'sign SBOM'
    Assert ((Run @('verify', $delivery)) -eq 0) 'verify signature'
    Add-Content $delivery ' '
    Assert ((Run @('verify', $delivery)) -eq 2) 'tampered SBOM detected'
    Remove-Item $cert.PSPath
}
Assert ((Run @('viewer', '--out', (Join-Path $out 'WinSbom-Viewer.html'))) -eq 0) 'viewer exported'

Write-Host "`nSELFTEST PASSED"
