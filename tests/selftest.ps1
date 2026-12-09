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
Write-Host "`nSELFTEST PASSED"
