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

# 5. diff
$d = Join-Path $out 'diff.json'
Assert ((Run @('diff', $w, $sbom, '--format', 'json', '--out', $d)) -eq 0) 'diff exits 0'
Write-Host "`nSELFTEST PASSED"
