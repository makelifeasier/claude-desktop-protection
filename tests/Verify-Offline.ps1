#Requires -Version 5.1
[CmdletBinding()]
param([Parameter(Mandatory)][string]$OutputDirectory)
$ErrorActionPreference='Stop'
$out=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
if (Test-Path -LiteralPath $out) { throw 'Choose a new output directory.' }
$null=New-Item -ItemType Directory -Path $out
$ps=Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
function Invoke-Check([string]$tool,[string[]]$parameters,[string]$log) {
    & $tool @parameters | Tee-Object -FilePath (Join-Path $out ($log+'.log'))
    if ($LASTEXITCODE -ne 0) { throw "$log failed (exit $LASTEXITCODE)." }
}
Invoke-Check $ps @('-NoProfile','-NonInteractive','-File',"$PSScriptRoot\setup\Test-Setup.ps1",'-OutputDirectory',$out) 'build'
$payload=@(Get-ChildItem -LiteralPath $out -Directory -Filter 'payload-*')
if ($payload.Count -ne 1) { throw 'Expected one payload.' }
$scratch=Join-Path $out 'runtime'
$null=New-Item -ItemType Directory -Path $scratch
foreach ($name in 'ClaudeDesktopProtection.exe','ClaudeWebLinks.exe','Filter.dll') {
    Copy-Item -LiteralPath (Join-Path $payload[0].FullName $name) -Destination $scratch
}
Invoke-Check $ps @('-NoProfile','-NonInteractive','-File',"$PSScriptRoot\runtime\runtime.tests.ps1",'-Scratch',$scratch) 'runtime'
Invoke-Check $ps @('-NoProfile','-NonInteractive','-File',"$PSScriptRoot\runtime\browser.tests.ps1",'-Scratch',$scratch) 'browser'
Invoke-Check $ps @('-NoProfile','-NonInteractive','-File',"$PSScriptRoot\Test-WebLinks.ps1",'-Directory',$scratch) 'links'
Invoke-Check $ps @('-NoProfile','-NonInteractive','-File',"$PSScriptRoot\runtime\panel.tests.ps1") 'panel'
$node=(Get-Command node.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
Invoke-Check $node @('--test',"$PSScriptRoot\runtime\relay.test.cjs") 'relay'
'ALL OFFLINE CHECKS PASSED'
