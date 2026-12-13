#Requires -Version 5.1
[CmdletBinding()]
param([Parameter(Mandatory)][string]$OutputDirectory)
$ErrorActionPreference='Stop'
$project=Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$installer=Join-Path $project 'installer'
$output=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$build=& (Join-Path $installer 'Build-Setup.ps1') -OutputDirectory $output
$csc=Join-Path ([Environment]::SystemDirectory) '..\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$code=@('Browser.cs','Configuration.cs','Lifecycle.cs','Setup.cs','Wizard.cs')|ForEach-Object {Join-Path $installer $_}
$checks=Join-Path $output 'SetupChecks.exe'
& $csc /nologo /target:exe /platform:x64 /main:SetupChecks /r:System.Windows.Forms.dll /r:System.Drawing.dll /r:System.Web.Extensions.dll /r:System.Management.dll "/out:$checks" @code (Join-Path $build.Payload 'ReleaseVersion.cs') (Join-Path $PSScriptRoot 'SetupChecks.cs')
if($LASTEXITCODE -ne 0){throw 'Cannot compile setup checks.'}
$scratch=Join-Path $output ('fixture-'+[Guid]::NewGuid().ToString('N'))
& $checks $scratch $build.Setup | Tee-Object -FilePath (Join-Path $output 'setup-checks.log')
if($LASTEXITCODE -ne 0){throw 'Setup checks failed.'}
$build
