[CmdletBinding()]
param()
& (Join-Path $PSScriptRoot 'Enable.ps1') -Repair
if(!$?){exit 1}
