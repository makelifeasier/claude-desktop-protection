#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    [ValidatePattern('^\d+\.\d+\.\d+(-rc\.[1-9]\d*)?$')][string]$Version = '1.0.8'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$code = Join-Path $root 'src'
$csc = Join-Path ([Environment]::SystemDirectory) '..\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$csc = (Resolve-Path -LiteralPath $csc).Path
$dest = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
[void][IO.Directory]::CreateDirectory($dest)
$staging = Join-Path $dest ('payload-' + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($staging)
function Invoke-CSharpBuild([string[]]$Arguments) {
    & $csc /nologo /optimize+ /utf8output /platform:x64 /target:winexe /codepage:65001 /r:System.Windows.Forms.dll /r:System.Drawing.dll /r:System.Web.Extensions.dll /r:System.Management.dll /r:System.Security.dll /r:System.Xml.dll /r:System.Core.dll @Arguments
    if ($LASTEXITCODE -ne 0) { throw 'Compiler returned an error.' }
}
# Explicit file names only. Never walk personal folders or include local settings.
$files = @('Common.ps1','Enable.ps1','Repair.ps1','Disable.ps1','Open.ps1','DesktopLifecycle.ps1',
           'Status.ps1','Firefox-policies.json','relay.cjs','UserSetup.ps1','Watch.ps1','Manage-WebLinks.ps1')
foreach ($name in $files) {
    $f = Get-Item -LiteralPath (Join-Path $code $name) -ErrorAction Stop
    if ($f.PSIsContainer -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "Invalid input $name" }
    if ($name.EndsWith('.ps1')) {
        $errors = $null
        [void][Management.Automation.Language.Parser]::ParseFile($f.FullName,[ref]$null,[ref]$errors)
        if ($errors) { throw "$name has parse errors. $($errors[0].Message)" }
    }
    Copy-Item -LiteralPath $f.FullName -Destination $staging
}
$common = Get-Content -LiteralPath (Join-Path $staging 'Common.ps1') -Raw -Encoding UTF8
if ($common -notmatch 'Filter\.dll' -or $common -match 'Filter\.cs\b') {
    throw 'Runtime must load the packaged Filter.dll.'
}
& $csc /nologo /optimize+ /platform:x64 /target:library /codepage:65001 "/out:$(Join-Path $staging 'Filter.dll')" (Join-Path $code 'Filter.cs')
if ($LASTEXITCODE -ne 0) { throw 'Cannot compile the dedicated WFP library.' }
$files += 'Filter.dll'
$panel = 'ClaudeDesktopProtection.exe'
$link = 'ClaudeLink.exe'
$web = 'ClaudeWebLinks.exe'
$iconFolder = Join-Path $dest 'shortcut-icons'
& (Join-Path $PSScriptRoot 'Build-Icons.ps1') -OutputDirectory $iconFolder
foreach ($name in 'ClaudeDesktop.ico','ProtectedFirefox.ico') {
    Copy-Item -LiteralPath (Join-Path $iconFolder $name) -Destination $staging
    $files += $name
}
$icon = Join-Path $staging 'ClaudeDesktop.ico'
$iconArgs = @("/win32icon:$icon")
Invoke-CSharpBuild ($iconArgs + @("/out:$(Join-Path $staging $panel)",(Join-Path $code 'DesktopPanel.cs'),(Join-Path $code 'PanelView.cs')))
Invoke-CSharpBuild ($iconArgs + @("/out:$(Join-Path $staging $link)",(Join-Path $code 'ClaudeLink.cs')))
Invoke-CSharpBuild ($iconArgs + @("/out:$(Join-Path $staging $web)",(Join-Path $code 'WebLinks.cs')))
$files += @($panel,$link,$web)
$assetName = "Claude-Desktop-Protection-v$Version-win-x64-Setup.exe"
$setup = Join-Path $dest $assetName
$resources = @()
$map = foreach($name in $files) {
    $p = Join-Path $staging $name
    $resources += "/resource:$p,Payload.$name"
    "$((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash) $name"
}
$manifest = Join-Path $staging 'files.sha256'
$map | Set-Content -LiteralPath $manifest -Encoding ASCII
$resources += "/resource:$manifest,Hashes"
$v = Join-Path $staging 'ReleaseVersion.cs'
$numeric = $Version.Split('-')[0]
@"
using System.Reflection;
[assembly: AssemblyVersion("$numeric.0")]
[assembly: AssemblyFileVersion("$numeric.0")]
[assembly: AssemblyInformationalVersion("$Version")]
[assembly: AssemblyProduct("Claude Desktop Protection")]
[assembly: AssemblyTitle("Claude Desktop Protection Setup")]
internal static class Release { internal const string Version = "$Version"; }
"@ | Set-Content -LiteralPath $v -Encoding ASCII
$units = @('Setup.cs','Lifecycle.cs','Configuration.cs','Wizard.cs','Browser.cs') | ForEach-Object {Join-Path $PSScriptRoot $_}
$built = Join-Path $staging $assetName
Invoke-CSharpBuild ($resources + $iconArgs + @("/out:$built","/win32manifest:$PSScriptRoot\setup.manifest",$v) + $units)
# Only replace the requested build artifact after successful compilation.
Copy-Item -LiteralPath $built -Destination $setup -Force
$hash = (Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash
"$($hash.ToLowerInvariant())  $assetName" | Set-Content -LiteralPath "$setup.sha256" -Encoding ASCII
[pscustomobject]@{ Setup=$setup; Sha256=$hash; Payload=$staging; Files=$files.Count; Version=$Version }
