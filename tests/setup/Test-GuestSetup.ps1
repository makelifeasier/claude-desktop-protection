#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
    Explicit disposable guest lifecycle test. No service activation or proxy setup is performed.
    Caller must restore its own VM checkpoint after the run. A failed assertion preserves evidence.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][switch]$GuestConfirmed,
    [Parameter(Mandatory)][string]$ExpectedComputerName,
    [Parameter(Mandatory)][string]$SnapshotName,
    [Parameter(Mandatory)][string]$Setup,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$SetupSha256,
    [Parameter(Mandatory)][string]$Report,
    [string]$NewerSetup,[string]$NewerSha256,
    [string]$FirefoxMsi,[string]$FirefoxSha256
)
$ErrorActionPreference='Stop'
function Assert-Lab([bool]$Condition,[string]$Label) { if(!$Condition){throw $Label} }
function Get-LabFile([string]$Path,[string]$Expected,[string]$Suffix){
    $f=Get-Item -LiteralPath $Path
    Assert-Lab ($f.Extension -ieq $Suffix -and !($f.Attributes -band [IO.FileAttributes]::ReparsePoint)) 'Unexpected input'
    Assert-Lab ($f.FullName -match '^[a-zA-Z]:\\' -and (Get-FileHash -LiteralPath $f.FullName).Hash -ieq $Expected) 'Input hash mismatch'
    return $f.FullName
}
Assert-Lab ($GuestConfirmed -and $ExpectedComputerName -ieq $env:COMPUTERNAME -and $SnapshotName.Trim().Length -gt 0) 'Guest not confirmed'
Assert-Lab ([Environment]::Is64BitProcess -and (Get-CimInstance Win32_ComputerSystem).Manufacturer -match 'VMware') 'Requires isolated VMware x64 guest'
Assert-Lab (!@(Get-NetRoute -ErrorAction Stop | Where-Object DestinationPrefix -in '0.0.0.0/0','::/0').Count) 'Disconnect all public routes first'
$dir=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'ClaudeDesktopProtection'
$data=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'ClaudeDesktopProtection'
$key='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ClaudeDesktopProtection'
$link=Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Claude Desktop Protection.lnk'
foreach($path in @($dir,$data,$key,$link,$Report)){Assert-Lab (!(Test-Path -LiteralPath $path)) "Expected absent lab path $path"}
$setupPath=Get-LabFile $Setup $SetupSha256 '.exe'
if($NewerSetup){$upgrade=Get-LabFile $NewerSetup $NewerSha256 '.exe'}
if($FirefoxMsi){$msi=Get-LabFile $FirefoxMsi $FirefoxSha256 '.msi'}
$log=New-Object System.Collections.Generic.List[object]
function Record-Step([string]$Name,[int]$Code) {
    $log.Add([pscustomobject]@{Name=$Name;Code=$Code;Utc=[DateTime]::UtcNow.ToString('o')})
    [pscustomobject]@{Snapshot=$SnapshotName;Source=$SetupSha256;Steps=$log.ToArray()}|ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $Report -Encoding UTF8
}
function Invoke-LabAction([string]$Exe,[string]$Operation,[string]$Label,[int]$Expected=0) {
    $child=Start-Process -FilePath $Exe -ArgumentList "$Operation --quiet" -Wait -PassThru -WindowStyle Hidden
    Record-Step $Label $child.ExitCode
    Assert-Lab ($child.ExitCode -eq $Expected) "$Label returned $($child.ExitCode), expected $Expected"
}
function Assert-Owner([string]$Hash) {
    $receipt=(Get-ItemProperty -LiteralPath $key).ProtectedReceipt | ConvertFrom-Json
    Assert-Lab ($receipt.Product -eq '9282FE68-5E0F-444B-9ABC-EAA559C3894F' -and $receipt.Files.'Setup.exe' -ieq $Hash) 'Wrong package receipt'
    foreach($entry in $receipt.Files.PSObject.Properties){
        $file=Join-Path $dir $entry.Name
        Assert-Lab ((Get-FileHash -LiteralPath $file).Hash -eq $entry.Value) "Modified component $($entry.Name)"
    }
    Assert-Lab ((Test-Path -LiteralPath $link) -and !(Test-Path -LiteralPath (Join-Path $data 'config.json'))) 'Missing shortcut or implicit configuration'
}
function Get-StageNames {
    $programFiles=[Environment]::GetFolderPath('ProgramFiles')
    return (@(Get-ChildItem -LiteralPath $programFiles -Directory -Filter '.cdp-*' -Force | Sort-Object Name | ForEach-Object { $_.Name }) -join '|')
}
$stages=Get-StageNames
function Assert-NoResidue {
    Assert-Lab ((Get-StageNames) -ceq $stages) 'Unexpected staging directories'
    Assert-Lab (!(Test-Path -LiteralPath (Join-Path $data 'setup.busy'))) 'Unexpected maintenance marker'
}
function Assert-FilterReleased {
    # This read loads Filter.dll. Run it out of process so this maintenance
    # session cannot keep a mapped image of the file it is about to replace.
    $ps=Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
    & $ps -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File (Join-Path $dir 'Disable.ps1') -CheckOnly
    Assert-Lab ($LASTEXITCODE -eq 0) 'Filter check failed'
    $dll=Join-Path $dir 'Filter.dll'
    $probe=[IO.File]::Open($dll,'Open','ReadWrite','Read, Delete')
    $probe.Dispose()
    Record-Step 'filter-query-released' 0
}
function Test-LoadedImage {
    $name='Local\CDP-Guest-'+[guid]::NewGuid().ToString('N')
    $ready=[Threading.EventWaitHandle]::new($false,[Threading.EventResetMode]::ManualReset,$name+'-ready')
    $release=[Threading.EventWaitHandle]::new($false,[Threading.EventResetMode]::ManualReset,$name+'-release')
    $code=@'
$ErrorActionPreference='Stop'
$ready=[Threading.EventWaitHandle]::OpenExisting('@HANDLE@-ready')
$release=[Threading.EventWaitHandle]::OpenExisting('@HANDLE@-release')
$dll=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'ClaudeDesktopProtection\Filter.dll'
$loaded=[Reflection.Assembly]::LoadFrom($dll)
if($loaded.Location -ine $dll){exit 21}
[void]$ready.Set()
if(!$release.WaitOne(240000)){exit 22}
[GC]::KeepAlive($loaded)
'@
    $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code.Replace('@HANDLE@',$name)))
    $ps=Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
    $loader=$null
    try {
        $loader=Start-Process -FilePath $ps -ArgumentList "-NoProfile -NonInteractive -EncodedCommand $encoded" -WindowStyle Hidden -PassThru
        Assert-Lab ($ready.WaitOne(30000) -and !$loader.HasExited) 'Filter assembly not mapped'
        Invoke-LabAction $setupPath '--uninstall' 'reject-uninstall-during-LoadFrom' 32
        Assert-Owner $SetupSha256
        Assert-NoResidue
        if($NewerSetup) {
            Invoke-LabAction $upgrade '--upgrade' 'reject-upgrade-during-LoadFrom' 32
            Assert-Owner $SetupSha256
            Assert-NoResidue
        }
        Invoke-LabAction $setupPath '--check' 'integrity-while-mapped'
        Assert-Lab (!$loader.HasExited) 'Maintenance terminated the loading process'
    } finally {
        [void]$release.Set()
        $release.Dispose()
        $ready.Dispose()
        if($loader){Assert-Lab ($loader.WaitForExit(15000) -and $loader.ExitCode -eq 0) 'Loader did not exit cleanly'}
    }
}
Invoke-LabAction $setupPath '--install' 'install'
Assert-Owner $SetupSha256
Invoke-LabAction $setupPath '--check' 'integrity'
$marker=Join-Path $data 'browser.owner'
$browser=Join-Path $dir 'Browser\firefox.exe'
Assert-Lab (!(Test-Path -LiteralPath $marker) -and !(Test-Path -LiteralPath $browser)) 'Unexpected mandatory browser'
Invoke-LabAction $setupPath '--remove-firefox' 'reject-absent-browser-removal' 1
Assert-Owner $SetupSha256
Invoke-LabAction $setupPath '--install' 'prevent-implicit-overwrite' 1
Test-LoadedImage
Invoke-LabAction $setupPath '--repair' 'repair'
Assert-Owner $SetupSha256
if($NewerSetup){
    Assert-FilterReleased
    Invoke-LabAction $upgrade '--upgrade' 'upgrade'
    Assert-Owner $NewerSha256
    Invoke-LabAction $setupPath '--upgrade' 'refuse-downgrade' 1
    Invoke-LabAction $setupPath '--rollback' 'rollback'
    Assert-Owner $SetupSha256
}
if($FirefoxMsi){
    Invoke-LabAction $setupPath ('--firefox-msi "'+$msi+'"') 'firefox'
    Assert-Lab (Test-Path -LiteralPath $marker) 'Missing browser owner receipt'
    Assert-Owner $SetupSha256
    $policy=Get-Content -LiteralPath (Join-Path $dir 'Browser\distribution\policies.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert-Lab ((Get-AuthenticodeSignature -LiteralPath $browser).Status -eq 'Valid' -and $policy.policies.Proxy.Locked -and $policy.policies.Proxy.HTTPProxy -eq '127.0.0.1:18447') 'Firefox not configured'
    Invoke-LabAction $setupPath '--remove-firefox' 'remove-firefox'
    Assert-Lab (!(Test-Path -LiteralPath $browser) -and !(Test-Path -LiteralPath $marker)) 'Firefox remains'
    Invoke-LabAction $setupPath '--check' 'desktop-still-installed'
    Assert-Owner $SetupSha256
}
Assert-FilterReleased
Invoke-LabAction $setupPath '--uninstall' 'uninstall'
foreach($path in @($dir,$key,$link)){Assert-Lab (!(Test-Path -LiteralPath $path)) "Unexpected residue $path"}
Assert-Lab (Test-Path -LiteralPath (Join-Path $data 'product.id')) 'Missing retained data ownership record'
Assert-NoResidue
Invoke-LabAction $setupPath '--install' 'reinstall-after-uninstall'
Assert-Owner $SetupSha256
Invoke-LabAction $setupPath '--check' 'reinstalled-integrity'
if($FirefoxMsi){
    Invoke-LabAction $setupPath ('--firefox-msi "'+$msi+'"') 'firefox-before-combined-uninstall'
    Assert-Lab ((Test-Path -LiteralPath $marker) -and (Test-Path -LiteralPath $browser)) 'Missing optional Firefox'
    Assert-FilterReleased
}
Invoke-LabAction $setupPath '--uninstall' 'uninstall-again'
Assert-Lab (!(Test-Path -LiteralPath $marker)) 'Browser receipt left behind'
foreach($path in @($dir,$key,$link)){Assert-Lab (!(Test-Path -LiteralPath $path)) "Unexpected residue $path"}
Assert-NoResidue
Record-Step 'verified' 0
'GUEST LIFECYCLE VERIFIED'
