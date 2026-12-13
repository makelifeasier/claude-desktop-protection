[CmdletBinding()]
param([switch]$CheckOnly,[switch]$Remove,[switch]$Prepare)
. (Join-Path $PSScriptRoot 'Common.ps1')
$receipt=Join-Path $UserRoot 'user-policies.json'
$proto='HKCU:\Software\Classes\claude'
$cmd=$proto+'\shell\open\command'
$handler='"{0}" "%1"' -f $LinkExe
function Get-RegValue([string]$Path,[string]$Key){
    $h=Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if($h -and $Key -in $h.GetValueNames()){return $h.GetValue($Key,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)}
}
function Set-OwnedValue([string]$Path,[string]$Key,$Value,[string]$Kind='String'){
    if(!(Test-Path -LiteralPath $Path)){[void](New-Item -Path $Path -Force)}
    $h=Get-Item -LiteralPath $Path
    $prior=Get-RegValue $Path $Key
    if($null -ne $prior -and $prior -ceq $Value){return}
    $had=$Key -in $h.GetValueNames()
    $type=if($had){$h.GetValueKind($Key).ToString()}else{'String'}
    if($type -notin 'String','ExpandString','DWord'){throw 'UnsupportedPolicyType'}
    $rows=@($manifest.Values|Where-Object {$_.Path -eq $Path -and $_.Key -eq $Key})
    if($rows.Count){
        # Store updates or a previous desktop process may restore the native callback.
        if($rows.Count -ne 1 -or $Path -ne $cmd -or !(Test-PackagedClaudeHandler $prior)){throw 'UserPolicyChanged'}
        $rows[0].Prior=$prior -replace '^"[^"]+"',('"'+(Get-ClaudeExecutable)+'"')
        $rows[0].Had=$true
        $rows[0].Type='String'
    }else{
        if($Path -eq $cmd -and $prior -and !(Test-PackagedClaudeHandler $prior)){throw 'UserPolicyChanged'}
        $manifest.Values+=@([pscustomobject]@{Path=$Path;Key=$Key;Prior=$prior;Had=$had;Type=$type;Value=$Value})
    }
    Write-JsonAtomic $receipt $manifest
    $writable=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($Path.Substring(6),$true)
    try{$writable.SetValue($Key,$Value,[Microsoft.Win32.RegistryValueKind]$Kind)}finally{$writable.Dispose()}
}
try{
    Assert-InstallPath
    if($CheckOnly){
        if((Test-Path -LiteralPath $receipt) -or (Get-RegValue $cmd '') -eq $handler){exit 2}
        exit 0
    }
    if(Test-GuardAdministrator){throw 'OrdinaryUserRequired'}
    if($Prepare){
        Initialize-Guard
        Assert-Dependencies
        $previous=if(Test-Path -LiteralPath $LedgerFile){Read-Json $LedgerFile}
        $includeBrowser=Test-GuardBrowser $previous -Repair
        Assert-AppClosed ([string[]](Get-GuardPaths $includeBrowser $previous.Paths))
        Stop-GuardMonitor
        Start-GuardCageProxyIfNeeded
        $route=Get-CageRoute
        if($Config.RouteName -and $route.selection -cne $Config.RouteName){throw 'RouteSelectionMismatch'}
        exit 0
    }
    $manifest=[pscustomobject]@{OwnerSid=$CurrentSid;Values=@()}
    if(Test-Path -LiteralPath $receipt){$manifest=Read-Json $receipt}
    if($manifest.OwnerSid -ne $CurrentSid){throw 'WrongUser'}
    if($Remove){
        foreach($row in @($manifest.Values)){
            if($row.Path -notin $proto,$cmd){throw 'InvalidPolicyManifest'}
            if((Get-RegValue $row.Path $row.Key) -cne $row.Value){continue}
            $key=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($row.Path.Substring(6),$true)
            try{
                if($row.Had){$key.SetValue($row.Key,$row.Prior,[Microsoft.Win32.RegistryValueKind]$row.Type)}
                else{$key.DeleteValue($row.Key,$false)}
            }finally{$key.Dispose()}
        }
        if((Get-RegValue $cmd '') -eq $handler){throw 'ProtocolStillOwned'}
        if(Test-Path -LiteralPath $receipt){[IO.File]::Delete($receipt)}
        if(Test-Path -LiteralPath (Join-Path $UserRoot 'CageTun\guarded-cage.yaml')){
            Initialize-Guard
            Restore-DefaultCage
        }
        exit 0
    }
    Initialize-Guard
    $null=Get-ManagedLedger
    if(!(Test-Path -LiteralPath $UserRoot)){[void](New-Item -ItemType Directory -Path $UserRoot)}
    Assert-DesktopPolicies
    Set-OwnedValue $proto 'URL Protocol' ''
    Set-OwnedValue $cmd '' $handler
    Assert-DesktopPolicies
    if((Get-RegValue $cmd '') -cne $handler){throw 'ProtocolUnavailable'}
    exit 0
}catch{[Console]::Error.WriteLine($_.Exception.GetBaseException().Message);exit 1}
