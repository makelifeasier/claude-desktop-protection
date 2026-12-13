[CmdletBinding()]
param([switch]$CheckOnly,[switch]$Remove)
. (Join-Path $PSScriptRoot 'Common.ps1')
$lock=$null
try{
    Assert-InstallPath
    if(!(Test-GuardAdministrator)){throw 'AdministratorRequired'}
    Assert-NoLink $LedgerFile
    Import-GuardFilter
    $lock=Get-GuardLock
    $present=[DesktopProtectionFilter]::Present($false)
    $managed=Test-Path -LiteralPath $LedgerFile
    if($CheckOnly -or !$Remove){
        if($present -or $managed){exit 2}
        exit 0
    }
    if(!$managed){if($present){throw 'UntrackedRules'};exit 0}
    $ledger=Read-Json $LedgerFile
    if($ledger.SchemaVersion -ne 1 -or !$ledger.Paths){throw 'InvalidManifest'}
    Assert-AppClosed ([string[]]$ledger.Paths)
    if(Get-NetTCPConnection -State Listen -LocalPort $ledger.Port -ErrorAction SilentlyContinue){throw 'RelayStillRunning'}
    $hadBrowser=$GuardBrowser -in @($ledger.Paths)
    $keepPolicy=$false
    if($hadBrowser){
        Assert-NoLink $BrowserPolicy
        Assert-NoLink $BrowserBackup
        if((Test-Path -LiteralPath $BrowserPolicy) -and $ledger.PolicyHash){
            $keepPolicy=(Get-FileHash -LiteralPath $BrowserPolicy).Hash -ne $ledger.PolicyHash
        }
    }
    Sync-OwnerPolicies $ledger.OwnerSid -Remove
    [DesktopProtectionFilter]::Remove([string[]]$ledger.Paths,$false)
    if([DesktopProtectionFilter]::Present($false)){throw 'RuleRemovalFailed'}
    if($hadBrowser){
        if(Test-Path -LiteralPath $BrowserBackup){
            if(!$keepPolicy -and (Test-Path -LiteralPath (Split-Path -Parent $BrowserPolicy) -PathType Container)){
                [IO.File]::Copy($BrowserBackup,$BrowserPolicy,$true)
                [IO.File]::Delete($BrowserBackup)
            }else{
                # Explicit disable must not overwrite a later user edit or recreate an unowned browser.
                [IO.File]::Move($BrowserBackup,(Join-Path $GuardRoot ('retained-firefox-'+[Guid]::NewGuid().ToString('N')+'.json')))
            }
        }elseif(!$keepPolicy -and $ledger.PolicyHash -and (Test-Path -LiteralPath $BrowserPolicy)){
            [IO.File]::Delete($BrowserPolicy)
        }
    }
    [IO.File]::Delete($LedgerFile)
    exit 0
}catch{[Console]::Error.WriteLine($_.Exception.GetBaseException().Message);exit 1}
finally{if($lock){$lock.ReleaseMutex();$lock.Dispose()}}
