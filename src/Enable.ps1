[CmdletBinding()]
param([switch]$MigrateLegacy,[switch]$CompleteMigration,[switch]$Repair)
. (Join-Path $PSScriptRoot 'Common.ps1')
# No user-selected executables run in the administrator process.
function Get-PreviousTargets([string[]]$Paths) {
    $legacyRoot=Join-Path $LocalRoot 'NativeClaudeGuard'
    $old=@($Paths)+@(Join-Path $legacyRoot 'Browser\firefox.exe')
    foreach($name in 'protected-claude-path.txt','protected-aux-paths.txt'){
        $file=Join-Path $legacyRoot $name
        if(Test-Path -LiteralPath $file -PathType Leaf){
            Assert-NoLink $file
            if((Get-Item -LiteralPath $file).Length -gt 64KB){throw 'LegacyListInvalid'}
            foreach($path in (Get-Content $file -Encoding UTF8)){
                if(!$path){continue}
                Assert-LocalPath $path
                if([IO.Path]::GetFileName($path) -notin ($ClaudeHelperNames+@('Claude.exe','cowork-svc.exe'))){throw 'LegacyListInvalid'}
                $old+=$path
                if($name -eq 'protected-claude-path.txt'){$old+=Join-Path (Split-Path -Parent $path) 'resources\cowork-svc.exe'}
            }
        }
    }
    return @($old|Sort-Object -Unique)
}
function Install-PrivatePolicy {
    $dir=Split-Path -Parent $BrowserPolicy
    Assert-NoLink $BrowserPolicy
    if(!(Test-Path -LiteralPath $dir)){[void](New-Item -ItemType Directory -Path $dir)}
    $template=Read-Json (Join-Path $InstallDir 'Firefox-policies.json')
    $template.policies.Proxy.HTTPProxy="127.0.0.1:$RelayPort"
    $template.policies.Proxy.SSLProxy="127.0.0.1:$RelayPort"
    $template.policies.Handlers.schemes.claude.handlers[0].path=$LinkExe
    Write-JsonAtomic $BrowserPolicy $template
    return (Get-FileHash -LiteralPath $BrowserPolicy).Hash
}
$lock=$null
try{
    Assert-InstallPath
    if(!(Test-GuardAdministrator)){throw 'AdministratorRequired'}
    $lock=Get-GuardLock
    if(Test-Path -LiteralPath (Join-Path $GuardRoot 'setup.busy')){throw 'OperationInProgress'}
    Initialize-Guard -Admin
    Import-GuardFilter
    Assert-Dependencies
    $previous=$null
    if(Test-Path -LiteralPath $LedgerFile){$previous=Read-Json $LedgerFile}
    if($previous -and $previous.OwnerSid -ne $Config.OwnerSid){throw 'OwnerMismatch'}
    $includeBrowser=Test-GuardBrowser $previous -Repair
    if($includeBrowser){
        $sig=Get-AuthenticodeSignature -LiteralPath $GuardBrowser
        if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Mozilla Corporation'){throw 'FirefoxNotVerified'}
    }
    $paths=[string[]](Get-GuardPaths $includeBrowser $previous.Paths)
    Assert-ClashCompatible $paths -OwnershipOnly
    $legacy=[DesktopProtectionFilter]::Present($true)
    $resume=$previous -and $previous.LegacyPending -and $previous.LegacyRetireStarted
    if($CompleteMigration){
        $ledger=Get-ManagedLedger
        if(!$ledger.LegacyPending -or (!$legacy -and !$resume)){throw 'MigrationNotPending'}
        Assert-GuardFiles $ledger
        Assert-ClashCompatible $paths
        $retired=[string[]](Get-PreviousTargets $paths)
        Assert-AppClosed $retired
        if(![DesktopProtectionFilter]::Verify($paths,[uint16]$RelayPort,$Config.NodeExe,$Config.MihomoExe,[uint16]$Config.CagePort,$Config.CageExe)){throw 'RulesMissing'}
        $route=Get-CageRoute
        Assert-GuardRoute $route
        $status=Get-RelayStatus
        try{Assert-RelaySnapshot $status $route}catch{throw 'MigrationNotVerified'}
        if(([DateTimeOffset]::UtcNow-[DateTimeOffset]::Parse($status.CheckedUtc)).TotalSeconds -gt 30 -or
           !(Test-GuardCageAlive $route)){throw 'MigrationNotVerified'}
        # Never retire the old browser or a helper which has not been covered by the new verified rules.
        $desktopOnly=[string[]]@($retired|Where-Object {$_ -in $paths -and [IO.Path]::GetFileName($_) -ine 'firefox.exe'})
        Assert-AppClosed $retired
        if($legacy){
            # If interrupted after the WFP transaction, recovery can repeat all checks without a second removal.
            $ledger|Add-Member -NotePropertyName LegacyRetireStarted -NotePropertyValue $true -Force
            Write-JsonAtomic $LedgerFile $ledger
            [DesktopProtectionFilter]::Remove($desktopOnly,$true)
        }
        if([DesktopProtectionFilter]::Present($true)){throw 'MigrationIncomplete'}
        $ledger.LegacyPending=$false
        $ledger.LegacyRetireStarted=$false
        Write-JsonAtomic $LedgerFile $ledger
        'MigrationCompleted';exit 0
    }
    if(($legacy -or $previous.LegacyPending) -and !$MigrateLegacy){throw 'LegacyMigrationRequired'}
    if($MigrateLegacy -and !$legacy -and !$resume){throw 'LegacyNotFound'}
    if([DesktopProtectionFilter]::Present($false) -and !$previous){throw 'UntrackedRules'}
    $oldPaths=@()
    if($previous){$oldPaths=@($previous.Paths)}
    $allPaths=[string[]](@($paths)+@($oldPaths)|Sort-Object -Unique)
    Assert-AppClosed $allPaths
    if(Get-NetTCPConnection -State Listen -LocalPort $RelayPort -ErrorAction SilentlyContinue){throw 'RelayPortConflict'}
    $route=Get-CageRoute
    if($Config.RouteName -and $route.selection -cne $Config.RouteName){throw 'RouteSelectionMismatch'}
    if($previous -and $previous.Digest -and ($previous.Digest -cne $route.digest -or $previous.Selection -cne $route.selection)){throw 'RouteChanged'}
    if($legacy){
        Assert-AppClosed ([string[]](Get-PreviousTargets $paths))
        $legacyRoot=Join-Path $LocalRoot 'NativeClaudeGuard'
        foreach($pair in @(@('residential-route.txt',$route.selection),@('residential-route.sha256',$route.digest))){
            $path=Join-Path $legacyRoot $pair[0]
            Assert-NoLink $path
            if((Get-Item -LiteralPath $path).Length -gt 512 -or (Get-Content -LiteralPath $path -Raw).Trim() -cne $pair[1]){throw 'LegacyRouteMismatch'}
        }
    }
    $dependencies=@($Config.NodeExe,$Config.CageExe,$Config.MihomoExe,(Join-Path $InstallDir 'relay.cjs'))
    if($includeBrowser){$dependencies+=$GuardBrowser}
    $files=@(foreach($path in $dependencies){
        Assert-NoLink $path
        @{Path=$path;Hash=(Get-FileHash -LiteralPath $path).Hash}
    })
    if($includeBrowser -and !$previous -and (Test-Path -LiteralPath $BrowserPolicy)){
        Assert-NoLink $BrowserBackup
        if(Test-Path -LiteralPath $BrowserBackup){
            # A prior interruption may have copied the original but not yet saved the pending ledger.
            if((Get-FileHash -LiteralPath $BrowserBackup).Hash -ne (Get-FileHash -LiteralPath $BrowserPolicy).Hash){throw 'BrowserBackupExists'}
        }else{[IO.File]::Copy($BrowserPolicy,$BrowserBackup,$false)}
    }
    # Durable pending manifest makes interrupted WFP setup repairable without dropping coverage.
    $ledger=[ordered]@{SchemaVersion=1;OwnerSid=$Config.OwnerSid;Enabled=$false;ConfigHash=$ConfigHash;Paths=$allPaths
        Port=$RelayPort;Files=$files;Selection=$route.selection;Digest=$route.digest;LegacyPending=[bool]($legacy -or $resume)
        LegacyRetireStarted=[bool]$resume
        BrowserEnabled=$includeBrowser;PolicyHash=$null}
    Write-JsonAtomic $LedgerFile $ledger
    [DesktopProtectionFilter]::Replace($paths,[string[]]$oldPaths,$Config.NodeExe,[uint16]$RelayPort,$Config.MihomoExe,[uint16]$Config.CagePort,$Config.CageExe,$Config.OwnerSid)
    if(![DesktopProtectionFilter]::Verify($paths,[uint16]$RelayPort,$Config.NodeExe,$Config.MihomoExe,[uint16]$Config.CagePort,$Config.CageExe)){throw 'RuleReadbackFailed'}
    if($includeBrowser){$ledger.PolicyHash=Install-PrivatePolicy}
    $null=Test-GuardBrowser $ledger
    $actual=Get-CageRoute
    if($actual.pid -ne $route.pid -or $actual.hash -cne $route.hash){throw 'CageChangedDuringEnable'}
    Sync-OwnerPolicies $Config.OwnerSid
    $ledger.Paths=$paths
    $ledger.Enabled=$true
    Write-JsonAtomic $LedgerFile $ledger
    'RulesInstalled'
} catch {
    $message=$_.Exception.GetBaseException().Message
    if($message -cnotmatch '^[a-zA-Z]{2,64}$'){$message='SetupFailed'}
    [Console]::Error.WriteLine($message)
    if($lock){[IO.File]::WriteAllText((Join-Path $GuardRoot 'last-enable.txt'),$message)}
    exit 1
} finally {if($lock){$lock.ReleaseMutex();$lock.Dispose()}}
