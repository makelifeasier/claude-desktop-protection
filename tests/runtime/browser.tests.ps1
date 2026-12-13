# Offline lifecycle harness. No host package lookup, signing check, network, actual WFP or registry access.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Scratch)

class BrowserRuleFixture {
    static [bool]$Legacy = $false
    static [string[]]$Rules = @()
    static [string[]]$Retired = @()
    static [bool] Present([bool]$old){
        if($old){return [BrowserRuleFixture]::Legacy}
        return [BrowserRuleFixture]::Rules.Length -gt 0
    }
    static [void] Replace([string[]]$paths,[string[]]$old,[string]$node,[int]$port,[string]$proxy,[int]$cage,[string]$starter,[string]$sid){
        if ([IO.Path]::GetFileName($starter) -ne "cage.exe") { throw "Missing configured Cage startup identity" }
        [BrowserRuleFixture]::Rules = $paths
    }
    static [bool] Verify([string[]]$paths,[int]$port,[string]$node,[string]$proxy,[int]$cage,[string]$starter){
        return ($paths -join '|') -eq ([BrowserRuleFixture]::Rules -join '|')
    }
    static [void] Remove([string[]]$paths,[bool]$old){
        if($old){
            [BrowserRuleFixture]::Retired=$paths
            [BrowserRuleFixture]::Legacy=$false
        }else{[BrowserRuleFixture]::Rules=@()}
    }
}

$ErrorActionPreference='Stop'
$src=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\src'))
. (Join-Path $src 'Common.ps1')
$Scratch=[IO.Path]::GetFullPath($Scratch)
if(!(Test-Path -LiteralPath $Scratch -PathType Container)){throw 'Supply a dedicated build folder.'}
$work=Join-Path $Scratch ('browser-fixture-'+[Guid]::NewGuid().ToString('N'))
$GuardRoot=Join-Path $work 'data'
$LocalRoot=Join-Path $work 'user'
$InstallDir=Join-Path $work 'program'
$Old=Join-Path $LocalRoot 'NativeClaudeGuard'
$GuardBrowser=Join-Path $InstallDir 'Browser\firefox.exe'
$BrowserOwner=Join-Path $GuardRoot 'browser.owner'
$BrowserPolicy=Join-Path $InstallDir 'Browser\distribution\policies.json'
$BrowserBackup=Join-Path $GuardRoot 'before-firefox.json'
$LedgerFile=Join-Path $GuardRoot 'protection.json'
$LinkExe=Join-Path $InstallDir 'ClaudeLink.exe'
$RelayPort=18447
$ConfigHash='B'*64
$Config=@{
    OwnerSid='S-1-5-18';NodeExe=(Join-Path $work 'node.exe');CageExe=(Join-Path $work 'cage.exe')
    MihomoExe=(Join-Path $work 'mihomo.exe');CagePort=17896;FirefoxExe=$GuardBrowser;ValidSeconds=60
}
$cases=0
function Check([bool]$value,[string]$label){
    if(!$value){throw "Failed $label"}
    $script:cases++
}
function Reject([scriptblock]$code,[string]$reason){
    $message=''
    try{& $code|Out-Null}catch{$message=$_.Exception.GetBaseException().Message}
    Check ($message -eq $reason) "$reason expected, got $message"
}
function New-FixtureOperation([string]$name){
    $text=[IO.File]::ReadAllText((Join-Path $src $name))
    $text=$text.Replace(". (Join-Path "+[char]36+"PSScriptRoot 'Common.ps1')",'')
    $text=$text.Replace('[DesktopProtectionFilter]','[BrowserRuleFixture]')
    $text=$text.Replace('exit 0','return').Replace('exit 1','throw')
    $text=$text.Replace('[Console]::Error.WriteLine($message)','')
    if($text -match '\[DesktopProtectionFilter\]|Common\.ps1|Start-Process|Set-ItemProperty|Remove-Item'){throw 'Review fixture before running'}
    return [scriptblock]::Create($text)
}
function Assert-InstallPath {}
function Test-GuardAdministrator {return $true}
function Get-GuardLock {}
function Sync-OwnerPolicies([string]$Sid,[switch]$Remove){}
function Initialize-Guard([switch]$Admin){}
function Import-GuardFilter {}
function Assert-ClashCompatible {}
function Assert-AppClosed {}
function Get-NetTCPConnection {}
function Get-ClaudeExecutable {return (Join-Path $work 'Claude.exe')}
function Get-CoworkExecutable {}
function Get-ClaudeProtectedAuxiliaryExecutables {}
function Get-CageRoute {return @{pid=101;selection='first/final';hash='routehash';digest='pinned'}}
$checkAge=1
$live=$true
function Get-RelayStatus {
    $checked=[DateTimeOffset]::UtcNow.AddSeconds(-$checkAge)
    return @{State='Ready';CagePid=101;RouteHash='routehash';CheckedUtc=$checked.ToString('o');ValidUntilUtc=$checked.AddSeconds(60).ToString('o')}
}
function Test-GuardCageAlive {return $live}
function Get-AuthenticodeSignature {return @{Status='Valid';SignerCertificate=@{Subject='Mozilla Corporation'}}}
$enable=New-FixtureOperation 'Enable.ps1'
$disable=New-FixtureOperation 'Disable.ps1'
try{
    foreach($directory in $GuardRoot,$Old,$InstallDir){[void][IO.Directory]::CreateDirectory($directory)}
    foreach($f in $Config.NodeExe,$Config.MihomoExe,$Config.CageExe,$LinkExe,(Join-Path $InstallDir 'relay.cjs')){
        [IO.File]::WriteAllText($f,'fixture')
    }
    [IO.File]::Copy((Join-Path $src 'Firefox-policies.json'),(Join-Path $InstallDir 'Firefox-policies.json'))
    [IO.File]::WriteAllText((Join-Path $Old 'residential-route.txt'),'first/final')
    [IO.File]::WriteAllText((Join-Path $Old 'residential-route.sha256'),'pinned')
    Check (!(Test-GuardBrowser $null)) 'no browser is optional'
    & $enable -Repair | Out-Null
    $desktop=Get-ManagedLedger
    Check ($desktop.BrowserEnabled -eq $false -and !$desktop.PolicyHash) 'desktop only ledger'
    Check ($desktop.Paths.Count -eq 1 -and $desktop.Paths[0] -eq (Get-ClaudeExecutable)) 'single desktop identity supported'
    Check ($GuardBrowser -notin [BrowserRuleFixture]::Rules -and !(Test-Path $BrowserPolicy)) 'desktop only skips browser rules and policy'
    & $disable -Remove
    Check (![BrowserRuleFixture]::Present($false)) 'desktop-only rules removed explicitly'
    function Get-CoworkExecutable {return (Join-Path $work 'cowork-svc.exe')}
    function Get-ClaudeProtectedAuxiliaryExecutables {return @(Join-Path $work 'chrome-native-host.exe')}
    [BrowserRuleFixture]::Legacy=$true
    $unclaimed=Join-Path $work 'previous\chrome-native-host.exe'
    [IO.File]::WriteAllText((Join-Path $Old 'protected-aux-paths.txt'),$unclaimed)
    & $enable -MigrateLegacy | Out-Null
    $migrating=Get-ManagedLedger
    Check ($migrating.LegacyPending -and $migrating.Paths.Count -eq 3) 'Cowork and helper protected during desktop-only migration'
    Check ([BrowserRuleFixture]::Present($true)) 'legacy remains until verification'
    $checkAge=31
    Reject {& $enable -CompleteMigration} 'MigrationNotVerified'
    $checkAge=1
    $live=$false
    Reject {& $enable -CompleteMigration} 'MigrationNotVerified'
    $live=$true
    [IO.File]::WriteAllText($Config.NodeExe,'changed')
    Reject {& $enable -CompleteMigration} 'DependencyChanged'
    [IO.File]::WriteAllText($Config.NodeExe,'fixture')
    Check ([BrowserRuleFixture]::Present($true)) 'stale verification, PID loss and dependency drift never remove previous rules'
    & $enable -CompleteMigration | Out-Null
    Check (!(Get-ManagedLedger).LegacyPending -and [BrowserRuleFixture]::Retired.Count -eq 3) 'desktop migration completes'
    Check (!@([BrowserRuleFixture]::Retired | Where-Object {$_ -like '*firefox.exe'}).Count) 'legacy Firefox rules stay in place'
    Check ($unclaimed -notin [BrowserRuleFixture]::Retired) 'old helper outside the current protection set is retained'
    # Simulate a crash after retiring the old filters but before clearing migration flags.
    $interrupted=Get-ManagedLedger
    $interrupted.LegacyPending=$true
    $interrupted.LegacyRetireStarted=$true
    Write-JsonAtomic $LedgerFile $interrupted
    Reject {& $enable -Repair} 'LegacyMigrationRequired'
    & $enable -MigrateLegacy | Out-Null
    Check ((Get-ManagedLedger).LegacyPending) 'resuming migration cannot skip fresh review'
    & $enable -CompleteMigration | Out-Null
    Check (!(Get-ManagedLedger).LegacyPending) 'interrupted handover can complete after re-verification'
    $helper=Join-Path $work 'chrome-native-host.exe'
    [IO.File]::WriteAllText($helper,'fixture')
    function Get-ClaudeProtectedAuxiliaryExecutables {}
    & $enable -Repair | Out-Null
    Check ($helper -in [BrowserRuleFixture]::Rules) 'loss of discovery does not drop the existing file from protection'
    & $disable -Remove
    [IO.File]::WriteAllText($BrowserBackup,'fixture')
    Reject { & $enable -Repair } 'FirefoxMissing'
    [IO.File]::Delete($BrowserBackup)
    [IO.File]::WriteAllText($BrowserOwner,'untrusted')
    Reject { & $enable -Repair } 'FirefoxMissing'
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $BrowserPolicy))
    [IO.File]::WriteAllText($GuardBrowser,'fixture')
    Reject { & $enable -Repair } 'FirefoxNotVerified'
    [IO.File]::WriteAllText($BrowserOwner,'9282FE68-5E0F-444B-9ABC-EAA559C3894F')
    [IO.File]::WriteAllText($BrowserPolicy,'{}')
    Reject {Test-GuardBrowser $desktop} 'FirefoxRecordInvalid'
    [IO.File]::WriteAllText($BrowserBackup,'other')
    Reject {& $enable -Repair} 'BrowserBackupExists'
    [IO.File]::WriteAllText($BrowserBackup,'{}')
    & $enable -Repair | Out-Null
    Check ([IO.File]::ReadAllText($BrowserBackup) -eq '{}') 'retry after a copied backup keeps original policy'
    $full=Get-ManagedLedger
    Check ($full.BrowserEnabled -and $GuardBrowser -in $full.Paths -and $GuardBrowser -in [BrowserRuleFixture]::Rules) 'owned browser joins WFP plan'
    Check ((Read-Json $BrowserPolicy).policies.Proxy.SSLProxy -eq "127.0.0.1:$RelayPort") 'browser uses actual relay port'
    $full.PSObject.Properties.Remove('BrowserEnabled')
    Check (Test-GuardBrowser $full) 'prior browser-enabled schema still supported'
    [IO.File]::WriteAllText($BrowserPolicy,'{}')
    Reject { Get-ManagedLedger } 'FirefoxPolicyChanged'
    [IO.File]::WriteAllText($BrowserPolicy,'{"keep":"external"}')
    & $disable -Remove
    Check ((Read-Json $BrowserPolicy).keep -eq 'external') 'explicit disable preserves edited browser policy'
    Check (@(Get-ChildItem -LiteralPath $GuardRoot -Filter 'retained-firefox-*.json').Count -eq 1) 'explicit disable retains original policy backup'
    & $enable -Repair | Out-Null
    [IO.File]::Delete($GuardBrowser)
    Reject {Get-ManagedLedger} 'FirefoxMissing'
    Reject {& $enable -Repair} 'FirefoxMissing'
    Check ($GuardBrowser -in [BrowserRuleFixture]::Rules) 'repair never drops missing browser'
    [IO.File]::Delete($BrowserOwner)
    [IO.File]::Delete($BrowserPolicy)
    [IO.File]::Delete($BrowserBackup)
    [IO.Directory]::Delete((Split-Path -Parent $BrowserPolicy))
    [IO.Directory]::Delete((Split-Path -Parent $GuardBrowser))
    Reject {Get-ManagedLedger} 'FirefoxMissing'
    Reject {& $enable -Repair} 'FirefoxMissing'
    Reject {Test-GuardBrowser $full} 'FirefoxMissing'
    Check ($GuardBrowser -in [BrowserRuleFixture]::Rules) 'full manual deletion cannot downgrade active rules'
    "PASS $cases optional-browser checks"
}finally{
    $absolute=[IO.Path]::GetFullPath($work)
    if((Split-Path -Parent $absolute) -ne $Scratch -or (Split-Path -Leaf $absolute) -notmatch '^browser-fixture-[a-f0-9]{32}$'){
        throw 'Unexpected scratch path'
    }
    if([IO.Directory]::Exists($absolute)){[IO.Directory]::Delete($absolute,$true)}
}
