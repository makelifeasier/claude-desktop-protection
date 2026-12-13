# Offline regression tests for Windows PowerShell 5.1. Supply a dedicated scratch folder.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Scratch,[switch]$SkipExe)
$ErrorActionPreference='Stop'
$src=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\src'))
$Scratch=[IO.Path]::GetFullPath($Scratch)
if(!(Test-Path -LiteralPath $Scratch -PathType Container)){throw 'Supply a local build folder.'}
$cases=0
function Check([bool]$Condition,[string]$Case){
    if(!$Condition){throw "Failed $Case"}
    $script:cases++
}
function Reject([scriptblock]$Action,[string]$Expected){
    $actual=''
    try{& $Action|Out-Null}catch{$actual=$_.Exception.GetBaseException().Message}
    Check ($actual -ceq $Expected) "$Expected refused ($actual)"
}
Get-ChildItem -LiteralPath $src -Filter '*.ps1' | ForEach-Object {
    $errors=$null
    [void][Management.Automation.Language.Parser]::ParseFile($_.FullName,[ref]$null,[ref]$errors)
    Check (!$errors) "parse $($_.Name)"
}
. (Join-Path $src 'Common.ps1')
function Test-Link([string]$Address,[string]$App='Browser'){
    ConvertFrom-ProtectedLink ([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Address))) $App
}
foreach($link in 'https://claude.ai/','https://docs.anthropic.com:443/docs?q=1&x=2','https://claudeusercontent.com/'){
    Check ((Test-Link $link) -ceq $link) 'browser allowlist'
}
foreach($link in 'https://user@claude.ai/','http://claude.ai/','https://claude.ai:444/','https://xclaude.ai/','https://claude.ai.evil.example/','https://claude.ai/"','https://claude.ai\evil.example','claude://callback/'){
    Reject {Test-Link $link} 'InvalidLink'
}
Check ((Test-Link 'claude://callback/test' 'Desktop') -ceq 'claude://callback/test') 'Claude protocol'
Reject {Test-Link 'https://claude.ai/' 'Desktop'} 'InvalidLink'
$fixture=[ordered]@{
    SchemaVersion=1;OwnerSid='S-1-5-18';RelayPort=18447;CagePort=17896;CheckSeconds=15;ValidSeconds=60
    RecoveryMatches=2;ExpectedCountry='US';ExpectedExitIps=@('203.0.113.20');Strict=$true;Linked=$false
    NodeExe='X:\Programs\node.exe';MihomoExe='X:\Programs\mihomo.exe';CageExe='X:\Programs\cage.exe';FirefoxExe=$GuardBrowser
}
$id=[Guid]::NewGuid().ToString('N')
$target=Join-Path $Scratch ($id+'.json')
$routeFile=Join-Path $Scratch ($id+'.yaml')
try{
    Write-JsonAtomic $target $fixture
    $config=Read-Json $target
    Assert-GuardConfig $config
    $fixture.Linked=$true
    Write-JsonAtomic $target $fixture
    Check ((Read-Json $target).Linked -eq $true) 'atomic update'
    $config.ExpectedExitIps=@()
    Assert-GuardConfig $config
    $config.ExpectedCountry=''
    Reject {Assert-GuardConfig $config} 'ExitRequired'
    $config.ExpectedCountry='US'
    $config.ExpectedExitIps=@('::1')
    Reject {Assert-GuardConfig $config} 'InvalidExit'
    $config=Read-Json $target
    $config.RecoveryMatches=1
    Reject {Assert-GuardConfig $config} 'InvalidIntervals'
    $config=Read-Json $target
    $config.RelayPort=$config.CagePort
    Reject {Assert-GuardConfig $config} 'InvalidPorts'
    $config=Read-Json $target
    $config.FirefoxExe='X:\Programs\firefox.exe'
    Reject {Assert-GuardConfig $config} 'DedicatedFirefoxRequired'
    $config=Read-Json $target
    $config.Linked='false'
    Reject {Assert-GuardConfig $config} 'InvalidConfig'
    $config=Read-Json $target
    $RelayPort=$config.RelayPort
    function Get-NetTCPConnection { [pscustomobject]@{OwningProcess=123;LocalAddress='127.0.0.1'} }
    $started=[DateTime]::UtcNow
    function Get-Process { [pscustomobject]@{Path=$Config.MihomoExe;StartTime=$started} }
    function Get-CimInstance { [pscustomobject]@{ProcessId=123;CommandLine=('-f "{0}"' -f $routeFile);ExecutablePath=$Config.MihomoExe} }
    $yaml=@"
authentication:
    - cage:fixture
mode: rule
skip-auth-prefixes: []
proxies:
    - name: first
      type: hysteria2
    - name: final
      type: http
      dialer-proxy: first
proxy-groups:
    - name: CAGE
      proxies:
        - final
      type: select
rules:
    - IN-USER,cage,CAGE
    - MATCH,REJECT
"@
    [IO.File]::WriteAllText($routeFile,$yaml)
    $route=Get-CageRoute
    Check (Test-GuardCageAlive $route) 'listener owner production check'
    $started=$started.AddSeconds(1)
    Check (!(Test-GuardCageAlive $route)) 'reused process ID refused'
    Check ($route.selection -ceq 'first/final' -and $route.hash.Length -eq 64 -and $route.pid -eq 123) 'Cage selection and hashing'
    $multi=$yaml.Replace('cage:fixture',"cage:fixture"+[char]10+'    - other_user:second').Replace('MATCH,REJECT','IN-USER,other_user,first'+[char]10+'    - MATCH,REJECT')
    [IO.File]::WriteAllText($routeFile,$multi)
    $more=Get-CageRoute
    Check ($more.auth -ceq 'cage:fixture' -and $more.digest -ceq $route.digest -and $more.selection -ceq $route.selection) 'additional accounts preserve Cage identity and both hops'
    foreach($bad in @(
        $multi.Replace('other_user:second','cage:second')
        $multi.Replace('other_user:second','CAGE:second')
        $multi.Replace('other_user,first','cage,first')
        $multi.Replace('other_user,first','other_user,DIRECT')
        $multi.Replace('other_user,first','other_user,unknown')
        $multi.Replace('other_user,first','other_user,CAGE')
        $multi.Replace('other_user,first','unbound,first')
        $multi.Replace('MATCH,REJECT','MATCH,DIRECT')
    )){
        [IO.File]::WriteAllText($routeFile,$bad)
        Reject {Get-CageRoute} 'Cage does not have the expected residential-only rule structure.'
    }
    [IO.File]::WriteAllText($routeFile,$yaml.Replace('IN-USER,cage,CAGE','MATCH,DIRECT'))
    Reject {Get-CageRoute} 'Cage does not have the expected residential-only rule structure.'
    [IO.File]::WriteAllText($routeFile,$yaml.Replace('MATCH,REJECT',("MATCH,DIRECT"+[char]10+'    - MATCH,REJECT')))
    Reject {Get-CageRoute} 'Cage does not have the expected residential-only rule structure.'
    [IO.File]::WriteAllText($routeFile,("mode: global"+[char]10+$yaml))
    Reject {Get-CageRoute} 'UnexpectedCageConfig'
    [IO.File]::WriteAllText($routeFile,$yaml.Replace('type: hysteria2','type: direct'))
    Reject {Get-CageRoute} 'The Cage relay is not the expected Hysteria2 hop.'
    $firefox=Read-Json (Join-Path $src 'Firefox-policies.json')
    Check ($firefox.policies.Proxy.Locked -and $firefox.policies.Proxy.HTTPProxy -eq '127.0.0.1:@RELAY_PORT@' -and !$firefox.policies.Preferences.'media.peerconnection.enabled'.Value) 'locked browser'
    if(!$SkipExe){
        # Only the read-only query is allowed. The build folder is deliberately outside Program Files.
        $program=Join-Path $Scratch 'ClaudeDesktopProtection.exe'
        Check ((Split-Path -Parent $program) -ine $InstallDir) 'outside install root'
        $result=@(& $program --integration-status | ForEach-Object {$_})
        Check ($result.Count -eq 1) 'one line on stdout'
        $fallback=$result[0]|ConvertFrom-Json
        Check ($fallback.CheckedUtc -match 'Z$' -and !$fallback.Ready -and $fallback.State -eq 'Unknown' -and $fallback.SchemaVersion -eq 1) 'read-only status fallback'
    }
}finally{
    foreach($file in $target,$routeFile){if([IO.File]::Exists($file)){[IO.File]::Delete($file)}}
}

# Exercise the real status and interlock logic with fixtures for all host interactions.
$source=[IO.File]::ReadAllText((Join-Path $src 'Status.ps1'))
$source=$source.Replace(". (Join-Path "+[char]36+"PSScriptRoot 'Common.ps1')",'').Replace('[Console]::WriteLine','Write-Output ')
$status=[scriptblock]::Create($source)
$paths=@('X:\Desktop\Claude.exe',$GuardBrowser)
$clash=[pscustomobject]@{PolicyEnabled=$true;LegacySpecializedPolicy=$false;StrictExit=$true;StrictState='Ready';Identities=@();Proxy=@{Port=7200}}
$interlock=[pscustomobject]@{Mode='global';Held=$false;ProtectionReady=$true;LegacySpecializedPolicy=$false}
$exists=$false
function Test-Path {return $exists}
function Get-ClashResponse([string]$Command){
    if($Command -eq '--status'){return @{Status=$clash;Ok=$true}}
    if($Command -eq '--mode-interlock-status'){return $interlock}
    throw 'UnexpectedCommand'
}
$Config.Linked=$false
Assert-ClashCompatible $paths
$Config.Linked=$true
Reject {Assert-ClashCompatible $paths} 'ClashMissing'
$exists=$true
Assert-ClashCompatible $paths
$clash.StrictState='Isolated'
Reject {Assert-ClashCompatible $paths} 'ClashIsolated'
$clash.StrictState='Ready'
$interlock.Held=$true
Reject {Assert-ClashCompatible $paths} 'ClashNotReady'
$interlock.Held=$false
$interlock.Mode='off'
Reject {Assert-ClashCompatible $paths} 'ClashNotReady'
$interlock.Mode='rule'
$clash.StrictExit=$null
Reject {Assert-ClashCompatible $paths} 'ClashUnavailable'
$Config.Linked=$false
Assert-ClashCompatible $paths
$clash.Identities=@(@{PackageFamily=$GuardFamily})
Reject {Assert-ClashCompatible $paths} 'ClashClaudeConflict'
$clash.Identities=@()
$Config.Linked=$true
$clash.StrictExit=$true
$interlock.ProtectionReady='true'
Reject {Assert-ClashCompatible $paths} 'ClashNotReady'
$interlock.ProtectionReady=$true
Assert-ClashCompatible $paths
$interlock.LegacySpecializedPolicy=$true
Reject {Assert-ClashCompatible $paths} 'ClashClaudeConflict'
$interlock.LegacySpecializedPolicy=$false
$Config.Linked=$false
$clash.Identities=@(@{PackageFamily=$GuardFamily})
Reject {Assert-ClashCompatible $paths} 'ClashClaudeConflict'
$clash.Identities=@(@{Path=$GuardBrowser})
Reject {Assert-ClashCompatible $paths} 'ClashClaudeConflict'
$clash.Identities=@()
$clash.Proxy.Port=$config.CagePort
Reject {Assert-ClashCompatible $paths} 'ClashPortConflict'

function Assert-InstallPath {}
$official='"{0}\WindowsApps\Claude_18.35363.2.0_x64__pzs8sxrjxfjjc\app\Claude.exe" "%1"' -f [Environment]::GetFolderPath('ProgramFiles')
if(!(Test-PackagedClaudeHandler $official) -or !(Test-PackagedClaudeHandler ($official.Replace(' "%1"',' -- "%1"')))){throw 'native protocol not detected'}
foreach($wrong in ($official+' --custom'),$official.Replace('pzs8sxrjxfjjc','unknown'),$official.Replace('Claude.exe','other.exe')){
    if(Test-PackagedClaudeHandler $wrong){throw 'unrelated protocol treated as native'}
}
function Test-GuardAdministrator {return $false}
function Initialize-Guard([switch]$Admin){}
function Get-ManagedLedger {return @{LegacyPending=$false}}
function Get-RelayStatus {return $fake}
function Assert-RelayReady {return $fake}
$fault=''
function Assert-Protections {if($fault){throw $fault}}
$configAbsent=$false
function Test-Path([string]$LiteralPath) {
    if($configAbsent -and $LiteralPath -eq $GuardConfig){return $false}
    return $exists
}
$listening=$false
function Get-NetTCPConnection {return $listening}
function Read-Snapshot {
    $line=@(& $status)
    Check ($line.Count -eq 1 -and $line[0] -notmatch '[\r\n]') 'one line status'
    $result=$line[0]|ConvertFrom-Json
    Check ($result.SchemaVersion -eq 1 -and $result.CheckedUtc -match 'Z$' -and $result.Product -eq 'ClaudeDesktopProtection') 'version and UTC'
    return $result
}
$exists=$false
Check ((Read-Snapshot).State -eq 'Disabled') 'status disabled'
$exists=$true
$CurrentSid=$config.OwnerSid
$configAbsent=$true
Check ((Read-Snapshot).Reason -eq 'ConfigurationMissing') 'missing configuration with an active ledger'
$configAbsent=$false
Check ((Read-Snapshot).State -eq 'NotRunning') 'stopped only after protection checks'
foreach($fault in 'RulesMissing','RuleReadbackFailed','ClashMissing','ClashIsolated','ApplicationUpdated','DesktopPolicyChanged'){
    $snapshot=Read-Snapshot
    Check ($snapshot.State -eq 'Fault' -and $snapshot.Reason -eq $fault -and !$snapshot.Ready) "stopped relay reports $fault"
}
$fault=''
$listening=$true
$fake=@{State='Isolated';Reason='ExitMismatch'}
Check ((Read-Snapshot).State -eq 'Isolated') 'status mismatch'
$fake=@{State='Ready';Reason='Verified';CheckedUtc=[DateTime]::UtcNow.AddSeconds(-31).ToString('o');ValidUntilUtc=[DateTime]::UtcNow.AddSeconds(29).ToString('o')}
$stale=Read-Snapshot
Check ($stale.State -eq 'Checking' -and !$stale.Ready -and !$stale.ValidUntilUtc) 'status stale'
$fake.CheckedUtc=[DateTime]::UtcNow.AddSeconds(-2).ToString('o')
$fresh=Read-Snapshot
Check ($fresh.State -eq 'Ready' -and $fresh.Ready -and $fresh.Enabled -and $fresh.ClashCompatible -and $fresh.CheckedUtc -eq $fake.CheckedUtc -and $fresh.ValidUntilUtc -match 'Z$') 'fresh ready'
$fake.CheckedUtc=[DateTime]::UtcNow.AddSeconds(10).ToString('o')
Check (!(Read-Snapshot).Ready) 'future rejected'

# Exercise only the pre-configuration stop branch with a fake session monitor.
$launch=[IO.File]::ReadAllText((Join-Path $src 'Open.ps1'))
$launch=$launch.Replace(". (Join-Path "+[char]36+"PSScriptRoot 'Common.ps1')",'').Replace('exit 0','return').Replace('exit 1','throw')
function Initialize-Guard {throw 'Stop must not load a corrupt configuration'}
function Stop-GuardMonitor {$script:stopped=$true}
$stopped=$false
& ([scriptblock]::Create($launch)) -App Stop
Check $stopped 'session stop with missing config'

# Real heartbeat/review decision logic, with every host-facing dependency mocked.
$monitorRoute=@{pid=5;startTicks=21;hash='ok'}
$observed=$monitorRoute.Clone()
$script:checkedFull=$false
$script:checkedRoute=$false
$script:stillAlive=$true
function Assert-Protections([switch]$Fast){
    $script:checkedFull=!$Fast
    if($fault){throw $fault}
}
function Get-CageRoute {return $observed}
function Assert-GuardRoute { $script:checkedRoute=$true }
function Test-GuardCageAlive {return $script:stillAlive}
Check ((Get-GuardMonitorReply $monitorRoute '' -Fast) -eq 'checked' -and !$checkedFull -and !$checkedRoute) 'normal heartbeat'
Check ((Get-GuardMonitorReply $monitorRoute 'review:11' -Fast) -ceq 'reviewed:11' -and $checkedFull -and $checkedRoute) 'review forces both full and route checks'
$observed.startTicks=22
Reject {Get-GuardMonitorReply $monitorRoute 'review:12'} 'RouteChanged'
$observed.startTicks=21
$stillAlive=$false
Reject {Get-GuardMonitorReply $monitorRoute 'review:13'} 'CageUnavailable'
$stillAlive=$true
Reject {Get-GuardMonitorReply $monitorRoute 'review:4x'} 'RelayResponseInvalid'
foreach($fault in 'RulesMissing','ClashUnavailable','ClashIsolated','ApplicationUpdated'){
    Reject {Get-GuardMonitorReply $monitorRoute 'review:14' -Fast} $fault
}

# Drive the real supervisor with a deterministic clock and no child processes.
$Config.Linked=$true
$clock=New-Object PSObject
$clock | Add-Member ScriptMethod WaitOne {
    param($ms)
    $script:waits+=@($ms)
    if($waits.Count -gt 10){throw 'UnexpectedRetry'}
    return ($stopAt -eq $waits.Count)
}
function Invoke-GuardRelay($Route,$StopEvent){
    $script:runs++
    if($runs -eq 1){throw $lost}
    if(!$checkedFull -or !$checkedRoute){throw 'MissingFullReview'}
}
function Assert-ClashCompatible {
    $script:polls++
    if($polls -le $misses){throw 'ClashNotReady'}
}
function Test-Recovery([string]$lost,[int]$misses=0,[int]$stopAt=0,[string]$fault=''){
    $script:waits=@()
    $script:runs=$script:polls=0
    $script:checkedFull=$script:checkedRoute=$false
    Invoke-GuardMonitorLoop $monitorRoute $clock
}
foreach($reason in 'ClashNotReady','ClashIsolated','ClashUnavailable'){
    Test-Recovery $reason 3
    Check ($runs -eq 2 -and $polls -eq 4 -and ($waits -join ',') -eq '0,2000,4000,8000,8000,0') "recover after $reason with bounded backoff"
}
Test-Recovery ClashNotReady 1 2
Check ($runs -eq 1 -and !$polls) 'stop during wait cancels recovery'
Test-Recovery ClashNotReady 0 3
Check ($runs -eq 1 -and $checkedFull) 'stop during review wins'
foreach($reason in 'ClashMissing','ClashClaudeConflict','ClashPortConflict','RulesMissing','RelayResponseInvalid'){
    Reject {Test-Recovery $reason} $reason
}
foreach($reason in 'ConfigurationChanged','Disabled','DependencyChanged','RulesMissing'){
    Reject {Test-Recovery ClashNotReady -fault $reason} $reason
}
$observed.startTicks=22
Reject {Test-Recovery ClashNotReady} 'RouteChanged'
$observed.startTicks=21
$stillAlive=$false
Reject {Test-Recovery ClashNotReady} 'CageUnavailable'
$stillAlive=$true
$Config.Linked=$false
Reject {Test-Recovery ClashNotReady} 'ClashNotReady'
"PASS $cases runtime checks"
