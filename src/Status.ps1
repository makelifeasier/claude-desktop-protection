# Read-only interface for tray clients. Never starts protected apps, a monitor or a proxy.
[CmdletBinding()]
param()
. (Join-Path $PSScriptRoot 'Common.ps1')
$data=[ordered]@{SchemaVersion=[int]1;Product=$Product;Version=$ProductVersion;State='Unknown';Reason='Unconfirmed'
    Ready=$false;Enabled=$false;Linked=$false;RelayPort=0;ClashCompatible=$false;CheckedUtc=$null;ValidUntilUtc=$null}
try{
    Assert-InstallPath
    if(!(Test-Path -LiteralPath $GuardConfig)){
        if(Test-Path -LiteralPath $LedgerFile){throw 'ConfigurationMissing'}
        $data.State='Disabled';$data.Reason='NotConfigured'
    }else{
        Initialize-Guard -Admin:(Test-GuardAdministrator)
        if($CurrentSid -ne $Config.OwnerSid){throw 'WrongUser'}
        $data.Linked=$Config.Linked
        $data.RelayPort=$RelayPort
        if(!(Test-Path -LiteralPath $LedgerFile)){
            $data.State='Disabled';$data.Reason='Disabled'
        }else{
            $ledger=Get-ManagedLedger
            $data.Enabled=$true
            if($ledger.LegacyPending){throw 'MigrationPending'}
            if(!(Get-NetTCPConnection -State Listen -LocalPort $RelayPort -ErrorAction SilentlyContinue)){
                # Never infer that restrictions survived from a manifest and a closed port.
                Assert-Protections
                $data.State='NotRunning';$data.Reason='RelayStopped'
            }else{
                $peek=Get-RelayStatus
                if($peek.State -ne 'Ready'){
                    Assert-Protections
                    $data.State=[string]$peek.State
                    $data.Reason=[string]$peek.Reason
                }else{
                    $s=Assert-RelayReady
                    $now=[DateTimeOffset]::UtcNow
                    $checked=[DateTimeOffset]::Parse($s.CheckedUtc)
                    $limit=[DateTimeOffset]::Parse($s.ValidUntilUtc)
                    if($checked -gt $now -or ($now-$checked).TotalSeconds -gt 30 -or $limit -le $now){
                        $data.State='Checking';$data.Reason='AwaitingVerification'
                    }else{
                        $data.CheckedUtc=$checked.UtcDateTime.ToString('o')
                        $data.ValidUntilUtc=$limit.UtcDateTime.ToString('o')
                        $data.State='Ready';$data.Reason='Verified';$data.Ready=$true;$data.ClashCompatible=$true
                    }
                }
            }
        }
    }
}catch{
    $reason=$_.Exception.GetBaseException().Message
    if($reason -cin 'ClashMissing','ClashNotReady','ClashIsolated','ClashClaudeConflict','ClashPortConflict','ClashUnavailable','MigrationPending','RelayOwnerUnknown','WrongUser','RulesMissing','RuleReadbackFailed','DesktopPolicyChanged','RepairRequired','ApplicationUpdated','DependencyChanged','ConfigurationMissing','ConfigurationInvalid','ConfigurationChanged','FirefoxMissing','FirefoxNotVerified','FirefoxRecordInvalid','FirefoxPolicyChanged','RouteChanged','RouteNotReady'){
        $data.State='Fault';$data.Reason=$reason
    }
}
if(!$data.Ready){$data.CheckedUtc=[DateTime]::UtcNow.ToString('o')}
[Console]::WriteLine(($data | ConvertTo-Json -Depth 3 -Compress))
