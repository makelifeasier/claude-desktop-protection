[CmdletBinding()]
param([ValidateSet('Desktop','Browser','Relay','Stop','Integration','MaintenanceCheck')][string]$App='Desktop',
    [switch]$ReadLink,[switch]$ReportDesktopReady,[switch]$MigrationProbe,[switch]$StartOnly)
. (Join-Path $PSScriptRoot 'Common.ps1')
$lock=$null
try{
    if($StartOnly -and ($App -ne 'Relay' -or $MigrationProbe)){throw 'InvalidRelayRequest'}
    if($App -eq 'Stop'){Stop-GuardMonitor;exit 0}
    Initialize-Guard
    $lock=Get-GuardLock
    $ledger=Get-ManagedLedger
    if($App -eq 'Browser' -and $GuardBrowser -notin $ledger.Paths){throw 'FirefoxNotInstalled'}
    if($ledger.LegacyPending -and !($MigrationProbe -and $App -eq 'Relay')){throw 'MigrationPending'}
    if($App -eq 'MaintenanceCheck'){
        # Read-only. The elevated removal path rechecks process state under its own guard lock.
        Assert-AppClosed ([string[]]$ledger.Paths)
        exit 0
    }
    $link=$null
    if($ReadLink){
        $link=ConvertFrom-ProtectedLink ([Console]::ReadLine()) $App
    }
    if($StartOnly){
        Assert-Protections -Fast
        Start-GuardMonitor -StartOnly
        'RELAY_CHECKING';exit 0
    }
    if($App -eq 'Integration'){
        $state=Assert-RelayReady
        if(([DateTimeOffset]::UtcNow-[DateTimeOffset]::Parse($state.CheckedUtc)).TotalSeconds -gt 30){throw 'VerificationExpired'}
        $App='Desktop'
    }else{
        # Application launches validate immediately before Process.Start.
        # The monitor itself independently validates any newly started listener.
        $state=Start-GuardMonitor -DeferReadinessValidation:($App -ne 'Relay')
    }
    if($App -eq 'Relay'){Write-Output 'RELAY_READY';exit 0}
    if($App -eq 'Browser'){
        if(Get-Process -Name firefox -ErrorAction SilentlyContinue | Where-Object {$_.Path -eq $GuardBrowser}){throw 'CloseDedicatedFirefox'}
        $profile=Join-Path $UserRoot 'FirefoxProfile'
        Assert-NoLink $profile
        if(!(Test-Path -LiteralPath $profile)){[void](New-Item -ItemType Directory -Path $profile)}
        $null=Assert-RelayReady -WaitForRecheck
        $url=if($link){$link}else{'https://claude.ai/'}
        $browser=Start-Process -FilePath $GuardBrowser -ArgumentList ('-no-remote -profile "{0}" -new-window "{1}"' -f $profile,$url) -PassThru
        if($browser.WaitForExit(300)){
            # Firefox can hand off to a new process and exit immediately.
            $session=[Diagnostics.Process]::GetCurrentProcess().SessionId
            $pattern='(?:^|\s)-profile\s+"?'+[regex]::Escape($profile)+'"?(?:\s|$)'
            $running=@(Get-CimInstance Win32_Process -Filter "Name='firefox.exe'" | Where-Object {
                $_.ExecutablePath -eq $GuardBrowser -and $_.SessionId -eq $session -and
                $_.CommandLine -match $pattern -and $_.CommandLine -notmatch '(?:^|\s)-contentproc(?:\s|$)'
            })
            if($running.Count -ne 1){throw 'BrowserExited'}
            $null=Assert-RelayReady
        }
        'BROWSER_READY';exit 0
    }
    $claude=Get-ClaudeExecutable
    $open=@(Get-CimInstance Win32_Process -Filter "Name='Claude.exe'"|Where-Object {
        !$_.ExecutablePath -or $_.ExecutablePath -ieq $claude -or $_.ExecutablePath -match '\\WindowsApps\\Claude_[^\\]+\\app\\Claude\.exe$'
    })
    if($open.Count){
        if(!$link -or @($open|Where-Object {!$_.ExecutablePath -or $_.ExecutablePath -ine $claude}).Count){throw 'CloseClaudeFirst'}
        $primary=@($open|Where-Object {$_.CommandLine -and $_.CommandLine -notmatch '(?:^|\s)--type='})
        if(!$primary.Count -or @($primary|Where-Object {$_.CommandLine -notmatch ('(?:^|\s)'+[regex]::Escape("--proxy-server=$RelayUrl")+'(?:\s|$)')}).Count){throw 'UnprotectedInstance'}
    }
    $flags=@("--proxy-server=$RelayUrl",'--disable-quic','--force-webrtc-ip-handling-policy=disable_non_proxied_udp')
    if($link){$flags+=('"{0}"' -f $link)}
    $options=[Diagnostics.ProcessStartInfo]::new($claude,($flags -join ' '))
    $options.WorkingDirectory=Split-Path -Parent $claude
    $options.UseShellExecute=$false
    foreach($variable in 'HTTP_PROXY','HTTPS_PROXY','ALL_PROXY'){$options.EnvironmentVariables[$variable]=$RelayUrl}
    $options.EnvironmentVariables['NO_PROXY']='localhost,127.0.0.1,::1'
    $fresh=Assert-RelayReady -WaitForRecheck
    if([DateTimeOffset]::UtcNow -gt [DateTimeOffset]::Parse($fresh.CheckedUtc).AddSeconds(30)){throw 'VerificationExpired'}
    if($claude -ine (Get-ClaudeExecutable)){throw 'ApplicationUpdated'}
    $desktop=[Diagnostics.Process]::Start($options)
    # A deep link may be handed off. Keep the longer wait for callers that require confirmation.
    $startupWait=if($link -or $ReportDesktopReady){3000}else{350}
    if($desktop.WaitForExit($startupWait) -and (!$link -or !$open.Count -or $desktop.ExitCode -ne 0)){throw 'DesktopExited'}
    if($ReportDesktopReady){'CLAUDE_DESKTOP_READY'}
}catch{
    $why=$_.Exception.GetBaseException().Message
    if($why -cnotmatch '^[A-Za-z]{2,64}$'){$why='GuardCheckFailed'}
    [Console]::Error.WriteLine($why)
    exit 1
}finally{if($lock){$lock.ReleaseMutex();$lock.Dispose()}}
