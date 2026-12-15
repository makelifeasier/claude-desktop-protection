param([ValidateSet('Status','Close','CloseAll')][string]$Action, [switch]$IncludeDesktopPath)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')

Initialize-Guard
$desktopExe = Get-ClaudeExecutable
$appRoot = (Split-Path -Parent $desktopExe).TrimEnd('\') + '\'
$serviceExe = Join-Path $appRoot 'resources\cowork-svc.exe'
$session = (Get-Process -Id $PID).SessionId

function Get-AppProcesses {
    param([switch]$OtherSessions)
    foreach ($process in (Get-Process)) {
        try {
            if (($process.SessionId -ne $session) -ne $OtherSessions.IsPresent) { continue }
            $path = $process.Path
            if ($path -and $path.StartsWith($appRoot, [StringComparison]::OrdinalIgnoreCase) -and $path -ne $serviceExe) {
                $process
            }
        }
        catch [InvalidOperationException] { }
    }
}

function Get-DedicatedFirefox {
    Get-Process -Name firefox -ErrorAction SilentlyContinue |
        Where-Object { $_.SessionId -eq $session -and $_.Path -ieq $GuardBrowser }
}

function Close-DedicatedFirefox {
    foreach ($browser in @(Get-DedicatedFirefox)) {
        try {
            if ($browser.MainWindowHandle -ne [IntPtr]::Zero) { [void]$browser.CloseMainWindow() }
        } catch [InvalidOperationException] { }
    }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while (Get-DedicatedFirefox) {
        if ($clock.Elapsed.TotalSeconds -ge 10) { throw 'BrowserStillRunning' }
        Start-Sleep -Milliseconds 150
    }
}

function Get-CoworkService {
    $service = Get-CimInstance Win32_Service -Filter "Name='CoworkVMService'"
    if ($service -and $service.PathName.Trim('"') -ne $serviceExe) {
        throw 'Cowork service executable does not match the installed Claude package.'
    }
    return $service
}

function Wait-AppExit([int]$Milliseconds) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    do {
        if (-not @(Get-AppProcesses).Count) { return $true }
        Start-Sleep -Milliseconds 250
    } while ($clock.ElapsedMilliseconds -lt $Milliseconds)
    return (-not @(Get-AppProcesses).Count)
}

function Stop-CoworkService {
    $service = Get-CoworkService
    if (-not $service -or $service.State -eq 'Stopped') { return }
    if (@(Get-AppProcesses -OtherSessions).Count) { throw 'Cowork may be in use by another Windows session.' }
    if ($service.State -ne 'Stop Pending') {
        try { Stop-Service -Name CoworkVMService -ErrorAction Stop }
        catch {
            $service = Get-CoworkService
            if ($service -and $service.State -notin 'Stopped','Stop Pending') {
                $system = [Environment]::SystemDirectory
                $opts = [Diagnostics.ProcessStartInfo]::new((Join-Path $system 'sc.exe'), 'stop CoworkVMService')
                $opts.WorkingDirectory = $system
                $opts.UseShellExecute = $true
                $opts.Verb = 'runas'
                $opts.WindowStyle = 'Hidden'
                $stop = [Diagnostics.Process]::Start($opts)
                try {
                    if (-not $stop.WaitForExit(15000)) { throw 'Timed out waiting for the Cowork stop command.' }
                    if ($stop.ExitCode -notin 0,1062) { throw "Cowork stop failed with code $($stop.ExitCode)." }
                }
                finally { $stop.Dispose() }
            }
        }
    }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    do {
        $service = Get-CoworkService
        if (-not $service -or ($service.State -eq 'Stopped' -and $service.ProcessId -eq 0)) { return }
        Start-Sleep -Milliseconds 250
    } while ($clock.ElapsedMilliseconds -lt 12000)
    throw 'Cowork service did not stop within 12 seconds.'
}

try {
    $service = Get-CoworkService
    if ($Action -eq 'Status') {
        if ($IncludeDesktopPath) { $desktopExe }
        if (@(Get-AppProcesses).Count) { 'DESKTOP_RUNNING' }
        elseif ($service -and $service.State -ne 'Stopped') { 'COWORK_RUNNING' }
        else { 'DESKTOP_STOPPED' }
        exit 0
    }

    if ($Action -eq 'CloseAll') { Close-DedicatedFirefox }
    foreach ($process in @(Get-AppProcesses)) {
        try {
            if ($process.Path -eq $desktopExe -and $process.MainWindowHandle -ne [IntPtr]::Zero) {
                [void]$process.CloseMainWindow()
            }
        }
        catch [InvalidOperationException] { }
    }
    if (-not (Wait-AppExit 3500)) {
        foreach ($process in @(Get-AppProcesses)) {
            try { $process.Kill() }
            catch [InvalidOperationException] { }
        }
        if (-not (Wait-AppExit 4000)) { throw 'Some Claude package processes are still running.' }
    }
    Stop-CoworkService
    if (@(Get-AppProcesses).Count) { throw 'Claude restarted during shutdown.' }
    'DESKTOP_STOPPED'
    exit 0
}
catch {
    [Console]::Error.WriteLine($_.Exception.GetBaseException().Message)
    exit 1
}

