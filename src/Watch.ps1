[CmdletBinding()]
param()
. (Join-Path $PSScriptRoot 'Common.ps1')
function Invoke-GuardRelay($Route,$StopEvent){
    $child=$null
    try{
        $module=Join-Path $InstallDir 'relay.cjs'
        $si=[Diagnostics.ProcessStartInfo]::new($Config.NodeExe,('"{0}"' -f $module))
        $si.UseShellExecute=$false
        $si.CreateNoWindow=$true
        $si.RedirectStandardInput=$true
        $si.RedirectStandardOutput=$true
        $si.WorkingDirectory=$InstallDir
        foreach($name in 'NODE_OPTIONS','NODE_PATH','NODE_TLS_REJECT_UNAUTHORIZED','NODE_EXTRA_CA_CERTS','NODE_USE_ENV_PROXY','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','SSLKEYLOGFILE'){
            $si.EnvironmentVariables.Remove($name)
        }
        $child=[Diagnostics.Process]::Start($si)
        $plan=@{pid=$route.pid;file=$route.file;hash=$route.hash;auth=$route.auth;configHash=$ConfigHash
            cagePort=$Config.CagePort;relayPort=$RelayPort;ips=@($Config.ExpectedExitIps|Where-Object {$_})
            country=$Config.ExpectedCountry;intervalMs=$Config.CheckSeconds*1000;validMs=$Config.ValidSeconds*1000
            recovery=$Config.RecoveryMatches;strict=$Config.Strict}
        $payload=[Text.Encoding]::UTF8.GetBytes(($plan|ConvertTo-Json -Depth 4 -Compress)+[char]10)
        $inputPipe=$child.StandardInput.BaseStream
        $inputPipe.Write($payload,0,$payload.Length)
        $inputPipe.Flush()
        $request=$child.StandardOutput.ReadLineAsync()
        $lastFull=[DateTime]::UtcNow
        while(!$child.HasExited){
            $reviewSignal=([IAsyncResult]$request).AsyncWaitHandle
            $signal=[Threading.WaitHandle]::WaitAny([Threading.WaitHandle[]]@($StopEvent,$reviewSignal),1300)
            if($signal -eq 0 -or $StopEvent.WaitOne(0)){break}
            $review=$null
            if($request.IsCompleted){
                try{$review=$request.Result}finally{$request.Dispose()}
                if(!$review){throw 'RelayResponseInvalid'}
                $request=$child.StandardOutput.ReadLineAsync()
            }
            $quick=!$review -and ([DateTime]::UtcNow-$lastFull).TotalSeconds -lt 10
            $reply=Get-GuardMonitorReply $route $review -Fast:$quick
            if(!$quick){$lastFull=[DateTime]::UtcNow}
            $ping=[Text.Encoding]::ASCII.GetBytes($reply+[char]10)
            $inputPipe.Write($ping,0,$ping.Length)
            $inputPipe.Flush()
        }
    }finally{
        if($child){
            try{
                try{$child.StandardInput.Close()}catch [IO.IOException]{}
                if(!$child.WaitForExit(2000)){$child.Kill()}
            }finally{$child.Dispose()}
        }
    }
}
$owned=$false
$event=$null
$mutex=[Threading.Mutex]::new($false,'Local\ClaudeDesktopProtection.Watch')
try{
    try{$owned=$mutex.WaitOne(0)}catch [Threading.AbandonedMutexException]{$owned=$true}
    if(!$owned){exit 0}
    $event=[Threading.EventWaitHandle]::new($false,[Threading.EventResetMode]::ManualReset,'Local\ClaudeDesktopProtection.Stop')
    Initialize-Guard
    Assert-Protections
    Start-GuardCageProxyIfNeeded
    $route=Get-CageRoute
    Assert-GuardRoute $route
    if(Repair-GuardCageBinding (Get-GuardCageBinding $route)){
        $route=Get-CageRoute
        Assert-GuardRoute $route
    }
    Invoke-GuardMonitorLoop $route $event
}finally{
    if($event){$event.Dispose()}
    if($owned){$mutex.ReleaseMutex()}
    $mutex.Dispose()
}
