# Runtime helpers. Import has no side effects and never starts the relay.
$ErrorActionPreference='Stop'
$script:Product='ClaudeDesktopProtection'
$script:ProductVersion='1.0.8'
$script:InstallDir=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) $Product
$script:GuardRoot=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) $Product
$script:UserRoot=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) $Product
$script:GuardConfig=Join-Path $GuardRoot 'config.json'
$script:LedgerFile=Join-Path $GuardRoot 'protection.json'
$script:GuardBrowser=Join-Path $InstallDir 'Browser\firefox.exe'
$script:BrowserOwner=Join-Path $GuardRoot 'browser.owner'
$script:BrowserBackup=Join-Path $GuardRoot 'before-firefox.json'
$script:GuardRouteFile=Join-Path $GuardRoot 'residential-route.txt'
$script:GuardRouteDigestFile=Join-Path $GuardRoot 'residential-route.sha256'
$script:BrowserPolicy=Join-Path $InstallDir 'Browser\distribution\policies.json'
$script:LinkExe=Join-Path $InstallDir 'ClaudeLink.exe'
$script:ClashGuard=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Mihomo-Kill-Switch\MihomoAppGuard.exe'
$script:ShellExe=Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
$script:CurrentSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$script:VersionLock='Global\ClaudeDesktopProtection.Configuration.v1'
function Read-Json([string]$Path){
    $text=[IO.File]::ReadAllText($Path,[Text.Encoding]::UTF8)
    if(!$text -or $text.Length -gt 512KB){throw 'InvalidData'}
    return ($text | ConvertFrom-Json -ErrorAction Stop)
}
function Write-JsonAtomic([string]$Path,$Value) {
    $folder=Split-Path -Parent $Path
    $temp=Join-Path $folder ([Guid]::NewGuid().ToString('N')+'.tmp')
    try{
        [IO.File]::WriteAllText($temp,($Value|ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
        if([IO.File]::Exists($Path)){[IO.File]::Replace($temp,$Path,[Management.Automation.Language.NullString]::Value)}
        else{[IO.File]::Move($temp,$Path)}
    }finally{if([IO.File]::Exists($temp)){[IO.File]::Delete($temp)}}
}
function Assert-InstallPath {
    if(![Environment]::Is64BitProcess -or [IO.Path]::GetFullPath($PSScriptRoot).TrimEnd('\') -ine $InstallDir){throw 'InstallPathInvalid'}
}
function Assert-LocalPath([string]$Path,[string]$Leaf=''){
    if(!$Path -or $Path -notmatch '^[a-zA-Z]:\\' -or $Path -match '["\p{Cc}]' -or $Path.Substring(2).Contains(':') -or [IO.Path]::GetFullPath($Path) -ine $Path -or ($Leaf -and [IO.Path]::GetFileName($Path) -ine $Leaf)){throw 'InvalidLocalPath'}
}
function Assert-NoLink([string]$Path){
    while($Path){
        if((Test-Path -LiteralPath $Path) -and (Get-Item -LiteralPath $Path -Force).Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)){throw 'UnexpectedLink'}
        $Path=Split-Path -Parent $Path
    }
}
function Assert-GuardConfig($Config){
    if($Config.SchemaVersion -isnot [int] -and $Config.SchemaVersion -isnot [long]){throw 'InvalidConfig'}
    if($Config.SchemaVersion -ne 1 -or !$Config.OwnerSid -or !($Config.Strict -is [bool]) -or !($Config.Linked -is [bool])){throw 'InvalidConfig'}
    [void][Security.Principal.SecurityIdentifier]::new([string]$Config.OwnerSid)
    if($null -ne $Config.CageTunInterface -and ($Config.CageTunInterface -isnot [string] -or
        ($Config.CageTunInterface -and $Config.CageTunInterface -cnotmatch '^[\p{L}\p{N}][\p{L}\p{N}_. -]{0,63}$'))){throw 'InvalidConfig'}
    if($Config.CageTcpUpstreamHash -and (!$Config.CageTunInterface -or
        $Config.CageTcpUpstreamHash -isnot [string] -or $Config.CageTcpUpstreamHash -notmatch '^[0-9a-f]{64}\z')){throw 'InvalidConfig'}
    foreach($n in 'RelayPort','CagePort','CheckSeconds','ValidSeconds','RecoveryMatches'){
        if($Config.$n -isnot [int] -and $Config.$n -isnot [long]){throw 'InvalidNumber'}
    }
    if($Config.CagePort -lt 1024 -or $Config.CagePort -gt 65535 -or $Config.RelayPort -lt 1024 -or $Config.RelayPort -gt 65535 -or $Config.CagePort -eq $Config.RelayPort){throw 'InvalidPorts'}
    if($Config.CheckSeconds -lt 5 -or $Config.CheckSeconds -gt 20 -or $Config.ValidSeconds -lt ($Config.CheckSeconds*2) -or $Config.ValidSeconds -gt 3600 -or $Config.RecoveryMatches -lt 2 -or $Config.RecoveryMatches -gt 10){throw 'InvalidIntervals'}
    if($Config.ExpectedCountry -and $Config.ExpectedCountry -cnotmatch '^[A-Z]{2}$'){throw 'InvalidCountry'}
    foreach($address in @($Config.ExpectedExitIps | Where-Object {$_})){
        $ip=$null
        if(![Net.IPAddress]::TryParse($address,[ref]$ip) -or $ip.ToString() -ine $address -or [Net.IPAddress]::IsLoopback($ip) -or $ip.Equals([Net.IPAddress]::Any) -or $ip.Equals([Net.IPAddress]::IPv6Any) -or $ip.IsIPv6LinkLocal -or $ip.IsIPv6Multicast -or $address.Contains('%')){throw 'InvalidExit'}
    }
    if(!$Config.ExpectedCountry -and !@($Config.ExpectedExitIps|Where-Object {$_}).Count){throw 'ExitRequired'}
    if($Config.FirefoxExe -ine $GuardBrowser){throw 'DedicatedFirefoxRequired'}
    Assert-LocalPath $Config.CageExe 'cage.exe'
    Assert-LocalPath $Config.MihomoExe 'mihomo.exe'
    Assert-LocalPath $Config.NodeExe 'node.exe'
    if($Config.ClaudeExe){Assert-LocalPath $Config.ClaudeExe 'Claude.exe'}
    if($Config.ClashGuardExe){Assert-LocalPath $Config.ClashGuardExe 'MihomoAppGuard.exe'}
}
function Initialize-Guard([switch]$Admin){
    Assert-InstallPath
    if($Admin -and !(Test-GuardAdministrator)){throw 'AdministratorRequired'}
    if(!$Admin -and (Test-GuardAdministrator)){throw 'OrdinaryUserRequired'}
    Assert-NoLink $GuardRoot
    Assert-NoLink $GuardConfig
    Assert-NoLink $LedgerFile
    if(!(Test-Path -LiteralPath $GuardConfig -PathType Leaf)){throw 'ConfigurationMissing'}
    try{
        $script:Config=Read-Json $GuardConfig
        Assert-GuardConfig $Config
    }catch{throw 'ConfigurationInvalid'}
    if(!$Admin -and $CurrentSid -ne $Config.OwnerSid){throw 'WrongUser'}
    $script:CageExecutable=$Config.CageExe
    $script:RelayPort=$Config.RelayPort
    $script:RelayUrl="http://127.0.0.1:$RelayPort"
    if($Config.ClashGuardExe -and !(Test-Path -LiteralPath $ClashGuard -PathType Leaf)){
        $script:ClashGuard=$Config.ClashGuardExe
    }
    $script:ConfigHash=(Get-FileHash -LiteralPath $GuardConfig).Hash
    $script:ProfileDir=[Environment]::GetFolderPath('UserProfile')
    if($Config.OwnerSid -ne $CurrentSid){
        $profileEntry="HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$($Config.OwnerSid)"
        $script:ProfileDir=(Get-ItemProperty -LiteralPath $profileEntry -Name ProfileImagePath).ProfileImagePath
        Assert-LocalPath $ProfileDir
    }
    $script:LocalRoot=Join-Path $ProfileDir 'AppData\Local'
    $script:RoamingRoot=Join-Path $ProfileDir 'AppData\Roaming'
}
function Test-GuardBrowser($Ledger,[switch]$Repair){
    # The configured destination is always present in config.json, even on desktop-only installs.
    # Desktop-only is allowed exclusively when neither installation nor historical evidence exists.
    $folder=Split-Path -Parent $GuardBrowser
    $recorded=$false
    if($Ledger){
        $recorded=($GuardBrowser -in @($Ledger.Paths)) -or [bool]$Ledger.PolicyHash -or
            [bool]@($Ledger.Files|Where-Object {$_.Path -ieq $GuardBrowser}).Count
        if($null -ne $Ledger.BrowserEnabled){
            if($Ledger.BrowserEnabled -isnot [bool] -or $Ledger.BrowserEnabled -ne $recorded){throw 'FirefoxRecordInvalid'}
        }elseif(!$recorded){
            # Prior releases always included a protected browser.
            throw 'FirefoxRecordInvalid'
        }
    }
    $folderPresent=Test-Path -LiteralPath $folder
    $owned=Test-Path -LiteralPath $BrowserOwner
    $backup=Test-Path -LiteralPath $BrowserBackup
    if(!$recorded -and !$folderPresent -and !$owned -and !$backup){return $false}
    if(!$folderPresent -or !$owned -or !(Test-Path -LiteralPath $GuardBrowser -PathType Leaf)){
        throw 'FirefoxMissing'
    }
    Assert-NoLink $BrowserOwner
    Assert-NoLink $GuardBrowser
    Assert-NoLink $BrowserPolicy
    if((Get-Item -LiteralPath $BrowserOwner).Length -gt 128 -or
        [IO.File]::ReadAllText($BrowserOwner) -cne '9282FE68-5E0F-444B-9ABC-EAA559C3894F'){throw 'FirefoxNotVerified'}
    if($Ledger -and (!$recorded -or $GuardBrowser -notin @($Ledger.Paths) -or
        !@($Ledger.Files|Where-Object {$_.Path -ieq $GuardBrowser -and $_.Hash}).Count)){throw 'FirefoxRecordInvalid'}
    if($Ledger -and !$Repair -and (!$Ledger.PolicyHash -or !(Test-Path -LiteralPath $BrowserPolicy -PathType Leaf) -or
        (Get-FileHash -LiteralPath $BrowserPolicy).Hash -ne $Ledger.PolicyHash)){throw 'FirefoxPolicyChanged'}
    return $true
}
function Get-GuardPaths([bool]$IncludeBrowser,[string[]]$Retain=@()) {
    $claude=Get-ClaudeExecutable
    $paths=@($claude)
    if($IncludeBrowser){$paths+=$GuardBrowser}
    $cowork=Get-CoworkExecutable $claude
    if($cowork){$paths+=$cowork}
    $paths+=@(Get-ClaudeProtectedAuxiliaryExecutables $claude)
    # A discovery change alone is not authority to unprotect an executable which still exists.
    foreach($file in $Retain){
        if(!$file -or $file -in $paths){continue}
        Assert-LocalPath $file
        if(Test-Path -LiteralPath $file -PathType Leaf -ErrorAction Stop){$paths+=$file}
    }
    return @($paths | Sort-Object -Unique)
}
function Get-GuardLock {
    $mutex=[Threading.Mutex]::new($false,$VersionLock)
    try{$owned=$mutex.WaitOne(2000)}catch [Threading.AbandonedMutexException]{$owned=$true}
    if(!$owned){$mutex.Dispose();throw 'OperationInProgress'}
    return $mutex
}
$script:EdgeGuardPolicy = 'HKCU:\SOFTWARE\Policies\Microsoft\Edge\URLBlocklist'
$script:ChromeGuardPolicy = 'HKCU:\SOFTWARE\Policies\Google\Chrome\URLBlocklist'
$script:CoworkGuardPolicy = 'HKCU:\SOFTWARE\Policies\Claude'
$script:GuardedBrowserHosts = @(
    'claude.ai',
    'claude.com',
    'anthropic.com',
    'api.anthropic.com',
    'anthropic.auth0.com',
    'claudeusercontent.com',
    'claudemcpcontent.com',
    'clau.de',
    'claude.app',
    'claude.dev',
    'ant.dev'
)
$script:GuardedEdgeHosts = $script:GuardedBrowserHosts
$script:GuardFamily = 'Claude_pzs8sxrjxfjjc'
$script:ClaudeHelperNames = @('github-mcp-server.exe', 'claude-ssh-proxy.exe', 'chrome-native-host.exe')
function Import-GuardFilter {
    if (-not ('DesktopProtectionFilter' -as [type])) {
        $library=Join-Path $PSScriptRoot 'Filter.dll'
        Assert-NoLink $library
        Add-Type -LiteralPath $library
    }
}

function Get-GuardListener([uint16]$Port) {
    Import-GuardFilter
    [GuardTcpListener]::Find($Port)
}

function Test-GuardAdministrator {
    $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Add-UniqueGuardPaths([Collections.Generic.List[string]]$Target, [Collections.Generic.HashSet[string]]$Seen, [string[]]$Candidates) {
    foreach ($candidate in $Candidates) {
        if ([string]::IsNullOrWhiteSpace($candidate)) { continue }
        $trimmed = $candidate.Trim()
        if ($Seen.Add($trimmed)) { $Target.Add($trimmed) }
    }
}

function Get-ClaudeExecutable {
    $lookup=@{ Name="Claude" }; if($CurrentSid -ne $Config.OwnerSid){$lookup.User=$Config.OwnerSid}; $package = Get-AppxPackage @lookup | Where-Object PackageFamilyName -EQ $script:GuardFamily
    if (@($package).Count -ne 1) { throw 'One supported Claude Desktop package was expected.' }
    $exe = Join-Path $package.InstallLocation 'app\Claude.exe'
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Claude Desktop executable is missing.' }
    if($Config.ClaudeExe -and ($Config.ClaudeExe -ine $exe) -and $Config.ClaudeExe -notmatch '\\WindowsApps\\Claude_[^\\]+\\app\\Claude\.exe$'){throw 'PackagePathMismatch'}
    return $exe
}

function Get-CoworkExecutable([string]$ClaudeExecutable) {
    $exe = Join-Path (Split-Path -Parent $ClaudeExecutable) 'resources\cowork-svc.exe'
    $service = Get-CimInstance Win32_Service -Filter "Name='CoworkVMService'"
    if (!$service -and !(Test-Path -LiteralPath $exe)){return}
    if (($service -and $service.PathName.Trim('"') -ne $exe) -or -not (Test-Path -LiteralPath $exe -PathType Leaf)) {
        throw 'The installed Cowork service does not match the expected executable.'
    }
    return $exe
}

function Get-ClaudeDesktopHelperExecutables([string]$ClaudeExecutable) {
    if (-not $ClaudeExecutable) { return @() }
    $resourcesDir = Join-Path (Split-Path -Parent $ClaudeExecutable) 'resources'
    if (-not (Test-Path -LiteralPath $resourcesDir -PathType Container)) { return @() }
    $paths = [Collections.Generic.List[string]]::new()
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $found = @(
        Get-ChildItem -LiteralPath $resourcesDir -Filter '*.exe' -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -in $script:ClaudeHelperNames } |
            Sort-Object FullName |
            Select-Object -ExpandProperty FullName
    )
    Add-UniqueGuardPaths $paths $seen $found
    return @($paths)
}

function Get-ClaudeDesktopInternalCliExecutables {
    $root = Join-Path $LocalRoot "Packages\$($script:GuardFamily)\LocalCache\Roaming\Claude\claude-code"
    if (-not (Test-Path -LiteralPath $root -PathType Container)) { return @() }
    $paths = [Collections.Generic.List[string]]::new()
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $found = @(
        Get-ChildItem -LiteralPath $root -Filter 'claude.exe' -Recurse -File -ErrorAction SilentlyContinue |
            Sort-Object FullName |
            Select-Object -ExpandProperty FullName
    )
    Add-UniqueGuardPaths $paths $seen $found
    return @($paths)
}

function Get-ClaudeCodeCliExecutables {
    $paths = [Collections.Generic.List[string]]::new()
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

    $nativeCli = Join-Path $ProfileDir '.local\bin\claude.exe'
    if (Test-Path -LiteralPath $nativeCli -PathType Leaf) {
        Add-UniqueGuardPaths $paths $seen @($nativeCli)
    }

    $npmCli = Join-Path $RoamingRoot 'npm\node_modules\@anthropic-ai\claude-code\bin\claude.exe'
    if (Test-Path -LiteralPath $npmCli -PathType Leaf) {
        Add-UniqueGuardPaths $paths $seen @($npmCli)
    }

    $npmArchPattern = Join-Path $RoamingRoot 'npm\node_modules\@anthropic-ai\claude-code\node_modules\@anthropic-ai\claude-code-win32-*\claude.exe'
    $npmArchBins = @(
        Get-ChildItem -Path $npmArchPattern -File -ErrorAction SilentlyContinue |
            Sort-Object FullName |
            Select-Object -ExpandProperty FullName
    )
    Add-UniqueGuardPaths $paths $seen $npmArchBins
    Add-UniqueGuardPaths $paths $seen @(Get-ClaudeDesktopInternalCliExecutables)
    return @($paths)
}

function Get-ClaudeDesktopProtectedBinaries([string]$ClaudeExecutable) {
    $paths = [Collections.Generic.List[string]]::new()
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    Add-UniqueGuardPaths $paths $seen @(Get-ClaudeDesktopHelperExecutables $ClaudeExecutable)
    Add-UniqueGuardPaths $paths $seen @(Get-ClaudeDesktopInternalCliExecutables)
    return @($paths)
}

function Get-ClaudeProtectedAuxiliaryExecutables([string]$ClaudeExecutable) {
    $paths = [Collections.Generic.List[string]]::new()
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    Add-UniqueGuardPaths $paths $seen @(Get-ClaudeDesktopHelperExecutables $ClaudeExecutable)
    Add-UniqueGuardPaths $paths $seen @(Get-ClaudeCodeCliExecutables)
    return @($paths)
}

function Assert-UrlBlocklistPolicy([string]$PolicyPath, [string]$BrowserName, [string[]]$Hosts = $script:GuardedBrowserHosts) {
    $blocked = Get-Item -LiteralPath $PolicyPath -ErrorAction SilentlyContinue
    if (-not $blocked) { throw "The $BrowserName protection policy is missing." }
    $entries = @($blocked.GetValueNames() | Where-Object { $_ -match '^\d+$' } | ForEach-Object { $blocked.GetValue($_) })
    foreach ($domain in $Hosts) {
        if ($domain -notin $entries) { throw "The $BrowserName protection policy is incomplete ($domain)." }
    }
}

function Start-GuardCageProxyIfNeeded([switch]$Rebind) {
    $listenerQuery = @{ State = 'Listen'; LocalAddress = '127.0.0.1'; LocalPort = $Config.CagePort; ErrorAction = 'SilentlyContinue' }
    if (!$Config.CageTunInterface -and !$Rebind -and (Get-NetTCPConnection @listenerQuery)) { return }
    if (-not (Test-Path -LiteralPath $CageExecutable -PathType Leaf)) { throw 'The installed Cage CLI is missing.' }

    $lock = [Threading.Mutex]::new($false, 'Local\ClaudeDesktopProtection.CageProxyStart')
    $ownsLock = $false
    try {
        try { $ownsLock = $lock.WaitOne([TimeSpan]::FromSeconds(15)) }
        catch [Threading.AbandonedMutexException] { $ownsLock = $true }
        if (-not $ownsLock) { throw 'Another guarded launcher is still starting Cage.' }
        if ($Config.CageTunInterface) {
            Start-GuardCageOnTun $listenerQuery
            return
        }
        if ($Rebind) { Assert-GuardRoute (Get-CageRoute) }
        elseif (Get-NetTCPConnection @listenerQuery) { return }

        & $CageExecutable proxy-start *> $null
        if ($LASTEXITCODE -ne 0) { throw "Cage could not start its proxy (exit $LASTEXITCODE)." }
        $deadline = (Get-Date).AddSeconds(8)
        do {
            if (Get-NetTCPConnection @listenerQuery) { return }
            Start-Sleep -Milliseconds 250
        } until ((Get-Date) -ge $deadline)
        throw 'Cage did not start its loopback listener.'
    }
    finally {
        if ($ownsLock) { $lock.ReleaseMutex() }
        $lock.Dispose()
    }
}

function Assert-CageTunInterface {
    $adapter=Get-NetAdapter -Name $Config.CageTunInterface -ErrorAction SilentlyContinue
    if(!$adapter -or $adapter.Name -cne $Config.CageTunInterface -or $adapter.Status -ne 'Up' -or
        $adapter.InterfaceDescription -notmatch '^(Meta|Mihomo|Clash|Wintun)' -or
        !(Get-NetRoute -InterfaceIndex $adapter.ifIndex -DestinationPrefix '0.0.0.0/0','0.0.0.0/1' -ErrorAction SilentlyContinue)){
        throw 'CageTunUnavailable'
    }
}

function Get-GuardRouteDigest([string]$Front,[string]$Final) {
    $sha=[Security.Cryptography.SHA256]::Create()
    try{
        $bytes=[Text.Encoding]::UTF8.GetBytes($Front.TrimEnd()+[char]10+$Final.TrimEnd())
        return ([BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-','').ToLowerInvariant()
    }finally{$sha.Dispose()}
}

function Get-GuardCageTcpNode([string]$Name,[string]$ExpectedServer='') {
    $path=Join-Path $UserRoot 'CageTcpUpstream.json'
    Assert-NoLink $path
    if(!(Test-Path -LiteralPath $path -PathType Leaf) -or (Get-Item -LiteralPath $path).Length -gt 4096){throw 'CageTcpUpstreamInvalid'}
    $bytes=[IO.File]::ReadAllBytes($path)
    $sha=[Security.Cryptography.SHA256]::Create()
    try{$hash=[BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-',''}finally{$sha.Dispose()}
    if($hash -ine $Config.CageTcpUpstreamHash){throw 'CageTcpUpstreamInvalid'}
    try{$node=[Text.Encoding]::UTF8.GetString($bytes)|ConvertFrom-Json}catch{throw 'CageTcpUpstreamInvalid'}
    $addr=$null
    if($Name -cnotmatch '^[a-z0-9]+\z' -or ![Net.IPAddress]::TryParse($node.server,[ref]$addr) -or
        $addr.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or [Net.IPAddress]::IsLoopback($addr) -or
        $addr.ToString() -cne $node.server -or ($ExpectedServer -and $node.server -cne $ExpectedServer) -or
        $node.port -isnot [int] -or $node.port -lt 1 -or $node.port -gt 65535 -or
        $node.uuid -cnotmatch '^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\z' -or
        $node.servername -notmatch '^[a-z0-9](?:[a-z0-9.-]{0,250}[a-z0-9])?\z' -or
        $node.publicKey -cnotmatch '^[A-Za-z0-9_-]{43}\z' -or
        $null -eq $node.shortId -or $node.shortId -notmatch '^(?:[0-9a-f]{2}){0,8}\z' -or
        $node.mlkem -isnot [bool] -or $node.fingerprint -cnotmatch '^(chrome|firefox|safari|edge)\z'){throw 'CageTcpUpstreamInvalid'}
    $mlkem=$node.mlkem.ToString().ToLowerInvariant()
    @(
        "name: $Name"
        '      type: vless'
        '      network: tcp'
        '      tls: true'
        '      udp: false'
        "      server: $($node.server)"
        "      port: $($node.port)"
        "      uuid: $($node.uuid)"
        "      servername: $($node.servername)"
        "      client-fingerprint: $($node.fingerprint)"
        '      reality-opts:'
        "        public-key: $($node.publicKey)"
        ('        short-id: "{0}"' -f $node.shortId)
        "        support-x25519mlkem768: $mlkem"
    ) -join [char]10
}

function Start-GuardCageOnTun($Listener) {
    if(Test-GuardAdministrator){throw 'OrdinaryUserRequired'}
    Assert-CageTunInterface
    $folder=Join-Path $UserRoot 'CageTun'
    $file=Join-Path $folder 'guarded-cage.yaml'
    Assert-NoLink $file
    if(!(Get-NetTCPConnection @Listener)){
        & $CageExecutable proxy-start *> $null
        if($LASTEXITCODE -ne 0){throw 'CageUnavailable'}
        $limit=[DateTime]::UtcNow.AddSeconds(7)
        while(!(Get-NetTCPConnection @Listener) -and [DateTime]::UtcNow -lt $limit){Start-Sleep -Milliseconds 200}
    }
    $source=Get-CageRoute -IncludeProbeNodes
    if($source.file -ieq $file){
        if((Get-GuardCageBinding $source) -cne $Config.CageTunInterface){throw 'CageTunConfigInvalid'}
        return
    }
    $expectedDigest=$source.digest
    if(Get-Process -Name 'Cage','qemu-system-*' -ErrorAction SilentlyContinue){throw 'CloseManagedApp'}
    $raw=[IO.File]::ReadAllText($source.file)
    if((Get-FileHash -LiteralPath $source.file).Hash -ine $source.hash -or
        [regex]::Matches($raw,'(?m)^interface-name:').Count -ne 1 -or
        $raw -match '(?mi)^[ \t]+interface-name:|^(external-controller|external-controller-pipe|external-controller-tls|listeners|tunnels):' -or
        $raw -notmatch '(?m)^bind-address:\s*[''"]?127\.0\.0\.1[''"]?[ \t]*\r?$' -or
        $raw -notmatch '(?m)^allow-lan:\s*false[ \t]*\r?$'){throw 'CageTunConfigInvalid'}
    $yaml=$raw -replace '(?m)^interface-name:[^\r\n]*',('interface-name: "'+$Config.CageTunInterface+'"') `
        -replace '(?m)^external-controller-unix:[^\r\n]*\r?\n',''
    if([regex]::Matches($yaml,'(?m)^log-level:').Count -ne 1){throw 'CageTunConfigInvalid'}
    $yaml=$yaml -replace '(?m)^log-level:[^\r\n]*','log-level: silent'
    if($Config.CageTcpUpstreamHash){
        $yaml=$yaml -replace '\r\n',([string][char]10)
        $first=$source.selection.Split('/')[0]
        $server=[regex]::Match($source.frontNode,'(?m)^      server:[ \t]*["'']?([0-9.]+)["'']?[ \t]*$').Groups[1].Value
        if(!$server -or !$yaml.Contains('    - '+$source.frontNode)){throw 'CageTcpUpstreamInvalid'}
        $tcp=Get-GuardCageTcpNode $first $server
        $yaml=$yaml.Replace(('    - '+$source.frontNode),('    - '+$tcp))
        $expectedDigest=Get-GuardRouteDigest $tcp $source.finalNode
    }
    if(Test-Path -LiteralPath $LedgerFile){
        Assert-GuardRoute @{selection=$source.selection;digest=$expectedDigest}
    }
    if(!(Test-Path -LiteralPath $folder)){[void][IO.Directory]::CreateDirectory($folder)}
    Assert-NoLink $file
    [IO.File]::WriteAllText($file,$yaml,[Text.UTF8Encoding]::new($false))
    & $CageExecutable proxy-stop *> $null
    if($LASTEXITCODE -ne 0){throw 'CageUnavailable'}
    $limit=[DateTime]::UtcNow.AddSeconds(5)
    while((Get-NetTCPConnection @Listener) -and [DateTime]::UtcNow -lt $limit){Start-Sleep -Milliseconds 200}
    if(Get-NetTCPConnection @Listener){throw 'CageListenerConflict'}
    $stdout=Join-Path $folder 'cage.stdout'
    $stderr=Join-Path $folder 'cage.stderr'
    Assert-NoLink $stdout
    Assert-NoLink $stderr
    $worker=Start-Process -FilePath $Config.MihomoExe -ArgumentList ('-d "{0}" -f "{1}"' -f $folder,$file) `
        -WorkingDirectory $folder -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
    try{
        $limit=[DateTime]::UtcNow.AddSeconds(7)
        do {
            if($worker.HasExited){throw 'CageUnavailable'}
            if(Get-NetTCPConnection @Listener -OwningProcess $worker.Id){
                $current=Get-CageRoute
                if($current.digest -cne $expectedDigest -or (Get-GuardCageBinding $current) -cne $Config.CageTunInterface){throw 'CageTunConfigInvalid'}
                return
            }
            Start-Sleep -Milliseconds 200
        }while([DateTime]::UtcNow -lt $limit)
        throw 'CageUnavailable'
    }catch{
        if(!$worker.HasExited){$worker.Kill();[void]$worker.WaitForExit(3000)}
        throw
    }finally{$worker.Dispose()}
}

function Restore-DefaultCage {
    $file=Join-Path $UserRoot 'CageTun\guarded-cage.yaml'
    Assert-NoLink $file
    if(!(Test-Path -LiteralPath $file)){return}
    if(Get-NetTCPConnection -LocalPort $Config.CagePort -State Listen -ErrorAction SilentlyContinue){
        $active=Get-CageRoute
        if($active.file -ine $file){return}
        $worker=Get-Process -Id $active.pid -ErrorAction SilentlyContinue
        if($worker -and $worker.Path -ieq $Config.MihomoExe -and
            $worker.StartTime.ToUniversalTime().Ticks -eq $active.startTicks){
            Stop-Process -InputObject $worker
            if(!$worker.WaitForExit(4000)){throw 'CageUnavailable'}
        }
    }
    [IO.File]::Delete($file)
    foreach($name in 'cage.stdout','cage.stderr'){
        $path=Join-Path (Split-Path -Parent $file) $name
        Assert-NoLink $path
        [IO.File]::Delete($path)
    }
    & $CageExecutable proxy-start *> $null
    if($LASTEXITCODE -ne 0){throw 'CageUnavailable'}
}

function Get-GuardCageBinding($Route) {
    $rawYaml = [IO.File]::ReadAllText($Route.file)
    $binding = [regex]::Match($rawYaml, '(?m)^interface-name: *([^\r\n]+)')
    if ($binding.Success) { $binding.Groups[1].Value.Trim().Trim('"').Trim("'") }
}

function Test-GuardAdapterHasIPv4Gateway([Net.NetworkInformation.NetworkInterface]$Adapter) {
    if (-not $Adapter -or $Adapter.OperationalStatus -ne [Net.NetworkInformation.OperationalStatus]::Up) { return $false }
    return [bool]($Adapter.GetIPProperties().GatewayAddresses | Where-Object {
        $_.Address.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork -and $_.Address -ne [Net.IPAddress]::Any
    })
}

function Repair-GuardCageBinding([string]$Binding) {
    if($Config.CageTunInterface){Assert-CageTunInterface;return $false}
    if (-not $Binding) { return $false }
    $interfaces = [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()
    $previous = $interfaces | Where-Object Name -EQ $Binding | Select-Object -First 1
    if (Test-GuardAdapterHasIPv4Gateway $previous) { return $false }

    $hardware = @(Get-NetAdapter -Physical | Where-Object Status -EQ Up | Select-Object -ExpandProperty Name)
    $replacement = $interfaces | Where-Object { $_.Name -in $hardware -and (Test-GuardAdapterHasIPv4Gateway $_) } | Select-Object -First 1
    if (-not $replacement -or (Get-Process -Name 'qemu-system-*' -ErrorAction SilentlyContinue)) { return $false }
    Start-GuardCageProxyIfNeeded -Rebind
    return $true
}

function Test-GuardCageAlive($Route) {
    if (-not $Route -or -not $Route.pid) { return $false }
    $proc = Get-Process -Id $Route.pid -ErrorAction SilentlyContinue
    if (-not $proc -or $proc.Path -ine $Config.MihomoExe -or $proc.StartTime.ToUniversalTime().Ticks -ne $Route.startTicks){return $false}
    $listeners=@(Get-GuardListener $Config.CagePort)
    return $listeners.Count -eq 1 -and $listeners[0].OwningProcess -eq $Route.pid -and $listeners[0].LocalAddress -eq '127.0.0.1'
}

function Get-CageRoute([switch]$IncludeProbeNodes) {
    $listener = Get-GuardListener $Config.CagePort
    if (@($listener).Count -ne 1 -or $listener.LocalAddress -ne '127.0.0.1'){throw 'CageListenerConflict'}
    $owner = Get-CimInstance Win32_Process -Filter "ProcessId=$($listener.OwningProcess)"
    $process = Get-Process -Id $listener.OwningProcess
    if ($owner.ExecutablePath -ine $Config.MihomoExe -or $process.Path -ine $Config.MihomoExe) { throw 'CageListenerConflict' }

    $path = [regex]::Match($owner.CommandLine, '(?:^|\s)-f\s+"?([^"\r\n]+?\.(?:yaml|yml))(?="|\s|$)')
    if (-not $path.Success) { throw 'Cannot locate the running Cage route.' }
    $file = $path.Groups[1].Value
    Assert-LocalPath $file; Assert-NoLink $file; if((Get-Item -LiteralPath $file).Length -gt 16MB){throw 'CageConfigOversize'}
    $bytes = [IO.File]::ReadAllBytes($file)
    $rawYaml = [Text.Encoding]::UTF8.GetString($bytes) -replace "`r`n", "`n"
    foreach($key in 'authentication','proxies','proxy-groups','mode','skip-auth-prefixes','rules'){
        if([regex]::Matches($rawYaml,('(?mi)^'+$key+'[ \t]*:')).Count -ne 1){throw 'UnexpectedCageConfig'}
    }
    # Match only the generated Cage format. Extra accounts must have distinct,
    # explicit IN-USER routes. Reject duplicate users and any general fallback.
    $accounts = [regex]::Match($rawYaml, '(?m)^authentication:\n((?:    - [^\n]+\n?)+)(?=\S|\z)')
    $rules = [regex]::Match($rawYaml, '(?m)^rules:\n    - IN-USER,cage,CAGE\n((?:    - IN-USER,[^\n]+\n)*)    - MATCH,REJECT(?:\n|\z)(?=\S|\z)')
    $group = [regex]::Match($rawYaml, '(?m)^proxy-groups:\n    - name: CAGE\n      proxies:\n        - ([a-z0-9]+)\n      type: select(?:\n|\z)(?=\S|\z)')
    $nodes = [regex]::Match($rawYaml, '(?ms)^proxies:\n(.*?)(?=^\S|\z)').Groups[1].Value
    $invalid = 'Cage does not have the expected residential-only rule structure.'
    if (-not ($accounts.Success -and $rules.Success -and $group.Success -and
        $rawYaml -cmatch '(?m)^mode: rule$' -and $rawYaml -cmatch '(?m)^skip-auth-prefixes: \[\]$')) { throw $invalid }
    $users = @{}
    $auth = $null
    foreach ($line in $accounts.Groups[1].Value.TrimEnd([char]10).Split([char]10)) {
        $item = [regex]::Match($line, '^    - ([''"]?)(([A-Za-z0-9_-]+):[A-Za-z0-9+_=/.-]+)\1$')
        $user = $item.Groups[3].Value
        if (!$item.Success -or $users.ContainsKey($user)) { throw $invalid }
        $users[$user] = $user
        if ($user -ceq 'cage') { $auth = $item.Groups[2].Value }
    }
    if (!$auth) { throw $invalid }
    $users.Remove('cage')
    foreach ($line in $rules.Groups[1].Value.Split([char]10)) {
        if (!$line) { continue }
        $item = [regex]::Match($line, '^    - IN-USER,([A-Za-z0-9_-]+),([A-Za-z0-9_-]+)$')
        $user = $item.Groups[1].Value
        $target = $item.Groups[2].Value
        if (!$item.Success -or $users[$user] -cne $user -or $target -in 'CAGE','DIRECT','PASS','REJECT' -or
            [regex]::Matches($nodes, ('(?m)^    (?:- |  )name: ' + [regex]::Escape($target) + '$')).Count -ne 1) { throw $invalid }
        $users.Remove($user)
    }
    if ($users.Count) { throw $invalid }

    $nodeSections = [regex]::Split($nodes, '(?m)^    - ')
    $exit = @($nodeSections | Where-Object { $_ -match ('(?m)^(?:      )?name: ' + $group.Groups[1].Value + '$') })
    if ($exit.Count -ne 1 -or $exit[0] -notmatch '(?m)^      type: http$') { throw 'Cage does not have one HTTP final exit.' }
    $dialer = [regex]::Match($exit[0], '(?m)^(?:      )?dialer-proxy: ([a-z0-9]+)$')
    if (-not $dialer.Success) { throw 'The Cage final exit is missing its relay.' }
    $front = @($nodeSections | Where-Object { $_ -match ('(?m)^(?:      )?name: ' + $dialer.Groups[1].Value + '$') })
    if ($front.Count -ne 1 -or $front[0] -match '(?m)^      dialer-proxy:'){throw 'The Cage relay is not the expected Hysteria2 hop.'}
    $tcpWorker=$Config.CageTcpUpstreamHash -and $file -ieq (Join-Path $UserRoot 'CageTun\guarded-cage.yaml')
    if($tcpWorker){
        if($front[0].TrimEnd() -cne (Get-GuardCageTcpNode $dialer.Groups[1].Value)){throw 'CageTcpUpstreamInvalid'}
    }elseif($front[0] -notmatch '(?m)^      type: hysteria2$'){throw 'The Cage relay is not the expected Hysteria2 hop.'}
    $sha = [Security.Cryptography.SHA256]::Create()
    try{$hash=([BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '').ToLowerInvariant()}finally{$sha.Dispose()}
    $digest=Get-GuardRouteDigest $front[0] $exit[0]
    $route = @{
        pid = $owner.ProcessId; startTicks = $process.StartTime.ToUniversalTime().Ticks; file = $file; hash = $hash; auth = $auth
        selection = $dialer.Groups[1].Value + '/' + $group.Groups[1].Value
        digest = $digest
    }
    if ($IncludeProbeNodes) {
        $route.frontNode = $front[0].TrimEnd()
        $route.finalNode = $exit[0].TrimEnd()
    }
    return $route
}

function Assert-DesktopPolicies {
    Assert-UrlBlocklistPolicy $EdgeGuardPolicy 'Edge'
    Assert-UrlBlocklistPolicy $ChromeGuardPolicy 'Chrome'
    $machine = Get-Item -LiteralPath 'HKLM:\SOFTWARE\Policies\Claude' -ErrorAction SilentlyContinue
    $effective = if ($machine -and $machine.ValueCount -gt 0) { $machine } else { Get-Item -LiteralPath $CoworkGuardPolicy -ErrorAction SilentlyContinue }
    if (-not $effective -or $effective.GetValue('secureVmFeaturesEnabled') -ne 0) {
        throw 'Cowork must be disabled before using the protected desktop client.'
    }
}

function ConvertFrom-ProtectedLink([string]$Encoded,[string]$App){
    if(!$Encoded -or $Encoded.Length -gt 96000 -or $App -notin 'Desktop','Browser'){throw 'InvalidLink'}
    try{$link=[Text.UTF8Encoding]::new($false,$true).GetString([Convert]::FromBase64String($Encoded))}
    catch{throw 'InvalidLink'}
    $uri=$null
    if(!$link -or $link.Length -gt 20000 -or $link -match '[\p{Cc}"\\]' -or
      ![uri]::TryCreate($link,[UriKind]::Absolute,[ref]$uri) -or !$uri.Host -or $uri.UserInfo){throw 'InvalidLink'}
    if($App -eq 'Desktop'){
        if($link -notmatch '^claude://'){throw 'InvalidLink'}
    }else{
        if($link -notmatch '^https://[a-z0-9.-]+(?::443)?(?:[/?#]|$)' -or $uri.Port -ne 443 -or
            $uri.HostNameType -ne [UriHostNameType]::Dns){throw 'InvalidLink'}
        $name=$uri.IdnHost
        if(!@($GuardedBrowserHosts|Where-Object {$name -eq $_ -or $name.EndsWith('.'+$_,[StringComparison]::OrdinalIgnoreCase)}).Count){throw 'InvalidLink'}
    }
    return $link
}
function Get-ManagedLedger {
    if(!(Test-Path -LiteralPath $LedgerFile -PathType Leaf)){throw 'Disabled'}
    $l=Read-Json $LedgerFile
    if($l.SchemaVersion -ne 1 -or $l.OwnerSid -ne $Config.OwnerSid -or $l.ConfigHash -ne $ConfigHash -or $l.Port -ne $RelayPort -or !$l.Enabled){throw 'RepairRequired'}
    $null=Test-GuardBrowser $l
    return $l
}
function Assert-GuardRoute($Route) {
    $l=Get-ManagedLedger
    if($Route.selection -cne $l.Selection -or $Route.digest -cne $l.Digest){throw 'RouteChanged'}
}

function Assert-ConfiguredCageBinding($Route) {
    if($Config.CageTunInterface){
        Assert-CageTunInterface
        if((Get-GuardCageBinding $Route) -cne $Config.CageTunInterface){throw 'CageTunConfigInvalid'}
        if($Config.CageTcpUpstreamHash -and $Route.file -ine (Join-Path $UserRoot 'CageTun\guarded-cage.yaml')){throw 'CageTcpUpstreamInvalid'}
    }
}
function Assert-Dependencies {
    foreach($f in $Config.CageExe,$Config.MihomoExe,$Config.NodeExe,$LinkExe){
        if(!(Test-Path -LiteralPath $f -PathType Leaf)){throw 'DependencyChanged'}
    }
}
function Assert-AppClosed([string[]]$Paths) {
    $names=@($Paths|ForEach-Object {[IO.Path]::GetFileNameWithoutExtension($_)}|Sort-Object -Unique)
    foreach($app in @(Get-Process -Name $names -ErrorAction SilentlyContinue)){
        if(!$app.Path -or $app.Path -in $Paths -or $app.ProcessName -eq 'Claude'){throw 'CloseManagedApp'}
    }
}
function Get-ClashResponse([string]$Command){
    # Only the signed-off machine installation may be queried by an administrator.
    $canonical=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Mihomo-Kill-Switch\MihomoAppGuard.exe'
    if((Test-GuardAdministrator) -and $ClashGuard -ine $canonical){throw 'UnsupportedClashPath'}
    Assert-NoLink $ClashGuard
    $si=[Diagnostics.ProcessStartInfo]::new($ClashGuard,$Command)
    $si.UseShellExecute=$false
    $si.CreateNoWindow=$true
    $si.RedirectStandardOutput=$true
    $si.WorkingDirectory=Split-Path -Parent $ClashGuard
    $p=[Diagnostics.Process]::Start($si)
    try{
        $read=$p.StandardOutput.ReadToEndAsync()
        if(!$p.WaitForExit(3000)){try{$p.Kill()}catch{};throw 'ClashTimeout'}
        if($p.ExitCode -ne 0){throw 'ClashUnavailable'}
        $j=$read.Result|ConvertFrom-Json
        if($j.Ok -isnot [bool] -or !$j.Ok){throw 'ClashUnavailable'}
        return $j
    }finally{$p.Dispose()}
}
function Assert-ClashCompatible([string[]]$Paths,[switch]$OwnershipOnly){
    $linked=$Config.Linked -and !$OwnershipOnly
    if(!(Test-Path -LiteralPath $ClashGuard -PathType Leaf)){
        if($linked){throw 'ClashMissing'}
        return
    }
    try{
        $reply=Get-ClashResponse '--status'
        $clash=$reply.Status
        if(!$clash){throw 'ClashUnavailable'}
    }catch{if($linked){throw 'ClashUnavailable'};return}
    if($clash.LegacySpecializedPolicy){throw 'ClashClaudeConflict'}
    if($clash.PolicyEnabled -or $clash.RulesActive -or $clash.RulesPresent -gt 0){
        foreach($entry in @($clash.Identities)){
            if($entry.PackageFamily -eq $GuardFamily -or ($entry.Path -and ($entry.Path -in $Paths -or $entry.Path -match '\\WindowsApps\\Claude_[^\\]+\\' -or $entry.Path -match '\\(?:cowork-svc|claude)\.exe$'))){
                throw 'ClashClaudeConflict'
            }
        }
        if(@($clash.OwnershipConflicts|Where-Object {$_}).Count){throw 'ClashClaudeConflict'}
        if($clash.Proxy.Port -eq $RelayPort -or $clash.Proxy.Port -eq $Config.CagePort){throw 'ClashPortConflict'}
    }
    if($linked){
        if($clash.StrictExit -isnot [bool]){throw 'ClashUnavailable'}
        if($clash.StrictExit -and $clash.StrictState -ne 'Ready'){throw 'ClashIsolated'}
        try{$reply=Get-ClashResponse '--mode-interlock-status'}catch{throw 'ClashUnavailable'}
        $st=if($reply.Status){$reply.Status}else{$reply}
        if($st.LegacySpecializedPolicy){throw 'ClashClaudeConflict'}
        if($st.Mode -notin 'global','rule' -or $st.ProtectionReady -isnot [bool] -or !$st.ProtectionReady -or $st.Held -isnot [bool] -or $st.Held){throw 'ClashNotReady'}
    }
}
function Assert-GuardFiles($Ledger) {
    Assert-Dependencies
    if(Compare-Object ([string[]]$Ledger.Paths) ([string[]](Get-GuardPaths ($GuardBrowser -in $Ledger.Paths) $Ledger.Paths))){throw 'ApplicationUpdated'}
    foreach($file in $Ledger.Files){
        if(!(Test-Path -LiteralPath $file.Path -PathType Leaf) -or (Get-FileHash -LiteralPath $file.Path).Hash -ne $file.Hash){throw 'DependencyChanged'}
    }
}
function Assert-Protections([switch]$Fast) {
    $l=Get-ManagedLedger
    if((Get-FileHash -LiteralPath $GuardConfig).Hash -ne $ConfigHash){throw 'ConfigurationChanged'}
    if(!$Fast){Assert-GuardFiles $l}
    try{
        Import-GuardFilter
        $verified=[DesktopProtectionFilter]::Verify([string[]]$l.Paths,[uint16]$RelayPort,$Config.NodeExe,$Config.MihomoExe,[uint16]$Config.CagePort,$Config.CageExe)
    }catch{throw 'RuleReadbackFailed'}
    if(!$verified){throw 'RulesMissing'}
    try{Assert-DesktopPolicies}catch{throw 'DesktopPolicyChanged'}
    if(!$Fast){Assert-ClashCompatible $l.Paths}
}
function Get-GuardMonitorReply($Route,[string]$Review,[switch]$Fast){
    $reply='checked'
    if($Review){
        if($Review -cnotmatch '^review:([1-9][0-9]{0,14})$'){throw 'RelayResponseInvalid'}
        $reply='reviewed:'+$Matches[1]
        $Fast=$false
    }
    Assert-Protections -Fast:$Fast
    if(!$Fast){
        $actual=Get-CageRoute
        Assert-GuardRoute $actual
        Assert-ConfiguredCageBinding $actual
        if($actual.pid -ne $Route.pid -or $actual.startTicks -ne $Route.startTicks -or $actual.hash -cne $Route.hash){throw 'RouteChanged'}
    }
    if(!(Test-GuardCageAlive $Route)){throw 'CageUnavailable'}
    if($Config.Linked -and $Fast){Assert-ClashCompatible (Get-ManagedLedger).Paths}
    return $reply
}
# Only an already running linked session may recover. Invoke-GuardRelay closes
# its child before control returns here. Never relaunch Cage or an application.
function Invoke-GuardMonitorLoop($Route,$StopEvent) {
    $delay=0
    while(!$StopEvent.WaitOne($delay)){
        try{
            if($delay){
                # Avoid a full disk and filter check on every poll while Clash is off.
                Assert-ClashCompatible (Get-ManagedLedger).Paths
                $null=Get-GuardMonitorReply $Route ''
                if($StopEvent.WaitOne(0)){return}
            }
            $delay=0
            Invoke-GuardRelay $Route $StopEvent
            return
        }catch{
            if(!$Config.Linked -or $_.Exception.GetBaseException().Message -cnotin 'ClashNotReady','ClashIsolated','ClashUnavailable'){throw}
            $delay=[Math]::Min(8000,[Math]::Max(2000,2*$delay))
        }
    }
}
function Test-RelayOwner {
    $listen=@(Get-GuardListener $RelayPort)
    if($listen.Count -ne 1 -or $listen[0].LocalAddress -ne '127.0.0.1'){return $false}
    $proc=Get-CimInstance Win32_Process -Filter "ProcessId=$($listen[0].OwningProcess)"
    $module=Join-Path $InstallDir 'relay.cjs'
    $expected='^\s*"?'+[regex]::Escape($Config.NodeExe)+'"?\s+"'+[regex]::Escape($module)+'"\s*$'
    return ($proc.ExecutablePath -ieq $Config.NodeExe -and $proc.CommandLine -match $expected)
}
function Get-RelayStatus {
    if(!(Test-RelayOwner)){throw 'RelayOwnerUnknown'}
    $r=[Net.HttpWebRequest]::Create("$RelayUrl/.well-known/cdp-v1")
    $r.Proxy=$null
    $r.Timeout=2000
    $r.ReadWriteTimeout=2000
    $r.AllowAutoRedirect=$false
    $res=$r.GetResponse()
    try{
        if($res.ContentLength -lt 1 -or $res.ContentLength -gt 4096){throw 'RelayResponseInvalid'}
        $reader=[IO.StreamReader]::new($res.GetResponseStream())
        try{$state=$reader.ReadToEnd()|ConvertFrom-Json}finally{$reader.Dispose()}
    }finally{$res.Dispose()}
    if($state.SchemaVersion -ne 1 -or $state.ConfigHash -cne $ConfigHash -or $state.State -notin @('Checking','Ready','Isolated','Fault') -or $state.Reason -cnotmatch '^[A-Za-z]{2,64}$'){throw 'RelayResponseInvalid'}
    return $state
}
function Assert-RelayReady([switch]$WaitForRecheck) {
    $wait=[Diagnostics.Stopwatch]::StartNew()
    do {
        Assert-Protections
        $route=Get-CageRoute
        Assert-GuardRoute $route
        Assert-ConfiguredCageBinding $route
        $status=Get-RelayStatus
        $rechecking=$status.State -eq 'Checking' -or
            ($status.State -eq 'Isolated' -and $status.Reason -cin 'ProbeTimeout','Expired')
        if(!$WaitForRecheck -or !$rechecking -or $wait.Elapsed.TotalSeconds -ge 10){
            Assert-RelaySnapshot $status $route
            return $status
        }
        Start-Sleep -Milliseconds 350
    }while($true)
}
function Assert-RelaySnapshot($status,$route) {
    if($status.State -ne 'Ready' -or $status.CagePid -ne $route.pid -or $status.RouteHash -cne $route.hash -or
       [DateTimeOffset]::Parse($status.CheckedUtc) -gt [DateTimeOffset]::UtcNow -or
       [DateTimeOffset]::Parse($status.ValidUntilUtc) -gt [DateTimeOffset]::Parse($status.CheckedUtc).AddSeconds($Config.ValidSeconds) -or
       [DateTimeOffset]::Parse($status.ValidUntilUtc) -le [DateTimeOffset]::UtcNow){throw 'RouteNotReady'}
}
function Start-GuardMonitor([switch]$StartOnly,[switch]$DeferReadinessValidation) {
    $starter=$null
    if(Get-GuardListener $RelayPort){
        if(!(Test-RelayOwner)){throw 'RelayPortConflict'}
    }else{
        $watch=Join-Path $InstallDir 'Watch.ps1'
        $starter=Start-Process -WindowStyle Hidden -FilePath $ShellExe -ArgumentList ('-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "{0}"' -f $watch) -WorkingDirectory $InstallDir -PassThru
    }
    if ($StartOnly) { return }
    $deadline=[DateTime]::UtcNow.AddSeconds([Math]::Min(180,$Config.CheckSeconds*$Config.RecoveryMatches+35))
    while ([DateTime]::UtcNow -lt $deadline) {
        try{$s=Get-RelayStatus}catch{
            if($starter -and $starter.HasExited){
                Assert-Protections
                try{$actual=Get-CageRoute}catch{throw 'CageUnavailable'}
                Assert-GuardRoute $actual
                throw 'MonitorStartFailed'
            }
            Start-Sleep -Milliseconds 250
            continue
        }
        if($s.State -eq 'Ready'){
            if ($DeferReadinessValidation) { return $s }
            return (Assert-RelayReady)
        }
        # A previous timeout is a live isolation state. Give the existing monitor
        # time to retry, while continuing to fail closed until it attests Ready.
        if ($s.State -eq 'Fault' -or ($s.State -eq 'Isolated' -and $s.Reason -notin 'ProbeTimeout','Recovering','Expired')) { throw $s.Reason }
        Start-Sleep -Milliseconds 250
    }
    throw 'VerificationTimedOut'
}
function Stop-GuardMonitor {
    Assert-InstallPath
    if(Test-GuardAdministrator){throw 'OrdinaryUserRequired'}
    $event=$null
    try{$event=[Threading.EventWaitHandle]::OpenExisting('Local\ClaudeDesktopProtection.Stop');[void]$event.Set()}
    catch [Threading.WaitHandleCannotBeOpenedException] {}
    finally{if($event){$event.Dispose()}}
    # An invalid config must not prevent the owner from stopping their own session monitor.
    # Disable.ps1 separately checks the protected manifest's port before removing WFP rules.
    try{$watch=[Threading.Mutex]::OpenExisting('Local\ClaudeDesktopProtection.Watch')}
    catch [Threading.WaitHandleCannotBeOpenedException]{return}
    try{
        try{$done=$watch.WaitOne(15000)}catch [Threading.AbandonedMutexException]{$done=$true}
        if(!$done){throw 'RelayStillRunning'}
        $watch.ReleaseMutex()
    }finally{$watch.Dispose()}
}

# Elevated changes are confined to the configured owner's loaded hive. The
# receipt lives beside the protected ledger, never in a user-writable profile.
function Sync-OwnerPolicies([string]$Sid,[switch]$Remove){
    if(!(Test-GuardAdministrator)){throw 'AdministratorRequired'}
    $owner=[Security.Principal.SecurityIdentifier]::new($Sid)
    if(!$owner.IsAccountSid() -or $owner.Value -cne $Sid){throw 'InvalidOwner'}
    $file=Join-Path $GuardRoot 'owner-policies.json'
    Assert-NoLink $file
    $record=@{OwnerSid=$Sid;Values=@()}
    if(Test-Path -LiteralPath $file){
        $record=Read-Json $file
        if($record.OwnerSid -cne $Sid){throw 'OwnerMismatch'}
    }elseif($Remove){return}
    $profile=[Microsoft.Win32.Registry]::Users.OpenSubKey($Sid,$true)
    if(!$profile){throw 'OwnerHiveUnavailable'}
    $stores=@($EdgeGuardPolicy,$ChromeGuardPolicy,$CoworkGuardPolicy)
    try{
        foreach($store in $stores){
            $name=$store.Substring(6)
            $key=if($Remove){$profile.OpenSubKey($name,$true)}else{$profile.CreateSubKey($name)}
            if(!$key){continue}
            try{
                $vm=$store -eq $CoworkGuardPolicy
                $rows=@($record.Values|Where-Object {$_.Store -eq $store})
                if($Remove){
                    foreach($row in $rows){
                        if($vm){
                            if($row.Key -cne 'secureVmFeaturesEnabled'){throw 'InvalidPolicyReceipt'}
                        }elseif($row.Key -notmatch '^[1-9]\d{0,2}$|^1000$' -or $row.Value -notin $GuardedBrowserHosts){throw 'InvalidPolicyReceipt'}
                        if($row.Key -notin $key.GetValueNames()){continue}
                        $kind=if($vm){'DWord'}else{'String'}
                        if($key.GetValueKind($row.Key).ToString() -ne $kind -or $key.GetValue($row.Key) -cne $row.Value){continue}
                        if($vm -and $row.Had){$key.SetValue($row.Key,[int]$row.Prior,'DWord')}
                        else{$key.DeleteValue($row.Key,$false)}
                    }
                    continue
                }
                $targets=if($vm){0}else{$GuardedBrowserHosts}
                foreach($target in $targets){
                    $slots=@($key.GetValueNames())
                    if($vm){
                        $slot='secureVmFeaturesEnabled'
                        if($slot -in $slots){
                            if($key.GetValueKind($slot).ToString() -ne 'DWord'){throw 'UnsupportedPolicyType'}
                            if($key.GetValue($slot) -eq 0){continue}
                        }
                        $kind='DWord'
                    }else{
                        if(@($slots|Where-Object {$_ -match '^\d+$' -and $key.GetValue($_) -eq $target}).Count){continue}
                        $slot=[string](1..1000|Where-Object {[string]$_ -notin $slots}|Select-Object -First 1)
                        if(!$slot){throw 'NoPolicySlots'}
                        $kind='String'
                    }
                    $saved=@($rows|Where-Object {$_.Key -eq $slot})
                    if($saved.Count){
                        if($saved[0].Value -cne $target -or $key.GetValue($slot) -ne $saved[0].Prior){throw 'UserPolicyChanged'}
                    }else{
                        $record.Values+=@(@{Store=$store;Key=$slot;Value=$target;Had=($slot -in $slots);Prior=$key.GetValue($slot)})
                        Write-JsonAtomic $file $record
                    }
                    $key.SetValue($slot,$target,[Microsoft.Win32.RegistryValueKind]$kind)
                }
            }finally{$key.Dispose()}
        }
        if($Remove){[IO.File]::Delete($file)}
    }finally{$profile.Dispose()}
}

function Test-PackagedClaudeHandler([string]$Command){
    $base=[regex]::Escape([Environment]::GetFolderPath('ProgramFiles'))
    return $Command -match ('^"'+$base+'\\WindowsApps\\Claude_\d+\.\d+\.\d+\.\d+_x64__pzs8sxrjxfjjc\\app\\Claude\.exe" (?:-- )?"%1"\z')
}
