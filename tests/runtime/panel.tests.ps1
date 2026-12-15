#Requires -Version 5.1
# Unit tests only. No UI, actual installer, protection scripts, services or network.
$ErrorActionPreference = 'Stop'
$src = Join-Path (Split-Path (Split-Path $PSScriptRoot)) 'src'
$panel = [IO.File]::ReadAllText((Join-Path $src 'DesktopPanel.cs'))
$view = [IO.File]::ReadAllText((Join-Path $src 'PanelView.cs'))
$launch = [IO.File]::ReadAllText((Join-Path $src 'Open.ps1'))
$check = [regex]::Match($launch, '(?s)if\(\$App -eq ''MaintenanceCheck''\)\{(.*?)\n    \}')
if (!$check.Success -or $check.Groups[1].Value -notmatch 'Assert-AppClosed' -or
    $check.Groups[1].Value -notmatch 'exit 0' -or $check.Groups[1].Value -match 'Stop-GuardMonitor|Start-GuardMonitor|Remove|Start-Process') {
    throw 'Maintenance preflight must only check that managed applications are closed.'
}
if ($panel -notmatch 'MessageBoxButtons.YesNo,MessageBoxIcon.Warning,\s*MessageBoxDefaultButton.Button2\) != DialogResult.Yes' -or
    $panel.IndexOf('-App MaintenanceCheck') -lt 0 -or $panel.IndexOf('-App MaintenanceCheck') -gt $panel.IndexOf('-App Stop') -or
    $panel.IndexOf('-App Stop') -gt $panel.IndexOf('RunScript("Disable.ps1"') -or
    $panel -notmatch 'RunScript\("Open.ps1", "-App Browser"\)') { throw 'Unsafe maintenance or browser wiring.' }

if ($view -match 'AcceptButton = OpenButton' -or $view -notmatch 'FirefoxDetailsItem.Visible = installed' -or
    $panel -notmatch '(?s)if \(!migrate && !repair && InspectMaintenance\(\)\.HasProtection\).*?RunScript\("Open.ps1","-App Relay -StartOnly"\).*?return;') {
    throw 'Existing protection must retry the relay without applying rules, and Enter must not launch Claude.'
}
# Compile the exact panel and view, without starting either. Version metadata is simulated
# separately so this fixture never reads the user's Firefox or copies any executables.
$refs = @('System.dll','System.Core.dll','System.Web.Extensions.dll','System.Drawing.dll','System.Windows.Forms.dll')
Add-Type -WarningAction SilentlyContinue -TypeDefinition ('using System.Drawing;' + [Environment]::NewLine + $panel + [Environment]::NewLine +
    $view.Substring($view.IndexOf('internal sealed class PanelView'))) -ReferencedAssemblies $refs
$model = $panel.Substring($panel.IndexOf('internal sealed class PanelMaintenance'))
$checks = @'
using System;
using System.IO;
namespace Fixture {
    internal static class FileVersionInfo {
        public static VersionInfo GetVersionInfo(string path) {
            if (Path.GetFileName(path)!="firefox.exe" || !File.Exists(path)) throw new IOException("Invalid path");
            return new VersionInfo();
        }
        internal sealed class VersionInfo { public string ProductVersion = "153.9.0"; }
    }
    public static class PanelTests {
        static int count, disables;
        static string opened;
        static void Check(bool pass, string reason) {
            if (!pass) throw new Exception(reason);
            count++;
        }
        static void Reject(Action operation, string reason) {
            try { operation(); }
            catch (InvalidOperationException) { count++; return; }
            throw new Exception(reason);
        }
        public static int Run() {
            string root=Path.Combine(Path.GetTempPath(),"cdp-panel-"+Guid.NewGuid().ToString("N"));
            string data=Path.Combine(root,"data"), folder=Path.Combine(root,"Browser");
            string marker=Path.Combine(data,"browser.owner"), backup=Path.Combine(data,"before-firefox.json");
            string ledger=Path.Combine(data,"protection.json"), dist=Path.Combine(folder,"distribution");
            string exe=Path.Combine(folder,"firefox.exe"), policy=Path.Combine(dist,"policies.json");
            Func<PanelMaintenance> inspect=()=>PanelMaintenance.Inspect(root,data);
            Action remove=()=>{disables++;File.Delete(ledger); File.Delete(backup);};
            Action<string> setup=verb=>opened=verb;
            Directory.CreateDirectory(data);
            try {
                Check(inspect().Browser==PanelMaintenance.BrowserState.Absent, "Absent browser");
                PanelMaintenance.Continue(true,false,inspect,remove,setup);
                Check(opened=="--firefox" && disables==0, "Optional browser wizard");
                opened=null;
                File.WriteAllText(ledger,"test");
                Reject(()=>PanelMaintenance.Continue(false,false,inspect,remove,setup),"No implicit disable");
                Reject(()=>PanelMaintenance.Continue(true,false,inspect,remove,setup),"No implicit Firefox disable");
                Check(opened==null && disables==0, "Decline preserved protection");
                PanelMaintenance.Continue(true,true,inspect,remove,setup);
                Check(opened=="--firefox" && disables==1, "Opt-in maintenance");
                opened=null;
                Directory.CreateDirectory(dist);
                File.WriteAllText(exe,"fixture");
                File.WriteAllText(policy,"fixture");
                Check(!inspect().CanMaintain(true), "No takeover of unowned browser");
                File.WriteAllText(marker,"invalid");
                Check(inspect().Browser==PanelMaintenance.BrowserState.Incomplete, "Reject wrong marker");
                File.WriteAllText(marker,"9282FE68-5E0F-444B-9ABC-EAA559C3894F");
                Check(inspect().Browser==PanelMaintenance.BrowserState.Installed &&
                      inspect().ButtonText.Contains("153.9.0"), "Installed browser version");
                File.WriteAllText(ledger,"test"); File.WriteAllText(backup,"test");
                Reject(()=>PanelMaintenance.Continue(true,true,inspect,remove,setup),"Prevent duplicate install");
                Reject(()=>PanelMaintenance.Continue(false,true,inspect,()=>{throw new InvalidOperationException("CloseManagedApp");},setup),"Running apps");
                Check(opened==null && disables==1 && File.Exists(ledger), "No change on refusal");
                Reject(()=>PanelMaintenance.Continue(false,true,inspect,()=>{},setup),"Ledger still present");
                Check(opened==null,"No wizard on partial disable");
                PanelMaintenance.Continue(false,true,inspect,remove,setup);
                Check(opened=="--configure" && disables==2, "Configure only after disable");
                opened=null;
                File.WriteAllText(backup,"pending");
                Reject(()=>PanelMaintenance.Continue(false,true,inspect,remove,setup),"Pending restore");
                Check(disables==2 && opened==null, "No mutation on pending restore");
                File.Delete(backup);
                PanelMaintenance.Continue(false,false,inspect,remove,setup);
                Check(opened=="--configure" && disables==2,"Ordinary settings");
                File.Delete(policy);
                Check(inspect().Browser==PanelMaintenance.BrowserState.Incomplete, "Missing policy");
                Check(inspect().CanMaintain(false) && !inspect().CanMaintain(true), "Missing policy uses configuration, not reinstall");
                File.WriteAllText(ledger,"active");
                Check(!inspect().CanMaintain(false), "Missing policy never allows clearing active rules");
                File.Delete(ledger);
                File.Delete(exe);
                Directory.CreateDirectory(exe);
                Check(inspect().Browser==PanelMaintenance.BrowserState.Unknown && !inspect().CanMaintain(true),"File type mismatch");
                return count;
            } finally {
                if (Directory.Exists(exe)) Directory.Delete(exe);
                foreach(var f in new[]{ledger,backup,marker,policy,exe}) File.Delete(f);
                foreach(var d in new[]{dist,folder,data,root}) if (Directory.Exists(d)) Directory.Delete(d);
            }
        }
    }
'@
Add-Type -TypeDefinition ($checks + [Environment]::NewLine + $model + '}') -ReferencedAssemblies $refs
"PASS $([Fixture.PanelTests]::Run()) panel maintenance checks"

$parseErrors = $null
$common = [Management.Automation.Language.Parser]::ParseFile((Join-Path $src 'Common.ps1'), [ref]$null, [ref]$parseErrors)
if ($parseErrors) { throw 'Could not parse Common.ps1.' }
$monitor = $common.Find({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Start-GuardMonitor'
}, $false)
. ([scriptblock]::Create($monitor.Extent.Text))
$RelayPort = 19447
$Config = @{CheckSeconds = 8; RecoveryMatches = 2}
$script:readinessChecks = 0
function Get-GuardListener { $true }
function Test-RelayOwner { $true }
function Get-RelayStatus { [pscustomobject]@{State = 'Ready'} }
function Assert-RelayReady { $script:readinessChecks++; Get-RelayStatus }
function Start-Sleep { throw 'A ready relay must not incur a polling delay.' }

if ((Start-GuardMonitor).State -ne 'Ready' -or $script:readinessChecks -ne 1) {
    throw 'The warm relay must immediately validate readiness exactly once.'
}
function Get-RelayStatus { throw 'The background start must not wait for relay status.' }
Start-GuardMonitor -StartOnly
if ($script:readinessChecks -ne 1) { throw 'The background start must leave readiness to the monitor.' }
'PASS warm relay and background start checks'

foreach($functionName in 'Get-GuardCageTcpNode','Assert-NoLink'){
    $node=$common.Find({
        param($definition)
        $definition -is [Management.Automation.Language.FunctionDefinitionAst] -and $definition.Name -eq $functionName
    }, $false)
    . ([scriptblock]::Create($node.Extent.Text))
}
$UserRoot=Join-Path ([IO.Path]::GetTempPath()) ('cdp-tcp-test-'+[guid]::NewGuid().ToString('n'))
[void][IO.Directory]::CreateDirectory($UserRoot)
$inputFile=Join-Path $UserRoot 'CageTcpUpstream.json'
try{
    $fixture=@{server='192.0.2.4';port=443;uuid='af37a67f-5a8f-43cd-ad87-732e4a38e707'
        servername='example.invalid';publicKey=('a'*43);shortId='a4';mlkem=$false;fingerprint='chrome'}
    $fixture|ConvertTo-Json -Compress|Set-Content -LiteralPath $inputFile -Encoding ASCII
    $Config.CageTcpUpstreamHash=(Get-FileHash -LiteralPath $inputFile).Hash
    $out=Get-GuardCageTcpNode 'front01' $fixture.server
    if($out -notmatch 'type: vless' -or $out -notmatch 'tls: true' -or
        $out -notmatch 'network: tcp' -or $out -match 'skip-cert-verify|dialer-proxy'){throw 'Invalid TCP route format'}
    foreach($failure in 'ChangedAddress','ChangedFile'){
        $server='192.0.2.5'
        if($failure -eq 'ChangedFile'){Add-Content -LiteralPath $inputFile -Value ' ';$server=$fixture.server}
        try{Get-GuardCageTcpNode 'front01' $server;throw 'Unexpected pass'}
        catch{if($_.Exception.Message -cne 'CageTcpUpstreamInvalid'){throw}}
    }
    'PASS sealed TCP hop, fixed address and verified encryption checks'
}finally{
    if(Test-Path -LiteralPath $inputFile){[IO.File]::Delete($inputFile)}
    [IO.Directory]::Delete($UserRoot)
}

$lifecycle=[Management.Automation.Language.Parser]::ParseFile("$src\DesktopLifecycle.ps1",[ref]$null,[ref]$null)
$nodes=$lifecycle.FindAll({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -in 'Get-DedicatedFirefox','Close-DedicatedFirefox'},$false)
if($nodes.Count -ne 2){throw 'Missing dedicated browser routines'}
foreach($node in $nodes){. ([scriptblock]::Create($node.Extent.Text))}
$GuardBrowser='X:\Fixture\Browser\firefox.exe'
$session=4
function New-FixtureWindow($Path,$SessionId,$Handle){
 $window=[pscustomobject]@{Path=$Path;SessionId=$SessionId;MainWindowHandle=[IntPtr]$Handle;Closed=$false}
 $window|Add-Member -MemberType ScriptMethod -Name CloseMainWindow -Value {$this.Closed=$true;return $true}
 return $window
}
$windows=@((New-FixtureWindow $GuardBrowser 4 7),(New-FixtureWindow $GuardBrowser 9 10),(New-FixtureWindow 'X:\Firefox\firefox.exe' 4 42))
function Get-Process([string]$Name){
 if($Name -ne 'firefox'){throw 'Unexpected process query'}
 $windows|Where-Object {!$_.Closed}
}
Close-DedicatedFirefox
if(!$windows[0].Closed -or $windows[1].Closed -or $windows[2].Closed){throw 'Browser scope changed'}
'PASS only the dedicated Firefox in the current session was asked to close'
