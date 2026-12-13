using System;
using System.IO;
using System.Diagnostics;
using System.Text;

internal enum BrowserState { DesktopOnly, Installed, Incomplete, Other }

internal static class Browser {
    internal static readonly string Folder=Install.InRoot("Browser");
    internal static readonly string Executable=Path.Combine(Folder,"firefox.exe");
    static readonly string Marker=Install.InData("browser.owner");
    static readonly string Dist=Path.Combine(Folder,"distribution");
    static readonly string Policy=Path.Combine(Dist,"policies.json");

    internal static BrowserState Classify(bool marker, bool folder, bool executable, bool policy, bool priorPolicy) {
        if(!marker && !folder && !executable && !policy && !priorPolicy)return BrowserState.DesktopOnly;
        if(!marker)return BrowserState.Other;
        return folder && executable && policy?BrowserState.Installed:BrowserState.Incomplete;
    }
    internal static BrowserState Inspect() {
        bool marker=Guard.Exists(Marker), folder=Guard.Exists(Folder);
        if(marker)Owned();
        if(folder)Guard.Trusted(Folder,true);
        if(Guard.Exists(Dist))Guard.Trusted(Dist,true);
        bool binary=Guard.Exists(Executable), policy=Guard.Exists(Policy);
        if(binary)Guard.Trusted(Executable,false);
        if(policy)Guard.Trusted(Policy,false);
        return Classify(marker,folder,binary,policy,Guard.Exists(Install.InData("before-firefox.json")));
    }
    internal static bool Changing(string operation){
        return operation=="--firefox-msi" || operation=="--remove-firefox";
    }
    internal static bool ProtectionRecorded { get { return Guard.Exists(Install.InData("protection.json")); } }
    internal static bool PolicyBackup { get { return Guard.Exists(Install.InData("before-firefox.json")); } }

    internal static bool Configuring(string op) {
        return op=="--configure" || op=="--configure-file" || op=="--restore-config";
    }

    // This is guidance only. The elevated worker must still check WFP before writing.
    internal static string PauseAdvice(string task) {
        return "检测到专项保护记录。仅停止中继不会解除保护。\r\n\r\n如需"+task+
            "，请先保存工作，退出 Claude 和专用 Firefox，再到保护面板选择「停用保护」。停用期间应用可能直连，请勿启动受管应用。"+
            (task=="卸载程序"?"":"完成后请重新「启用或修复保护」。");
    }
    internal static string Describe(BrowserState state,string version) {
        switch(state) {
            case BrowserState.DesktopOnly: return "未安装专用 Firefox。仅使用桌面保护时无需安装。";
            case BrowserState.Installed: return "已安装专用 Firefox"+(String.IsNullOrEmpty(version)?"":" "+version)+"。";
            case BrowserState.Incomplete: return "专用 Firefox 组件不完整。请在维护向导中移除本项目的残余组件，再用官方 ESR x64 MSI 重新安装。";
            default: return "浏览器目录或策略缺少归属记录。请先核对文件来源，勿覆盖、删除或接管现有文件。";
        }
    }
    internal static string Describe(BrowserState state) {
        return Describe(state,state==BrowserState.Installed ? Discovery.Describe(Executable) : "");
    }
    internal static string InstalledAdvice(string version,bool enabled) {
        return Describe(BrowserState.Installed,version)+"无需重复安装。\r\n"+
            (enabled ? "请在保护面板确认中继就绪，选择「打开专用 Firefox」。如需更换版本，请先停用保护，再从维护向导移除专用 Firefox。" :
                       "请先在保护面板「启用或修复保护」，待中继就绪后选择「打开专用 Firefox」。如需更换版本，请在维护向导中移除专用 Firefox。");
    }
    internal static void ConfirmMaintenance(string operation, BrowserState state, bool enabled, bool backup) {
        Guard.Require(!enabled,PauseAdvice(Configuring(operation)?"更改配置":operation=="--uninstall"?"卸载程序":"维护专用 Firefox"));
        Guard.Require(!backup,"仍有未恢复的专用 Firefox 策略备份。请先在保护面板完成「停用保护」。若备份仍在，请保留备份并检查策略恢复情况，勿手动删除。");
        if(state==BrowserState.Other)throw new InvalidOperationException(Describe(state,""));
        if(operation=="--firefox-msi" && state!=BrowserState.DesktopOnly)
            throw new InvalidOperationException(Describe(state,"")+(state==BrowserState.Installed?"无需重复安装。需要更换版本时，请先在维护向导中移除本项目的浏览器组件。":""));
        if(operation=="--remove-firefox")
            Guard.Require(state!=BrowserState.DesktopOnly,"此安装仅保护桌面，无需移除 Firefox。");
    }
    internal static void Preflight(string op) {
        if(ProtectionRecorded)ConfirmMaintenance(op,BrowserState.DesktopOnly,true,false);
        BrowserState state=Inspect();
        ConfirmMaintenance(op,state,false,PolicyBackup);
        if(Configuring(op)) {
            // A missing policy may be safely recreated for a verified owned binary.
            if(state==BrowserState.Incomplete && !Guard.Exists(Executable))
                throw new InvalidOperationException(Describe(state));
            if(state==BrowserState.Installed)CheckPolicy(PolicyFor(ConfiguredPort()));
        }
    }

    // PowerShell input is constant. The untrusted name is passed as a data value, never interpolated into a command.
    static void Mozilla(string path, bool msi) {
        Guard.Trusted(path,false);
        string check=@"
$ErrorActionPreference='Stop'
$s=Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $env:CDP_SETUP_ARTIFACT
if($s.Status -ne 'Valid' -or $s.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false) -cne 'Mozilla Corporation'){exit 1}
if($env:CDP_SETUP_MSI -eq '1'){
 $installer=New-Object -ComObject WindowsInstaller.Installer
 $db=$installer.OpenDatabase($env:CDP_SETUP_ARTIFACT,0)
 $view=$db.OpenView(""SELECT Value FROM Property WHERE Property='ProductName'"")
 $view.Execute()
 $name=$view.Fetch().StringData(1)
 if($name -notmatch '^(Mozilla )?Firefox\b' -or $name -notmatch 'ESR' -or $db.SummaryInformation(0).Property(7) -notmatch '^x64;'){exit 2}
 $view=$db.OpenView(""SELECT Value FROM Property WHERE Property='ProductCode'"")
 $view.Execute()
 $code=$view.Fetch().StringData(1)
 if(!$code -or $installer.ProductState($code) -ge 1){exit 3}
}
exit 0";
        string sys=Environment.SystemDirectory;
        string ps=Path.Combine(sys,@"WindowsPowerShell\v1.0\powershell.exe");
        var start=new ProcessStartInfo(ps,"-NoProfile -NonInteractive -EncodedCommand "+Convert.ToBase64String(Encoding.Unicode.GetBytes(check)));
        start.UseShellExecute=false; start.CreateNoWindow=true; start.WorkingDirectory=sys;
        start.EnvironmentVariables["PSModulePath"]=Path.Combine(Path.GetDirectoryName(ps),"Modules");
        start.EnvironmentVariables["PATH"]=sys+";"+Path.GetDirectoryName(ps);
        start.EnvironmentVariables["CDP_SETUP_ARTIFACT"]=path;
        start.EnvironmentVariables["CDP_SETUP_MSI"]=msi?"1":"0";
        using(var p=Process.Start(start)){
            Guard.Require(p.WaitForExit(90000),"验证 Mozilla 文件超时，已停止维护。");
            Guard.Require(p.ExitCode!=3,"该 MSI 产品已登记或产品标识无效。为避免接管个人浏览器，已停止。请先核实 Windows 中已有 Firefox 安装。");
            Guard.Require(p.ExitCode==0,"未能确认 Mozilla Corporation 有效签名或 Firefox ESR 产品属性，已停止维护。");
        }
    }
    static void Run(string exe,string args) {
        var info=new ProcessStartInfo(exe,args) { UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=Environment.SystemDirectory };
        using(var child=Process.Start(info)) {
            child.WaitForExit();
            if(child.ExitCode==3010){Program.PendingReboot=true;return;}
            Guard.Require(child.ExitCode==0, "Mozilla 维护操作未完成，返回 "+child.ExitCode+"。请检查安装日志及相关进程。");
        }
    }
    static void Owned() {
        Guard.Trusted(Marker,false);
        Guard.Require(File.ReadAllText(Marker)==Receipt.Identity,"未发现可验证的专用浏览器归属记录。");
        if(Guard.Exists(Folder)) Guard.Trusted(Folder,true);
    }
    // Never recursively remove an interrupted deployment. Only the installer's
    // own empty reservation can be released automatically after MSI failure.
    internal static bool ReleaseEmpty(string folder,string marker,Action<string,bool> verify) {
        verify(marker,false);
        Guard.Require(File.ReadAllText(marker)==Receipt.Identity,"浏览器归属记录不符。");
        if(Guard.Exists(folder)) {
            verify(folder,true);
            Guard.RemoveIfEmpty(folder);
        }
        if(Guard.Exists(folder))return false;
        File.Delete(marker);
        return true;
    }
    static int ConfiguredPort(){
        return Guard.Exists(Install.Config)?Settings.Load(Install.Config).RelayPort:18447;
    }
    internal static void Deploy(string msi) {
        Guard.Require(!Guard.Exists(Folder) && !Guard.Exists(Marker),"已有浏览器或部署未完成。请先在维护向导移除本项目的专用浏览器。");
        Guard.Require(Path.GetExtension(msi).Equals(".msi",StringComparison.OrdinalIgnoreCase) &&
          System.Text.RegularExpressions.Regex.IsMatch(msi,@"^[A-Za-z]:\\") && File.Exists(msi) && (File.GetAttributes(msi)&FileAttributes.ReparsePoint)==0,
          "请提供有效的本地 Mozilla Firefox ESR x64 MSI。");
        string copy=Guard.RandomChild(Install.Root)+".msi";
        try {
            using(var input=File.OpenRead(msi))
            using(var output=new FileStream(copy,FileMode.CreateNew,FileAccess.Write,FileShare.None)){
                Guard.Require(input.Length>0 && input.Length<512L*1024*1024,"MSI 大小超出范围。");
                input.CopyTo(output);
            }
            Guard.ProtectOwnedFile(copy);
            Mozilla(copy,true);
            Guard.WriteNew(Marker,Receipt.Identity);
            try {
                Guard.NewFolder(Folder);
                Run(Path.Combine(Environment.SystemDirectory,"msiexec.exe"),
                "/i \""+copy+"\" /quiet /norestart INSTALL_DIRECTORY_PATH=\""+Folder+"\" PREVENT_REBOOT_REQUIRED=true DESKTOP_SHORTCUT=false START_MENU_SHORTCUT=false TASKBAR_SHORTCUT=false REMOVE_DISTRIBUTION_DIR=false INSTALL_MAINTENANCE_SERVICE=false");
                Guard.Trusted(Folder,true);
                Mozilla(Executable,false);
                Settings.Dependency(Executable,"firefox.exe",true);
                UpdatePolicy(ConfiguredPort());
            } catch(Exception failure) {
                bool reset=false;
                if(!Program.PendingReboot) {
                    try {reset=ReleaseEmpty(Folder,Marker,Guard.Trusted);}
                    catch(Exception cleanup) {
                        throw new IOException(failure.Message+" 部署未完成，已保留恢复记录。"+cleanup.Message,failure);
                    }
                }
                throw new InvalidOperationException(failure.Message+(reset?
                    " 已收回空的部署目录，桌面配置未改动。可核实介质后重试。":
                    " 组件可能未完整安装。请勿启动该浏览器，"+(Program.PendingReboot?"请先重启 Windows，再":"请")+"在维护向导选择移除专用 Firefox，确认后再补装。"),failure);
            }
        } finally {if(File.Exists(copy))File.Delete(copy);}
    }
    internal static string RenderPolicy(string source,string link,int port) {
        string handler=Install.Json.Serialize(link);
        string content=source.Replace("@RELAY_PORT@",port.ToString()).Replace("\"@LINK_HANDLER@\"",handler);
        Guard.Require(content.Contains("127.0.0.1:"+port) && !content.Contains("@LINK_HANDLER@"),"Firefox 策略模板缺失。");
        Install.Json.DeserializeObject(content);
        return content;
    }
    static string PolicyFor(int port) {
        return RenderPolicy(File.ReadAllText(Install.InRoot("Firefox-policies.json")),Install.InRoot("ClaudeLink.exe"),port);
    }
    internal static void RequireManagedPolicy(string current,string expected) {
        Guard.Require(String.Equals(current,expected,StringComparison.Ordinal),
            "专用 Firefox 的策略内容已变化，未覆盖或删除。请先备份并移出自定义 policies.json，再重试。");
    }
    static void CheckPolicy(string expected) {
        if(Guard.Exists(Dist))Guard.Trusted(Dist,true);
        if(!Guard.Exists(Policy))return;
        Guard.Trusted(Policy,false);
        RequireManagedPolicy(File.ReadAllText(Policy),expected);
    }
    internal static void UpdatePolicy(int port,int? previousPort=null) {
        if(!Guard.Exists(Folder)){
            Guard.Require(Inspect()==BrowserState.DesktopOnly,"浏览器安装记录不完整。请先通过维护向导核实和移除残余组件。");
            return;
        }
        Owned();
        Guard.Trusted(Executable,false);
        if(!Guard.Exists(Dist)) Guard.NewFolder(Dist);
        Guard.Trusted(Dist,true);
        CheckPolicy(PolicyFor(previousPort??ConfiguredPort()));
        string content=PolicyFor(port);
        string tmp=Guard.RandomChild(Dist);
        try {
            using(var output=new FileStream(tmp,FileMode.CreateNew,FileAccess.Write,FileShare.None))
            using(var writer=new StreamWriter(output,new UTF8Encoding(false))) writer.Write(content);
            Guard.ProtectOwnedFile(tmp);
            if(Guard.Exists(Policy)) {Guard.Trusted(Policy,false);File.Replace(tmp,Policy,null);}
            else File.Move(tmp,Policy);
        } finally {if(File.Exists(tmp))File.Delete(tmp);}
    }
    internal static Action PrepareRemoval() {
        // The template is part of the locked application files during uninstall.
        // Read it before reserving those handles, then verify the browser policy
        // again immediately before the vendor's helper can modify the directory.
        string expected=Guard.Exists(Policy)?PolicyFor(ConfiguredPort()):null;
        return delegate {Remove(expected);};
    }
    static void Remove(string expected){
        if(!Guard.Exists(Marker)){
            Guard.Require(!Guard.Exists(Folder),"检测到无归属说明的 Browser 目录，已保留。请先核对该目录的来源。");
            return;
        }
        Owned();
        CheckPolicy(expected);
        bool binary=Guard.Exists(Executable);
        if(binary)Guard.Trusted(Executable,false);
        string uninstall=Path.Combine(Folder,"uninstall");
        if(Guard.Exists(uninstall))Guard.Trusted(uninstall,true);
        string helper=Path.Combine(uninstall,"helper.exe");
        bool launched=Guard.Exists(helper);
        if(launched){
            Mozilla(helper,false);
            Run(helper,"/S");
            // Mozilla's launcher may return before its child uninstaller exits.
            var watch=Stopwatch.StartNew();
            while((Guard.Exists(Executable) || Guard.Exists(helper)) && watch.ElapsedMilliseconds<15000)
                System.Threading.Thread.Sleep(200);
            Guard.Require(!Guard.Exists(Executable) && !Guard.Exists(helper),
                "Mozilla 卸载尚未完成。已保留归属记录，请退出专用浏览器并在必要时重启后重试。");
        } else Guard.Require(!binary,"缺少可核验的 Mozilla 卸载程序。请备份并核实 Browser 目录内的剩余文件，未移除任何安装文件。");
        // The vendor can still be draining its directory after both images disappear.
        // Retry only the owned cleanup, never the uninstaller or the transaction.
        WaitForCleanup(delegate {
            Owned();
            if(Guard.Exists(uninstall))Guard.Trusted(uninstall,true);
            if(Guard.Exists(Executable) || Guard.Exists(helper))return false;
            if(Guard.Exists(Dist)) {
                Guard.Trusted(Dist,true);
                if(Guard.Exists(Policy)){
                    CheckPolicy(expected);
                    File.Delete(Policy);
                }
                Guard.RemoveIfEmpty(Dist);
            }
            if(Guard.Exists(uninstall))Guard.RemoveIfEmpty(uninstall);
            return ReleaseEmpty(Folder,Marker,Guard.Trusted);
        },launched?25:0,System.Threading.Thread.Sleep);
    }
    internal static void WaitForCleanup(Func<bool> finish,int retries,Action<int> pause){
        for(int i=0;;i++){
            try{
                if(finish())return;
            }catch(IOException e){
                // File/path vanished, sharing/lock violation, or directory not yet empty.
                int code=e.HResult & 0xffff;
                if(i>=retries || (code!=2 && code!=3 && code!=32 && code!=33 && code!=145))throw;
            }
            Guard.Require(i<retries,"浏览器目录仍有文件，已保留归属记录。请检查剩余文件，确认并备份后再重试。");
            pause(200);
        }
    }
}
