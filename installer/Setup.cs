using System;
using System.Linq;
using System.IO;
using System.Windows.Forms;
using System.Security.Principal;
using System.Threading;
using System.Text;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Collections.Generic;
using Microsoft.Win32;

internal static class Program {
    internal static bool PendingReboot;
    static bool quiet;
    static string action;
    static string Data(string s) { return Convert.ToBase64String(Encoding.UTF8.GetBytes(s??"-")); }
    static string Unpack(string s) { return Encoding.UTF8.GetString(Convert.FromBase64String(s)); }
    internal static readonly string[] Actions={"--install","--repair","--upgrade","--rollback","--uninstall","--check","--configure","--restore-config","--firefox-msi","--remove-firefox","--firefox","--configure-file"};
    internal static readonly string Shortcut=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms),Install.Title+".lnk");
    internal static readonly string DesktopDirectory=Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory);
    internal static readonly string[] DesktopNames={"Claude Desktop Protection.lnk","Protected Firefox.lnk"};
    static readonly string[] LegacyDesktopNames={"Claude 桌面保护.lnk","专用 Firefox 保护.lnk"};
    static readonly string[] DesktopIcons={"ClaudeDesktop.ico","ProtectedFirefox.ico"};

    [STAThread]
    static int Main(string[] args) {
        quiet=args.Contains("--quiet");
        try {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Guard.Require(Environment.Is64BitProcess && Environment.OSVersion.Version.Major>=10,"需要 Windows 10/11 x64。");
            string[] args2=args.Where(a=>a!="--quiet").ToArray();
            if(args2.Length>0 && args2[0]=="--apply-elevated"){
                Guard.Require(Guard.Admin && args2.Length==4 && Actions.Contains(args2[1]),"无效的管理员操作。");
                action=args2[1];
                string owner=new SecurityIdentifier(args2[2]).Value;
                return RunLocked(action,owner,Unpack(args2[3]));
            }
            Receipt current=Install.Read();
            if(args2.Length==0){
                Guard.Require(!quiet,"静默模式必须明确指定操作。");
                return Wizard.Run(current);
            }
            action=args2[0];
            Guard.Require(Actions.Contains(action)&&args2.Length==((action=="--firefox-msi"||action=="--configure-file")?2:1),"不支持此操作或参数不完整。");
            if(action=="--check"){
                Install.RequireOwner(current,Guard.Sid); Install.CheckFiles(current,false); Install.VerifyData();
                return 0;
            }
            if(action=="--configure"){
                Guard.Require(!quiet,"交互向导不支持静默模式。");
                Install.RequireOwner(current,Guard.Sid);
                return Wizard.Configure();
            }
            if(action=="--firefox"){
                Guard.Require(!quiet,"请选择本地 Firefox ESR MSI。");
                return Wizard.Firefox();
            }
            if(!quiet && !Confirm(action))return 1223;
            return Request(action,args2.Length==2?Path.GetFullPath(args2[1]):null);
        } catch (System.ComponentModel.Win32Exception e) {
            if(e.NativeErrorCode==1223)return 1223;
            return Fail(e);
        } catch(Exception e){return Fail(e);}
    }
    // No arguments, paths, exception messages or configuration values on stderr.
    internal static string FailureLine(Exception e,int code) {
        var locked=e as InUseException;
        var component=locked!=null && Receipt.SafeName(locked.Component)?" file="+locked.Component:"";
        string stage="Setup";
        foreach(var frame in new StackTrace(e,false).GetFrames() ?? new StackFrame[0]){
            var method=frame.GetMethod();
            var type=method==null?null:method.DeclaringType;
            if(type==null || type.Assembly!=typeof(Program).Assembly || type==typeof(Guard) || method.Name.StartsWith("<"))continue;
            stage=type.Name+"."+method.Name;
            break;
        }
        return "CDP_SETUP code="+code+" stage="+stage+" reason="+e.GetType().Name+
            " hr=0x"+e.GetBaseException().HResult.ToString("X8")+component;
    }
    static int Fail(Exception e) {
        int code=e is InUseException?32:(e is UnauthorizedAccessException?5:1);
        if(quiet){
            try{Console.Error.WriteLine(FailureLine(e,code));}catch(IOException){}
        }else MessageBox.Show(e.Message,Install.Title,MessageBoxButtons.OK,MessageBoxIcon.Warning);
        return code;
    }
    internal static bool Confirm(string op) {
        string detail=op=="--uninstall"?"将卸载本项目程序和已部署的专用 Firefox，保留配置与个人资料。":
            op=="--remove-firefox"?"移除后仍可单独使用桌面保护。请先停用专项保护并恢复链接关联，个人资料与桌面配置会保留。":
            op=="--restore-config"?"将恢复上次保存前的配置，并保留当前配置的备份。":
            op=="--rollback"?"将回退到原安装器版本，保留现有配置。":
            "将对本项目执行所选操作。不会自动开启保护或接管其他安装。";
        return MessageBox.Show(detail+"\r\n\r\n"+Install.Root,Install.Title,MessageBoxButtons.OKCancel,MessageBoxIcon.Information,MessageBoxDefaultButton.Button2)==DialogResult.OK;
    }
    internal static int Request(string op,string arg) {
        action=op;
        Receipt current=Install.Read();
        if(op!="--install"){
            Install.RequireOwner(current,Guard.Sid);
            if(Browser.Changing(op) || op=="--uninstall" || Browser.Configuring(op))Browser.Preflight(op);
            if(op!="--repair"){
                Install.CheckFiles(current,false);
                if(op=="--uninstall" || op=="--remove-firefox"){
                    WebAssociations.CheckCurrent();
                    Guard.Require(Install.Script(Install.Root,"UserSetup.ps1","-CheckOnly")==0,
                        "当前账户仍有专项关联或无法确认。请先在普通权限的面板停用保护，恢复本账户关联后重试。");
                }
            }
        }
        if(op=="--configure-file"){
            Settings s=Settings.Load(arg);
            s.Validate(Guard.Sid,true);
            arg=Install.Json.Serialize(s);
            Guard.Require(arg.Length<8000,"配置内容过长。");
            op="--configure";
        }
        if(Guard.Admin)return RunLocked(op,Guard.Sid,arg);
        string parameters="--apply-elevated "+op+" "+Guard.Sid+" "+Data(arg)+(quiet?" --quiet":"");
        var info=new ProcessStartInfo(Install.Self,parameters){
            Verb="runas",UseShellExecute=true,WorkingDirectory=Environment.SystemDirectory};
        using(var elevated=Process.Start(info)){elevated.WaitForExit();return elevated.ExitCode;}
    }
    static int RunLocked(string op,string owner,string arg){
        Guard.Require(Guard.Admin,"需要管理员确认。");
        using(var gate=new Mutex(false,@"Global\ClaudeDesktopProtection.Setup.1")){
            try { Guard.Require(gate.WaitOne(0),"另一个安装程序正在运行。"); }
            catch(AbandonedMutexException){}
            try {
                string sentinel=Install.InData("setup.busy");
                if(op!="--install"){
                    Install.RequireOwner(Install.Read(),owner);
                    Install.VerifyData();
                    if(Guard.Exists(sentinel)) {
                        Guard.Trusted(sentinel,false);
                        Guard.Require(File.ReadAllText(sentinel)==Receipt.Identity,"安装锁归属不明。");
                    } else Guard.WriteNew(sentinel,Receipt.Identity);
                }
                try { Execute(op,owner,arg); }
                finally { if(op!="--install")File.Delete(sentinel); }
                if(PendingReboot && !quiet)MessageBox.Show("操作已完成。请重启 Windows 以完成剩余维护和临时文件清理。",Install.Title,MessageBoxButtons.OK,MessageBoxIcon.Information);
                return PendingReboot?3010:0;
            }finally{gate.ReleaseMutex();}
        }
    }
    static void Closed(){
        foreach(string n in new[]{"ClaudeDesktopProtection","ClaudeLink","ClaudeWebLinks","Claude"}) {
            using(var p=Process.GetProcessesByName(n).FirstOrDefault())Guard.Require(p==null,"请先退出 Claude Desktop、保护面板和专用浏览器。");
        }
        if(!Guard.Exists(Browser.Folder))return;
        foreach(var p in Process.GetProcessesByName("firefox")) using(p) {
            try {Guard.Require(!Guard.Names.Equals(p.MainModule.FileName,Browser.Executable),"请先关闭专用 Firefox。");}
            catch(System.ComponentModel.Win32Exception){throw new InvalidOperationException("无法确认 Firefox 的运行路径，请先退出相关浏览器。");}
        }
    }
    static void WithConfigLock(Action work){
        using(var m=new Mutex(false,@"Global\ClaudeDesktopProtection.Configuration.v1")){
            try { Guard.Require(m.WaitOne(TimeSpan.FromSeconds(8)),"保护设置正在更新，请稍后重试。"); }catch(AbandonedMutexException){}
            try {work();}finally{m.ReleaseMutex();}
        }
    }
    static void Execute(string op,string owner,string arg){
        var current=Install.Read();
        if(op=="--install"){
            Guard.Require(current==null && !Guard.Exists(Install.Root),"已有安装或目录，无权自动接管。");
            Guard.Require(!Guard.Exists(Shortcut),"同名快捷方式已存在，请先核对其来源。");
        }else {
            Install.RequireOwner(current,owner);
            Install.VerifyData();
            Install.CheckFiles(current,op=="--repair");
            if(op=="--repair" || op=="--upgrade" || op=="--rollback") current.Accept(op,Release.Version,Guard.Hash(Install.Self));
            else Guard.Require(current.Files[Receipt.Setup]==Guard.Hash(Install.Self),"此操作需要与已安装版本完全匹配的安装器。");
            if(Browser.Changing(op) || op=="--uninstall" || Browser.Configuring(op))Browser.Preflight(op);
            if(op!="--configure" && op!="--restore-config" && op!="--firefox-msi")Closed();
            if(op=="--uninstall"||op=="--remove-firefox")WebAssociations.CheckLoaded();
            if(op=="--uninstall"||op=="--upgrade"||op=="--rollback"||op=="--repair")
                ReplacementLocks.Preflight(Install.Root,current);
            if(op!="--repair")Install.Inactive(Install.Root);
        }
        if(op=="--configure"||op=="--restore-config"){
            Settings s;
            if(op=="--restore-config"){
                Guard.Require(Guard.Exists(Install.Backup),"没有可用的历史配置。");
                s=Settings.Load(Install.Backup);
            }else{
                Guard.Require(arg!=null && arg.Length<=8000,"配置无效。");
                s=Install.Json.Deserialize<Settings>(arg);
            }
            s.Validate(owner,false);
            // The elevated worker only writes typed data. User-selected executables are never invoked here.
            WithConfigLock(delegate {
                int prior=Guard.Exists(Install.Config)?Settings.Load(Install.Config).RelayPort:18447;
                Browser.UpdatePolicy(s.RelayPort);
                try{s.Save();}catch{Browser.UpdatePolicy(prior,s.RelayPort);throw;}
            });
            return;
        }
        if(op=="--firefox-msi"){Browser.Deploy(arg);return;}
        if(op=="--remove-firefox"){Browser.PrepareRemoval().Invoke();return;}
        Guard.Require(new[]{"--install","--upgrade","--repair","--rollback","--uninstall"}.Contains(op),"未知操作。");
        Deploy(current,op,owner);
    }
    static void MakeShortcut(string path,string arguments="",string icon="",string description=""){
        string draft=Guard.RandomChild(Install.Root)+".lnk";
        var t=Type.GetTypeFromProgID("WScript.Shell",true);
        object shell=Activator.CreateInstance(t); object link=null;
        try {
            var flags=System.Reflection.BindingFlags.InvokeMethod;
            link=t.InvokeMember("CreateShortcut",flags,null,shell,new object[]{draft});
            Action<string,string> property=(name,value)=>link.GetType().InvokeMember(name,System.Reflection.BindingFlags.SetProperty,null,link,new object[]{value});
            property("TargetPath",Install.InRoot("ClaudeDesktopProtection.exe"));
            property("WorkingDirectory",Install.Root);
            property("Description",String.IsNullOrEmpty(description)?Install.Title:description);
            if(!String.IsNullOrEmpty(arguments))property("Arguments",arguments);
            if(!String.IsNullOrEmpty(icon))property("IconLocation",Install.InRoot(icon)+",0");
            link.GetType().InvokeMember("Save",flags,null,link,null);
            Guard.ProtectOwnedFile(draft);
            File.Move(draft,path);
        }finally{
            if(link!=null)Marshal.FinalReleaseComObject(link);
            Marshal.FinalReleaseComObject(shell);
            if(File.Exists(draft))File.Delete(draft);
        }
    }
    static bool MigrateDesktopShortcut(int index,string destination,Dictionary<string,string> renamed) {
        string previous=Path.Combine(DesktopDirectory,LegacyDesktopNames[index]);
        if(!Guard.Exists(previous))return false;
        using(var key=Registry.LocalMachine.OpenSubKey(Install.Key)) {
            string hash=key==null?null:key.GetValue("DesktopShortcutSha256"+index) as string;
            if(String.IsNullOrEmpty(hash))return false;
            Guard.Trusted(previous,false);
            if(Guard.Hash(previous)!=hash)return false;
        }
        File.Move(previous,destination);
        renamed.Add(destination,previous);
        return true;
    }
    static void Deploy(Receipt old,string op,string owner) {
        bool remove=op=="--uninstall", fresh=old==null;
        bool createdRoot=false,createdData=false,createdShortcut=false,committed=false,registered=false;
        var createdDesktop=new List<string>();
        var renamedDesktop=new Dictionary<string,string>();
        var removedDesktop=new Dictionary<string,string>();
        Guard.Require(!String.IsNullOrEmpty(DesktopDirectory),"找不到 Windows 公用桌面。");
        Guard.Trusted(DesktopDirectory,true);
        using(var key=Registry.LocalMachine.OpenSubKey(Install.Key)) {
            for(int i=0;i<DesktopNames.Length;i++){
                string path=Path.Combine(DesktopDirectory,DesktopNames[i]);
                if(!Guard.Exists(path))continue;
                Guard.Trusted(path,false);
                Guard.Require(!fresh && key!=null && Guard.Hash(path)==key.GetValue("DesktopShortcutSha256"+i) as string,
                    "检测到同名桌面快捷方式。请保留并移出该快捷方式后再试。");
            }
        }
        if(!fresh && Guard.Exists(Shortcut)){
            Guard.Trusted(Shortcut,false);
            using(var k=Registry.LocalMachine.OpenSubKey(Install.Key)) {
                Guard.Require(k!=null && Guard.Hash(Shortcut)==k.GetValue("ShortcutSha256") as string,
                    "开始菜单快捷方式归属不明，请先备份并移出该快捷方式。");
            }
        }
        string pf=Path.GetDirectoryName(Install.Root);
        Guard.Trusted(pf,true);
        string stage=Guard.RandomChild(pf), backup=Guard.RandomChild(pf);
        var touched=Install.Manifest();
        touched.Add(Receipt.Setup,Guard.Hash(Install.Self));
        var backupFiles=fresh?null:new Dictionary<string,string>(old.Files,Guard.Names);
        try {
            Guard.NewFolder(stage);
            Guard.NewFolder(backup);
            Receipt next=remove?null:Install.Extract(stage,owner,fresh?null:(op=="--repair"?old.PreviousHash:old.Files[Receipt.Setup]));
            if(fresh){
                if(!Guard.Exists(Install.Data)){
                    Guard.NewFolder(Install.Data); createdData=true;
                    Guard.WriteNew(Install.InData("product.id"),Receipt.Identity);
                }
                Install.VerifyData();
                Install.CheckRetainedData(owner);
                Guard.NewFolder(Install.Root); createdRoot=true;
            }
            using(var txn=new FileTransaction(Install.Root,backup)){
                txn.Replace(stage,old,next,remove?Browser.PrepareRemoval():null);
                if(!remove) {
                    Install.CheckFiles(next,false);
                    if(op=="--repair")Install.Inactive(Install.Root);
                    if(!Guard.Exists(Shortcut)){MakeShortcut(Shortcut);createdShortcut=true;}
                    for(int i=0;i<DesktopNames.Length;i++){
                        string desktop=Path.Combine(DesktopDirectory,DesktopNames[i]);
                        if(Guard.Exists(desktop))continue;
                        if(!fresh && MigrateDesktopShortcut(i,desktop,renamedDesktop))continue;
                        MakeShortcut(desktop,i==1?"--browser":"",DesktopIcons[i],
                            i==1?"Open Protected Firefox":"Open Claude Desktop Protection");
                        createdDesktop.Add(desktop);
                    }
                }
                try{
                    if(remove){
                        for(int i=0;i<DesktopNames.Length;i++){
                            string desktop=Path.Combine(DesktopDirectory,DesktopNames[i]);
                            if(!Guard.Exists(desktop))continue;
                            string backupName="owned-desktop-"+i+".lnk";
                            string saved=Path.Combine(backup,backupName);
                            string originalHash=Guard.Hash(desktop);
                            using(var key=Registry.LocalMachine.OpenSubKey(Install.Key))
                                Guard.Require(key!=null && originalHash==key.GetValue("DesktopShortcutSha256"+i) as string,
                                    "桌面快捷方式已更改，未移除。");
                            File.Move(desktop,saved);
                            removedDesktop.Add(desktop,saved);
                            backupFiles.Add(backupName,originalHash);
                        }
                    }
                    registered=true;
                    Install.Register(next);
                    if(remove && Guard.Exists(Shortcut))File.Delete(Shortcut);
                    txn.Commit(); committed=true;
                }catch{
                    foreach(var entry in removedDesktop)
                        if(File.Exists(entry.Value))File.Move(entry.Value,entry.Key);
                    if(registered)Install.Register(old);
                    throw;
                }
            }
            if(remove)Guard.RemoveIfEmpty(Install.Root);
        } finally {
            if(!committed){
                foreach(var entry in renamedDesktop)
                    if(Guard.Exists(entry.Key))File.Move(entry.Key,entry.Value);
                foreach(string path in createdDesktop)if(Guard.Exists(path))File.Delete(path);
                if(createdShortcut && Guard.Exists(Shortcut))File.Delete(Shortcut);
                if(createdRoot)Guard.RemoveIfEmpty(Install.Root);
                if(createdData){
                    File.Delete(Install.InData("product.id"));
                    Guard.RemoveIfEmpty(Install.Data);
                }
            }
            var issues=new List<string>();
            Install.CleanupStage(stage,touched,issues);
            if(committed && !fresh)Install.CleanupStage(backup,backupFiles,issues);
            else Guard.RemoveIfEmpty(backup); // On a failed rollback keep all originals for recovery.
            if(committed && issues.Count!=0)
                throw new IOException("主体操作已完成。部分受保护的临时文件未能清理，请保留并核实以下位置。\r\n"+String.Join("\r\n",issues));
        }
    }
}

internal static class WebAssociations {
    internal const string ProgId="ClaudeDesktopProtection.WebLinks";
    internal const string AppName="Claude Desktop Protection Web Links";
    const string Help="此用户仍有 Claude Desktop Protection 链接关联或登记。请先在 Windows 默认应用中恢复原 HTTP 和 HTTPS 浏览器，再以该用户运行 Manage-WebLinks.ps1 -Action Remove。备份与其他账户设置均已保留。";
    internal static bool IsOurs(string progId) { return Guard.Names.Equals(progId,ProgId); }
    internal static bool Chosen(params string[] choices) {
        return IsOurs(choices.FirstOrDefault(v=>!String.IsNullOrEmpty(v)));
    }
    static void CheckRegistry(RegistryKey hive) {
        foreach(var proto in new[]{"http","https"}) {
            var key=@"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\"+proto;
            var choices=new List<string>();
            foreach(var style in new[]{@"\UserChoiceLatest\ProgId",@"\UserChoiceLatest",@"\UserChoice"}){
                using(var choice=hive.OpenSubKey(key+style)){
                    if(choice!=null)choices.Add(choice.GetValue("ProgId") as string);
                }
            }
            Guard.Require(!Chosen(choices.ToArray()),Help);
        }
        using(var protocol=hive.OpenSubKey(@"Software\Classes\claude\shell\open\command")){
            if(protocol!=null)Guard.Require(!Guard.Names.Equals(protocol.GetValue("") as string,
                "\""+Install.InRoot("ClaudeLink.exe")+"\" \"%1\""),"当前或其他已登录账户仍在使用 Claude 专用协议。请在对应账户中停用保护并恢复关联。");
        }
        using(var reg=hive.OpenSubKey(@"Software\RegisteredApplications")){
            if(reg!=null)Guard.Require(reg.GetValue(AppName)==null,Help);
        }
        foreach(var path in new[]{@"Software\Classes\"+ProgId,@"Software\ClaudeDesktopProtection\WebLinks"}) {
            using(var item=hive.OpenSubKey(path)){ Guard.Require(item==null,Help); }
        }
    }
    internal static void CheckCurrent(){
        CheckRegistry(Registry.CurrentUser);
        Guard.Require(!Guard.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            Install.Product,"WebLinks.registered")),Help);
    }
    internal static void CheckLoaded(){
        foreach(var sid in Registry.Users.GetSubKeyNames().Where(s=>s.StartsWith("S-1-",StringComparison.OrdinalIgnoreCase)&&!s.EndsWith("_Classes",StringComparison.OrdinalIgnoreCase))) {
            using(var user=Registry.Users.OpenSubKey(sid)){
                if(user!=null)CheckRegistry(user);
            }
        }
    }
}
