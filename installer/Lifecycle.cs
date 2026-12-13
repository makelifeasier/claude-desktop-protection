using System;
using System.IO;
using System.Diagnostics;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Runtime.InteropServices;
using System.Web.Script.Serialization;
using Microsoft.Win32;

internal static class Guard
{
    internal static void Require(bool ok, string message) { if (!ok) throw new InvalidOperationException(message); }
    internal static readonly StringComparer Names = StringComparer.OrdinalIgnoreCase;
    internal static readonly SecurityIdentifier Admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
    internal static readonly SecurityIdentifier SystemUser = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
    internal static readonly SecurityIdentifier Readers = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);
    internal static bool Admin { get { return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator); } }
    internal static string Sid { get { return WindowsIdentity.GetCurrent().User.Value; } }
    internal static bool Exists(string path) {
        try { File.GetAttributes(path); return true; }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
    }
    static bool Privileged(IdentityReference sid) {
        return sid.Equals(Admins) || sid.Equals(SystemUser) || sid.Value == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    }
    internal static void Trusted(string path, bool directory) {
        FileAttributes a = File.GetAttributes(path);
        Require((a & FileAttributes.ReparsePoint) == 0 && ((a & FileAttributes.Directory) != 0) == directory, "拒绝链接或类型不符的安装路径。");
        FileSystemSecurity s = directory ? (FileSystemSecurity)Directory.GetAccessControl(path) : File.GetAccessControl(path);
        Require(Privileged(s.GetOwner(typeof(SecurityIdentifier))), "目录或文件所有者不受信任。请保留原文件并检查权限。");
        var write = FileSystemRights.Write | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
                    FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership | (FileSystemRights)0x50000000;
        foreach (FileSystemAccessRule r in s.GetAccessRules(true, true, typeof(SecurityIdentifier))) {
            if (r.AccessControlType != AccessControlType.Allow || (r.PropagationFlags & PropagationFlags.InheritOnly) != 0) continue;
            Require(Privileged(r.IdentityReference) || (r.FileSystemRights & write) == 0, "普通用户可改写该文件或目录，操作已停止。");
        }
    }
    internal static DirectorySecurity Security() {
        var s = new DirectorySecurity();
        s.SetAccessRuleProtection(true, false);
        s.SetOwner(Admins);
        foreach(var sid in new[] {Admins,SystemUser,Readers}) s.AddAccessRule(new FileSystemAccessRule(sid,
            sid == Readers ? FileSystemRights.ReadAndExecute : FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        return s;
    }
    internal static void ProtectOwnedFile(string path) {
        var scope=new FileSecurity();
        scope.SetOwner(Admins);
        scope.SetAccessRuleProtection(true,false);
        foreach(var sid in new[]{Admins,SystemUser,Readers})scope.AddAccessRule(new FileSystemAccessRule(sid,
            sid.Equals(Readers)?FileSystemRights.ReadAndExecute:FileSystemRights.FullControl,AccessControlType.Allow));
        File.SetAccessControl(path,scope);
        Trusted(path,false);
    }
    internal static void NewFolder(string path) {
        Require(!Exists(path), "目标已存在，本次操作不会接管旧文件。");
        Directory.CreateDirectory(path, Security());
        Trusted(path, true);
    }
    internal static string Hash(string path) {
        using (var input = File.OpenRead(path)) using(var sha = SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(input)).Replace("-","");
    }
    internal static string RandomChild(string root) { return Path.Combine(root, ".cdp-" + Guid.NewGuid().ToString("N")); }
    internal static void WriteNew(string file, string text) {
        using (var fs = new FileStream(file, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        using (var writer = new StreamWriter(fs, new UTF8Encoding(true))) { writer.Write(text); writer.Flush(); fs.Flush(true); }
        ProtectOwnedFile(file);
    }
    internal static void RemoveIfEmpty(string dir) {
        if (Directory.Exists(dir) && !Directory.EnumerateFileSystemEntries(dir).Any()) Directory.Delete(dir, false);
    }
}

internal sealed class Receipt
{
    public string Product {get;set;}
    public string Version {get;set;}
    public string OwnerSid {get;set;}
    public string PreviousHash {get;set;}
    public Dictionary<string,string> Files {get;set;}

    internal const string Identity = "9282FE68-5E0F-444B-9ABC-EAA559C3894F";
    internal const string Setup = "Setup.exe";
    internal static int Compare(string left, string right) {
        Func<string,string[]> parts = v => {
            Guard.Require(Regex.IsMatch(v, @"^\d+\.\d+\.\d+(-rc\.[1-9]\d*)?$"), "不能识别版本号。");
            return v.Split('-');
        };
        var a=parts(left); var b=parts(right);
        int result = new Version(a[0]).CompareTo(new Version(b[0]));
        if (result != 0) return result;
        if (a.Length != b.Length) return b.Length.CompareTo(a.Length);
        return a.Length == 1 ? 0 : Int32.Parse(a[1].Substring(3)).CompareTo(Int32.Parse(b[1].Substring(3)));
    }
    internal static bool SafeName(string name) {
        return !String.IsNullOrEmpty(name) && Regex.IsMatch(name, @"^[A-Za-z][A-Za-z0-9-]*\.(exe|ps1|ico|cs|dll|json|cjs)$", RegexOptions.IgnoreCase);
    }
    internal void Validate() {
        Guard.Require(Product == Identity && Files != null && Files.ContainsKey(Setup) && Files.ContainsKey("ClaudeDesktopProtection.exe") &&
            Files.ContainsKey("Disable.ps1") && Files.ContainsKey("UserSetup.ps1") &&
            Files.Keys.Distinct(Guard.Names).Count() == Files.Count && Files.All(p => SafeName(p.Key) && Regex.IsMatch(p.Value, "^[0-9A-F]{64}$")),
            "安装清单不完整或归属不符，不能覆盖或卸载。");
        Compare(Version, Version);
        new SecurityIdentifier(OwnerSid);
    }
    internal void Accept(string action, string version, string hash) {
        Validate();
        int diff = Compare(version,Version);
        if (action == "--upgrade") Guard.Require(diff > 0, "升级需要更高版本。相同版本请使用原安装器修复。");
        else if (action == "--rollback") Guard.Require(diff < 0 && PreviousHash == hash, "只可使用上次升级前的原安装器回退。");
        else if (action == "--repair") Guard.Require(diff == 0 && Files[Setup] == hash, "需要与已安装版本和校验值完全一致的安装器。");
        else throw new InvalidOperationException("已有安装，请明确选择修复或升级。");
    }
}

// A mapped .NET assembly may still be readable and renameable, although Windows
// refuses deletion. An OPEN_EXISTING writable handle detects this before any move.
// Never truncate, stop the owner, change its permissions or unload another process.
internal sealed class InUseException : IOException {
    internal readonly string Component;
    internal InUseException(string file,Exception inner)
        :base("无法维护正在使用的文件 "+Path.GetFileName(file)+"。请关闭加载它的 PowerShell、终端或相关程序后重试。未自动终止进程。",inner){Component=Path.GetFileName(file);}
}

internal sealed class ReplacementLocks : IDisposable {
    readonly List<FileStream> reserved = new List<FileStream>();
    internal static FileStream Reserve(string path) {
        try {return new FileStream(path,FileMode.Open,FileAccess.ReadWrite,FileShare.Read | FileShare.Delete);}
        catch(IOException e){
            int code=e.HResult & 0xffff;
            if(code!=32 && code!=33 && code!=1224)throw;
            throw new InUseException(path,e);
        }
        catch(UnauthorizedAccessException e){
            throw new UnauthorizedAccessException("无法写入 "+Path.GetFileName(path)+"。请检查文件权限和只读属性，安装程序不会更改原文件权限。",e);
        }
    }
    internal void Acquire(string path) {
        // Windows can keep our *own* installed Setup.exe mapped. Its renamed
        // private copy is eligible for delayed removal after the transaction.
        if(Guard.Names.Equals(path,Install.Self))return;
        reserved.Add(Reserve(path));
    }
    internal static void Preflight(string dir,Receipt old) {
        if(old==null)return;
        old.Validate();
        using(var locks=new ReplacementLocks()) {
            foreach(string f in old.Files.Keys) {
                var path=Path.Combine(dir,f);
                if(Guard.Exists(path))locks.Acquire(path);
            }
        }
    }
    public void Dispose() {
        foreach(var stream in reserved)stream.Dispose();
        reserved.Clear();
    }
}

// The transaction only touches known flat file names. The browser, configuration and profiles are never traversed here.
internal sealed class FileTransaction : IDisposable
{
    readonly string root, backup;
    readonly List<string> originals = new List<string>(), placed = new List<string>();
    bool committed;
    internal FileTransaction(string dir, string reserve) { root=dir; backup=reserve; }
    internal void Replace(string stage, Receipt old, Receipt next, Action beforeMove=null) {
        var before = old == null ? new string[0] : old.Files.Keys.ToArray();
        var after = next == null ? new string[0] : next.Files.Keys.ToArray();
        if (old!=null) old.Validate();
        if (next!=null) next.Validate();
        foreach (var f in after) {
            Guard.Require(!Guard.Exists(Path.Combine(root,f)) || before.Contains(f,Guard.Names), "目标文件不属于本项目，已停止。");
            Guard.Require(Guard.Hash(Path.Combine(stage,f)) == next.Files[f], "候选安装文件校验失败。");
        }
        var move=new List<string>();
        using(var locks=new ReplacementLocks()){
            foreach (var f in before) {
                var path=Path.Combine(root,f);
                if(!Guard.Exists(path)) continue;
                if(next!=null && next.Files.ContainsKey(f) && next.Files[f]==Guard.Hash(path)) continue;
                locks.Acquire(path);
                move.Add(f);
            }
            // Browser removal is intentionally deferred until all affected files
            // are reserved. FileShare.Delete permits rename while the handle is held.
            if(beforeMove!=null)beforeMove();
            foreach (var f in move) {
                File.Move(Path.Combine(root,f),Path.Combine(backup,f));
                originals.Add(f);
            }
        }
        foreach(var f in after) {
            string path=Path.Combine(root,f);
            if (!Guard.Exists(path)) {
                File.Move(Path.Combine(stage,f),path);
                placed.Add(f);
            }
            Guard.Require(Guard.Hash(path)==next.Files[f], "安装后校验失败。");
        }
    }
    internal void Commit() { committed=true; }
    public void Dispose() {
        if(committed) return;
        foreach (string f in placed.AsEnumerable().Reverse()) File.Delete(Path.Combine(root,f));
        foreach (string f in originals.AsEnumerable().Reverse()) File.Move(Path.Combine(backup,f),Path.Combine(root,f));
    }
}

internal static class Install
{
    internal const string Product = "ClaudeDesktopProtection";
    internal const string Title = "Claude Desktop Protection";
    internal static readonly string Root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),Product);
    internal static readonly string Data = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),Product);
    internal static readonly string Config = Path.Combine(Data,"config.json");
    internal static readonly string Backup = Path.Combine(Data,"config.previous.json");
    internal static readonly string Self = Assembly.GetExecutingAssembly().Location;
    internal static string InRoot(string name) { return Path.Combine(Root,name); }
    internal static string InData(string name) { return Path.Combine(Data,name); }
    internal const string Key = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ClaudeDesktopProtection";
    internal static readonly JavaScriptSerializer Json = new JavaScriptSerializer {MaxJsonLength=65536};
    internal static Receipt Read() {
        using(var k=Registry.LocalMachine.OpenSubKey(Key)) {
            if(k==null)return null;
            var raw = k.GetValue("ProtectedReceipt") as string;
            Guard.Require(k.GetValue("InstallLocation") as string == Root && raw!=null, "检测到其他安装或无效收据。请保留原安装目录。");
            var receipt=Json.Deserialize<Receipt>(raw);
            receipt.Validate();
            return receipt;
        }
    }
    internal static void Register(Receipt r) {
        if(r==null) {Registry.LocalMachine.DeleteSubKey(Key,false);return;}
        using(var k=Registry.LocalMachine.CreateSubKey(Key)){
            if(Guard.Exists(Program.Shortcut)) k.SetValue("ShortcutSha256",Guard.Hash(Program.Shortcut));
            for(int i=0;i<Program.DesktopNames.Length;i++){
                string path=Path.Combine(Program.DesktopDirectory,Program.DesktopNames[i]);
                string key="DesktopShortcutSha256"+i;
                if(Guard.Exists(path))k.SetValue(key,Guard.Hash(path));
                else k.DeleteValue(key,false);
            }
            k.SetValue("DisplayName",Title);
            k.SetValue("DisplayVersion",r.Version);
            k.SetValue("InstallLocation",Root);
            k.SetValue("DisplayIcon",InRoot("ClaudeDesktopProtection.exe"));
            k.SetValue("UninstallString","\"" + InRoot(Receipt.Setup) + "\" --uninstall");
            k.SetValue("ModifyPath","\"" + InRoot(Receipt.Setup) + "\" --configure");
            k.SetValue("NoRepair",1,RegistryValueKind.DWord);
            k.SetValue("ProtectedReceipt",Json.Serialize(r));
        }
    }
    internal static Dictionary<string,string> Manifest() {
        var map = new Dictionary<string,string>(Guard.Names);
        using(var sr=new StreamReader(Assembly.GetExecutingAssembly().GetManifestResourceStream("Hashes"))) {
            for(string line; (line=sr.ReadLine())!=null;) {
                var v=line.Split(' ');
                Guard.Require(v.Length==2 && Receipt.SafeName(v[1]) && Regex.IsMatch(v[0],"^[A-F0-9]{64}$"),"无效的内嵌文件清单。");
                map.Add(v[1],v[0]);
            }
        }
        return map;
    }
    internal static Receipt Extract(string stage,string owner,string prior) {
        var map=Manifest();
        foreach(var p in map) {
            string dest=Path.Combine(stage,p.Key);
            using (var input=Assembly.GetExecutingAssembly().GetManifestResourceStream("Payload."+p.Key))
            using (var output=new FileStream(dest,FileMode.CreateNew,FileAccess.Write,FileShare.None)) input.CopyTo(output);
            Guard.ProtectOwnedFile(dest);
            Guard.Require(Guard.Hash(dest)==p.Value,"安装资源校验失败。");
        }
        string worker=Path.Combine(stage,Receipt.Setup);
        using(var read=File.OpenRead(Self))
        using(var output=new FileStream(worker,FileMode.CreateNew,FileAccess.Write,FileShare.None))read.CopyTo(output);
        Guard.ProtectOwnedFile(worker);
        map.Add(Receipt.Setup,Guard.Hash(worker));
        var result=new Receipt {Product=Receipt.Identity,Version=Release.Version,OwnerSid=owner,Files=map,PreviousHash=prior};
        result.Validate();
        return result;
    }
    internal static void CheckFiles(Receipt r,bool repair) {
        r.Validate();
        Guard.Trusted(Root,true);
        foreach(var p in r.Files) {
            string file=InRoot(p.Key);
            if(Guard.Exists(file)) {
                Guard.Trusted(file,false);
                if (Guard.Hash(file)==p.Value) continue;
            }
            Guard.Require(repair,"组件缺失或已变更，请使用原始安装器修复。文件 " + p.Key);
        }
    }
    internal static int Script(string directory,string name,string arguments) {
        var exe=Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\powershell.exe");
        var info=new ProcessStartInfo(exe,"-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File \""+Path.Combine(directory,name)+"\" "+arguments);
        info.WorkingDirectory=directory; info.UseShellExecute=false; info.CreateNoWindow=true;
        info.EnvironmentVariables["PSModulePath"]=Path.Combine(Path.GetDirectoryName(exe),"Modules");
        // Elevated script compilation must not use an ordinary user's temp directory.
        if(Guard.Admin) {
            info.EnvironmentVariables["TEMP"]=Data;
            info.EnvironmentVariables["TMP"]=Data;
        }
        info.EnvironmentVariables["PATH"]=Environment.SystemDirectory+";"+Path.GetDirectoryName(exe);
        using (var child=Process.Start(info)) {
            if(!child.WaitForExit(60000)){try{child.Kill();}catch(InvalidOperationException){} throw new InvalidOperationException("检查超时。请关闭相关应用并检查本项目规则。");}
            return child.ExitCode;
        }
    }
    internal static void Inactive(string dir) {
        Guard.Require(Script(dir,"Disable.ps1","-CheckOnly")==0, "仍有专项规则或无法确认状态。请先在面板停用保护，必要时以管理员运行 Disable.ps1 -Remove。");
    }
    internal static void RequireOwner(Receipt r,string sid) {
        Guard.Require(r!=null,"未找到本程序安装。");
        Guard.Require(r.OwnerSid == sid, "请切换到首次安装时的 Windows 账户操作，保留其他用户原有配置。");
    }
    internal static void VerifyData() {
        Guard.Trusted(Data,true);
        Guard.Trusted(InData("product.id"),false);
        Guard.Require(File.ReadAllText(InData("product.id"))==Receipt.Identity, "配置目录归属不符。");
        foreach(var path in new[]{Config,Backup}) if(Guard.Exists(path)) Guard.Trusted(path,false);
    }
    internal static void RequireReusable(string owner, string current, string previous, bool active, bool interrupted) {
        Guard.Require((current==null || current==owner) && (previous==null || previous==owner),
            "保留设置或备份属于其他账户。请以原账户重装，勿直接接管设置。");
        Guard.Require(!active,"保留目录显示专项保护仍在生效或策略未恢复。请先核实旧安装和保护状态，勿手动删除规则或备份。");
        Guard.Require(!interrupted,"保留目录中有未完成的维护记录。请先核实原安装和浏览器归属，勿手动删除记录。");
    }
    internal static void CheckRetainedData(string owner) {
        RequireReusable(owner,Guard.Exists(Config)?(Settings.Load(Config).OwnerSid??""):null,
            Guard.Exists(Backup)?(Settings.Load(Backup).OwnerSid??""):null,
            Guard.Exists(InData("protection.json")) || Guard.Exists(InData("before-firefox.json")),
            Guard.Exists(InData("setup.busy")) || Guard.Exists(InData("browser.owner")));
    }
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool MoveFileEx(string existing, string next, int flags);
    internal static void CleanupStage(string dir, IDictionary<string,string> manifest, IList<string> issues) {
        if(!Directory.Exists(dir))return;
        try {
            string parent=Path.GetDirectoryName(Root);
            Guard.Require(Guard.Names.Equals(Path.GetDirectoryName(dir),parent) &&
                Regex.IsMatch(Path.GetFileName(dir),@"^\.cdp-[a-f0-9]{32}$"),"拒绝清理工作区以外的目录。");
            Guard.Trusted(dir,true);
            bool queued=CleanupManaged(dir,manifest,p=>Guard.Trusted(p,false),File.Delete,p=>MoveFileEx(p,null,4),issues);
            Program.PendingReboot|=queued;
        } catch(Exception ex){issues.Add(dir+" · "+ex.Message);}
    }

    // Isolated for tests. The production caller supplies only a newly created,
    // admin-owned private directory, a sealed component list and Win32 deletion.
    // Never recurse, glob old directories or queue a replacement at its live path.
    internal static bool CleanupManaged(string dir, IDictionary<string,string> manifest, Action<string> verify,
        Action<string> delete, Func<string,bool> defer, IList<string> issues) {
        bool queued=false;
        var delayed=new HashSet<string>(Guard.Names);
        foreach(var item in manifest) {
            try {
                Guard.Require(Receipt.SafeName(item.Key) ||
                    item.Key=="owned-desktop-0.lnk" || item.Key=="owned-desktop-1.lnk","无效临时文件名。");
                string p=Path.Combine(dir,item.Key);
                if(!Guard.Exists(p))continue;
                verify(p);
                try {delete(p);}
                catch(Exception ex) {
                    if(!(ex is IOException) && !(ex is UnauthorizedAccessException))throw;
                    // Late mapped-image races and the running uninstaller may need
                    // reboot cleanup. Only an unchanged managed image is eligible.
                    verify(p);
                    Guard.Require(Guard.Hash(p)==item.Value,"临时文件内容已变化，已保留。");
                    Guard.Require(defer(p),"无法登记重启清理。");
                    queued=true;
                    delayed.Add(p);
                }
            } catch(Exception ex){issues.Add(Path.Combine(dir,Path.GetFileName(item.Key))+" · "+ex.Message);}
        }
        var left=Directory.GetFileSystemEntries(dir);
        if(left.Any(p=>!delayed.Contains(p))) {
            issues.Add(dir+" · 存在未识别或未清理文件，已保留。");
        } else if(queued) {
            if(!defer(dir))issues.Add(dir+" · 未能登记重启后移除空目录。");
        } else Guard.RemoveIfEmpty(dir);
        return queued;
    }
}
