using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Diagnostics;
using System.Net;
using System.Management;
using System.Net.NetworkInformation;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using Microsoft.Win32;

internal sealed class Settings {
    public int SchemaVersion {get;set;}
    public string OwnerSid {get;set;}
    public string ClaudeExe {get;set;}
    public string CageExe {get;set;}
    public string MihomoExe {get;set;}
    public string NodeExe {get;set;}
    public string FirefoxExe {get;set;}
    public string ClashGuardExe {get;set;}
    public bool Linked {get;set;}
    public bool Strict {get;set;}
    public string RouteName {get;set;}
    public int RelayPort {get;set;}
    public int CagePort {get;set;}
    public string CageTunInterface {get;set;}
    public string CageTcpUpstreamHash {get;set;}
    public string[] ExpectedExitIps {get;set;}
    public string ExpectedCountry {get;set;}
    public int CheckSeconds {get;set;}
    public int ValidSeconds {get;set;}
    public int RecoveryMatches {get;set;}
    public Settings() {
        SchemaVersion=1; OwnerSid=Guard.Sid; ClaudeExe=CageExe=MihomoExe=NodeExe=ClashGuardExe=RouteName=ExpectedCountry="";
        FirefoxExe=Browser.Executable; ExpectedExitIps=new string[0]; Strict=true;
        RelayPort=18447; CagePort=17896; CageTunInterface=CageTcpUpstreamHash=""; CheckSeconds=15; ValidSeconds=60; RecoveryMatches=2;
    }
    internal static Settings Load(string path) {
        Guard.Require(new FileInfo(path).Length < 32768,"配置文件过大。");
        string raw=File.ReadAllText(path);
        var keys=Install.Json.Deserialize<Dictionary<string,object>>(raw);
        Guard.Require(keys!=null && keys.Keys.All(k=>typeof(Settings).GetProperty(k)!=null),"配置含有不支持的字段。请使用当前版本的向导。");
        return Install.Json.Deserialize<Settings>(raw);
    }
    internal void Validate(string sid,bool requireFiles) {
        Guard.Require(SchemaVersion==1 && OwnerSid==sid,"配置版本或 Windows 账户不符。");
        Guard.Require(RelayPort>=1024 && RelayPort<=65535 && CagePort>=1024 && CagePort<=65535 && RelayPort!=CagePort,"端口范围 1024–65535，两个端口必须不同。");
        Guard.Require(CheckSeconds>=5 && CheckSeconds<=20 && ValidSeconds>=CheckSeconds*2 && ValidSeconds<=3600 && RecoveryMatches>=2 && RecoveryMatches<=10,"检查间隔 5–20 秒，有效期至少为间隔两倍且最多 3600 秒，恢复需连续通过 2–10 次。");
        ExpectedExitIps=ExpectedExitIps??new string[0];
        ExpectedCountry=(ExpectedCountry??"").Trim().ToUpperInvariant();
        RouteName=(RouteName??"").Trim();
        CageTunInterface=(CageTunInterface??"").Trim();
        Guard.Require(CageTunInterface.Length==0 || Regex.IsMatch(CageTunInterface,@"^[\p{L}\p{N}][\p{L}\p{N}_. -]{0,63}$"),
            "隧道网卡名称无效。可留空使用 Cage 默认线路。");
        CageTcpUpstreamHash=(CageTcpUpstreamHash??"").Trim();
        Guard.Require(CageTcpUpstreamHash.Length==0 || (CageTunInterface.Length!=0 && Regex.IsMatch(CageTcpUpstreamHash,@"\A[0-9A-Fa-f]{64}\z")),
            "专用 TCP 首跳校验值无效。");
        Guard.Require(RouteName.Length<=128 && !RouteName.Any(Char.IsControl),"线路名称无效。");
        Guard.Require(ExpectedCountry.Length==0 || Regex.IsMatch(ExpectedCountry,"^[A-Z]{2}$"),"国家或地区请用两位英文代码。");
        Guard.Require(ExpectedExitIps.Length<=32 && (ExpectedCountry.Length==2 || ExpectedExitIps.Length>0),"至少指定一个出口 IP 或国家地区代码。");
        foreach(string s in ExpectedExitIps) {
            IPAddress ip;
            Guard.Require(IPAddress.TryParse(s,out ip) && ip.ToString().Equals(s,StringComparison.OrdinalIgnoreCase) &&
                !IPAddress.IsLoopback(ip) && !ip.Equals(IPAddress.Any) && !ip.Equals(IPAddress.IPv6Any) && !ip.IsIPv6LinkLocal &&
                !ip.IsIPv6Multicast && !s.Contains("%"),"出口地址格式不正确。请用标准 IPv4 或 IPv6 地址。");
        }
        Guard.Require(Guard.Names.Equals(FirefoxExe,Browser.Executable),"仅支持本项目的专用 Firefox。");
        Dependency(CageExe,"cage.exe",requireFiles);
        Dependency(MihomoExe,"mihomo.exe",requireFiles);
        Dependency(NodeExe,"node.exe",requireFiles);
        if(!String.IsNullOrEmpty(ClaudeExe)) Dependency(ClaudeExe,"Claude.exe",requireFiles);
        if(Linked || !String.IsNullOrEmpty(ClashGuardExe)) {
            Dependency(ClashGuardExe,"MihomoAppGuard.exe",requireFiles && Linked);
            Guard.Require(!Linked || Guard.Names.Equals(ClashGuardExe,Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),@"Mihomo-Kill-Switch\MihomoAppGuard.exe")),
                "联动仅使用本机受保护安装目录下的 MihomoAppGuard.exe。");
        }
        if(requireFiles) {
            string detected=Discovery.Claude();
            Guard.Require(!String.IsNullOrEmpty(detected) && (String.IsNullOrEmpty(ClaudeExe)||Guard.Names.Equals(ClaudeExe,detected)),
                "当前账户没有匹配的 Claude Desktop 安装包。请先安装或更新 Claude，或清空路径重新检测。");
            Dependency(detected,"Claude.exe",true);
            var open=IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners();
            if(open.Any(x=>x.Port==CagePort))Discovery.CheckCageOwner(CagePort,MihomoExe);
            Guard.Require(!open.Any(x=>x.Port==RelayPort),
                "中继端口已被占用。请先停用原保护或为新中继选择其他端口。不要结束未知的占用程序。");
        }
    }
    // The companion service is built AnyCPU. Its PE machine is I386 even
    // on x64. Read managed metadata without executing the candidate.
    internal static bool IsManagedGuard(string path, string file, ushort machine) {
        if(machine!=0x14c || !Guard.Names.Equals(file,"MihomoAppGuard.exe") ||
           !Guard.Names.Equals(path,Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
               @"Mihomo-Kill-Switch\MihomoAppGuard.exe"))) return false;
        var name=System.Reflection.AssemblyName.GetAssemblyName(path);
        return name.Name=="MihomoAppGuard" &&
            name.ProcessorArchitecture==System.Reflection.ProcessorArchitecture.MSIL;
    }
    internal static void Dependency(string path,string file,bool inspect) {
        Guard.Require(!String.IsNullOrEmpty(path) && path.Length<260 && Regex.IsMatch(path,@"^[a-zA-Z]:\\") &&
            !path.Substring(2).Contains(":") && !path.Any(Char.IsControl) && !path.Contains("\"") &&
            Guard.Names.Equals(Path.GetFullPath(path),path) && Guard.Names.Equals(Path.GetFileName(path),file),
            "请选择本地安装的 "+file+"，使用完整绝对路径。");
        if(!inspect)return;
        Guard.Require(new DriveInfo(path.Substring(0,3)).DriveType==DriveType.Fixed && File.Exists(path),"找不到本地组件 "+file+"。");
        for(string part=path;part!=null;part=Path.GetDirectoryName(part)) {
            Guard.Require((File.GetAttributes(part)&FileAttributes.ReparsePoint)==0,"依赖路径存在链接，请选择实际安装位置。");
        }
        using(var fs=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete))
        using(var br=new BinaryReader(fs)){
            Guard.Require(fs.Length>128 && br.ReadUInt16()==0x5a4d,"不是有效的 Windows 可执行文件。");
            fs.Position=60; int offset=br.ReadInt32();
            Guard.Require(offset>0 && offset<fs.Length-26,"程序 PE 标头无效。");
            fs.Position=offset;
            Guard.Require(br.ReadUInt32()==0x4550,"Invalid PE signature.");
            ushort machine=br.ReadUInt16();
            Guard.Require(machine==0x8664 || IsManagedGuard(path,file,machine),"需要 Windows x64 版本的 "+file+"。");
        }
    }
    internal void Save() {
        Install.VerifyData();
        string stage = Guard.RandomChild(Install.Data);
        try {
            var fields=Install.Json.Deserialize<Dictionary<string,object>>(Install.Json.Serialize(this));
            if(String.IsNullOrEmpty(CageTunInterface)) fields.Remove("CageTunInterface");
            if(String.IsNullOrEmpty(CageTcpUpstreamHash)) fields.Remove("CageTcpUpstreamHash");
            Guard.WriteNew(stage,Install.Json.Serialize(fields));
            Guard.Trusted(stage,false);
            if(Guard.Exists(Install.Config)) File.Replace(stage,Install.Config,Install.Backup,true);
            else File.Move(stage,Install.Config);
        } finally { if(File.Exists(stage))File.Delete(stage); }
    }
}

internal static class Discovery {
    const string Family="Claude_pzs8sxrjxfjjc";
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    static extern int GetPackagesByPackageFamily(string family,ref uint count,[Out]IntPtr[] packages,ref uint size,IntPtr buffer);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    static extern int GetPackagePathByFullName(string fullName,ref uint length,StringBuilder path);
    internal static string Claude() {
        uint count=0,size=0;
        if(GetPackagesByPackageFamily(Family,ref count,null,ref size,IntPtr.Zero)!=122 || count==0 || count>256 || size>524288) return "";
        var names=new IntPtr[count];
        IntPtr memory=Marshal.AllocHGlobal(checked((int)size*2));
        try {
            if(GetPackagesByPackageFamily(Family,ref count,names,ref size,memory)!=0)return "";
            var candidates=new List<string>();
            foreach(IntPtr n in names){
                if(n==IntPtr.Zero)continue;
                string full=Marshal.PtrToStringUni(n); uint length=32768;
                var b=new StringBuilder((int)length);
                if(GetPackagePathByFullName(full,ref length,b)!=0)continue;
                string f=Path.Combine(b.ToString(),@"app\Claude.exe");
                if(File.Exists(f))candidates.Add(f);
            }
            return candidates.Count==1?candidates[0]:"";
        }finally{Marshal.FreeHGlobal(memory);}
    }
    internal static void CheckCageOwner(int port,string expected) {
        const string denied="权限不足，无法核实 Cage 监听进程。请用当前 Windows 账户以普通权限启动 ClaudeCage 及其 Mihomo 核心，再重试。请勿以管理员身份运行专项保护面板。";
        const string unavailable="无法确认 Cage 监听进程。请检查 ClaudeCage 核心是否仍在运行，确认与面板使用同一账户和普通权限后重试。";
        try {
            using(var query=new ManagementObjectSearcher(@"root\StandardCimv2","SELECT LocalAddress,OwningProcess FROM MSFT_NetTCPConnection WHERE State=2 AND LocalPort="+port))
            using(var rows=query.Get()){
                int count=rows.Count;
                Guard.Require(count!=0,"Cage 监听已停止。请检查 ClaudeCage 核心与本地端口后重试。");
                Guard.Require(count==1,"Cage 端口存在多个监听。请检查端口冲突，勿结束未知进程。");
                foreach(ManagementObject row in rows)using(row){
                    Guard.Require((string)row["LocalAddress"]=="127.0.0.1","Cage 端口未仅监听本机回环地址。请检查端口是否被其他程序占用。");
                    using(var p=Process.GetProcessById(Convert.ToInt32(row["OwningProcess"]))){
                        var module=p.MainModule;
                        Guard.Require(module!=null,unavailable);
                        Guard.Require(Guard.Names.Equals(module.FileName,expected),"Cage 端口的监听程序与所选 mihomo.exe 路径不符。请核对 ClaudeCage 的核心路径与端口。");
                    }
                }
            }
        } catch(UnauthorizedAccessException) { throw new InvalidOperationException(denied); }
        catch(System.ComponentModel.Win32Exception e) { throw new InvalidOperationException(e.NativeErrorCode==5?denied:unavailable); }
        catch(ManagementException e) { throw new InvalidOperationException(e.ErrorCode==ManagementStatus.AccessDenied?denied:unavailable); }
        catch(InvalidOperationException) { throw; }
        catch(Exception) { throw new InvalidOperationException(unavailable); }
    }
    internal static string Describe(string file) {
        if(String.IsNullOrEmpty(file)||!Regex.IsMatch(file,@"^[A-Za-z]:\\")||!File.Exists(file))return "缺失";
        try {
            string version=FileVersionInfo.GetVersionInfo(file).FileVersion;
            return !String.IsNullOrWhiteSpace(version) ? version : "未标版本 · "+Guard.Hash(file).Substring(0,10);
        } catch {return "无法读取";}
    }
    static IEnumerable<string> CageDirs(string local,string pf) {
        foreach(string p in new[]{pf,Path.Combine(local,"Programs"),local}) foreach(string n in new[]{"ClaudeCage","Cage","Claude Cage"})
            yield return Path.Combine(p,n);
        foreach(DriveInfo d in DriveInfo.GetDrives().Where(x=>x.DriveType==DriveType.Fixed && x.IsReady))
            foreach(string n in new[]{"Cage","ClaudeCage"}) yield return Path.Combine(d.RootDirectory.FullName,n);
        foreach(RegistryKey hive in new[]{Registry.CurrentUser,Registry.LocalMachine})
        using(var uninstall=hive.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Uninstall")){
            if(uninstall==null)continue;
            foreach(string name in uninstall.GetSubKeyNames()){
                using(var k=uninstall.OpenSubKey(name)){
                    if(k==null || !Regex.IsMatch(Convert.ToString(k.GetValue("DisplayName")),@"^(Claude\s*)?Cage\b",RegexOptions.IgnoreCase))continue;
                    var p=Convert.ToString(k.GetValue("InstallLocation")).Trim('"');
                    if(Regex.IsMatch(p,@"^[a-zA-Z]:\\"))yield return p;
                }
            }
        }
    }
    static string Pick(string file,IEnumerable<string> dirs) {
        foreach(string d in dirs) {
            try{
                string p=Path.GetFullPath(Path.Combine(d,file));
                if(File.Exists(p) && Regex.IsMatch(p,@"^[A-Za-z]:\\"))return p;
            }catch(IOException){}catch(ArgumentException){}catch(NotSupportedException){}
        }
        return "";
    }
    internal static Settings Scan() {
        string pf=Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        string local=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var result=new Settings();
        result.ClaudeExe=""; // Empty means rediscover the registered package after Store updates.
        var roots=CageDirs(local,pf).Distinct(Guard.Names).SelectMany(p=>new[]{Path.Combine(p,"resources"),p}).ToList();
        result.CageExe=Pick("cage.exe",roots);
        if(!String.IsNullOrEmpty(result.CageExe))roots.Insert(0,Path.GetDirectoryName(result.CageExe));
        result.MihomoExe=Pick("mihomo.exe",roots);
        result.NodeExe=Pick("node.exe",new[]{Path.Combine(pf,"nodejs"),Path.Combine(local,@"Programs\nodejs"),Path.Combine(local,"nodejs")}
            .Concat((Environment.GetEnvironmentVariable("PATH")??"").Split(';').Select(x=>x.Trim('"')).Where(s=>Regex.IsMatch(s,@"^[A-Za-z]:\\"))));
        result.ClashGuardExe=Pick("MihomoAppGuard.exe",new[]{Path.Combine(pf,"Mihomo-Kill-Switch"),Path.Combine(pf,"ClashKillSwitch")});
        return result;
    }
    internal static string Helpers(string app) {
        if(String.IsNullOrEmpty(app)||!Guard.Names.Equals(app,Claude())||!File.Exists(app))return "请安装当前账户的 Claude Desktop MSIX，或留空使用已注册安装包。";
        string resources=Path.Combine(Path.GetDirectoryName(app),"resources");
        if(!Directory.Exists(resources))return "Claude 已安装，未找到 resources 辅助目录。";
        var names=new[]{"cowork-svc.exe","github-mcp-server.exe","claude-ssh-proxy.exe","chrome-native-host.exe"};
        try{
            int count=Directory.EnumerateFiles(resources,"*.exe",SearchOption.AllDirectories).Count(f=>names.Contains(Path.GetFileName(f),Guard.Names));
            return "Claude "+Describe(app)+" · "+count+" 个辅助程序（含可选组件）";
        }catch(Exception){return "辅助程序将在启用前复查。";}
    }
}
