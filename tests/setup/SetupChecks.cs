using System;
using System.Linq;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Reflection;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using System.Web.Script.Serialization;

internal static class SetupChecks {
    static int passed;
    static string root;
    static void Check(bool condition,string label){
        if(!condition)throw new Exception("Failed: "+label);
        passed++;Console.WriteLine("PASS "+label);
    }
    static void Reject(Action f,string label) {
        try { f(); } catch(Exception) { Check(true,label);return; }
        throw new Exception("Unexpected acceptance: "+label);
    }
    static string Child(string name){return Path.Combine(root,name);}
    static string Combine(string p,string f){return Path.Combine(p,f);}
    static Receipt Files(string dir,string version,string marker) {
        Directory.CreateDirectory(dir);
        var r=new Receipt { Product=Receipt.Identity,Version=version,OwnerSid=Guard.Sid,Files=new Dictionary<string,string>() };
        foreach(var n in new[]{"Setup.exe","ClaudeDesktopProtection.exe","Disable.ps1","UserSetup.ps1"}){
            string file=Combine(dir,n);
            File.WriteAllText(file,marker+n);
            r.Files[n]=Guard.Hash(file);
        }
        return r;
    }
    static bool Matches(string dir,Receipt r){return r.Files.All(kv=>Guard.Hash(Path.Combine(dir,kv.Key))==kv.Value);}
    static void Transactions(){
        string current=Child("安装目录 with spaces"),candidate=Child("升级"),backup=Child("rollback");
        Directory.CreateDirectory(backup);
        var original=Files(current,"1.0.0-rc.1","old");
        var updated=Files(candidate,"1.0.0-rc.2","new");
        original.Validate();updated.Validate();
        original.Accept("--upgrade",updated.Version,updated.Files[Receipt.Setup]);
        original.Accept("--repair",original.Version,original.Files[Receipt.Setup]);
        Check(true,"allow explicit upgrade and exact repair");
        Reject(()=>original.Accept("--repair",original.Version,updated.Files[Receipt.Setup]),"reject replacement through repair");
        Reject(()=>updated.Accept("--upgrade",original.Version,original.Files[Receipt.Setup]),"reject downgrade through upgrade");
        Reject(()=>updated.Accept("--rollback",original.Version,original.Files[Receipt.Setup]),"reject unrecorded rollback");
        updated.PreviousHash=original.Files[Receipt.Setup];
        updated.Accept("--rollback",original.Version,original.Files[Receipt.Setup]);
        Check(Receipt.Compare("1.0.0","1.0.0-rc.99")>0 && Receipt.Compare("1.1.0-rc.11","1.1.0-rc.2")>0,"numeric RC ordering and recorded rollback");
        File.WriteAllText(Combine(current,"personal.txt"),"keep");
        using(var t=new FileTransaction(current,backup)){
            t.Replace(candidate,original,updated);
            Check(Matches(current,updated),"apply staged upgrade");
        }
        Check(Matches(current,original),"rollback upon failure after placement");
        updated=Files(candidate,"1.0.0-rc.2","new");
        File.WriteAllText(Combine(current,"foreign.exe"),"keep");
        File.WriteAllText(Combine(candidate,"foreign.exe"),"other");
        updated.Files["foreign.exe"]=Guard.Hash(Combine(candidate,"foreign.exe"));
        using(var t=new FileTransaction(current,backup))Reject(()=>t.Replace(candidate,original,updated),"foreign file collision prevented");
        updated.Files.Remove("foreign.exe");
        Check(File.ReadAllText(Combine(current,"foreign.exe"))=="keep" && Matches(current,original),"collision leaves originals and unknown file intact");
        File.AppendAllText(Combine(candidate,"Disable.ps1"),"tampered");
        using(var t=new FileTransaction(current,backup))Reject(()=>t.Replace(candidate,original,updated),"tampered payload rejected");
        updated=Files(candidate,"1.0.0-rc.2","new");
        using(var hold=new FileStream(Combine(current,"UserSetup.ps1"),FileMode.Open,FileAccess.Read,FileShare.Read)){
            using(var t=new FileTransaction(current,backup))Reject(()=>t.Replace(candidate,original,updated),"locked file fails closed");
        }
        Check(Matches(current,original),"partial move restored");
        using(var t=new FileTransaction(current,backup)){t.Replace(candidate,original,updated);t.Commit();}
        Check(Matches(current,updated) && Matches(backup,original),"committed upgrade preserves prior set");
        string repaired=Child("repair"),backup2=Child("repair-backup");
        Directory.CreateDirectory(backup2);
        var same=Files(repaired,"1.0.0-rc.2","new");
        File.Delete(Combine(current,"Disable.ps1"));
        using(var t=new FileTransaction(current,backup2)){t.Replace(repaired,updated,same);t.Commit();}
        Check(Matches(current,updated),"repair missing file");
        string removed=Child("uninstall");
        Directory.CreateDirectory(removed);
        using(var t=new FileTransaction(current,removed)){t.Replace(null,updated,null);t.Commit();}
        Check(Matches(removed,updated) && File.ReadAllText(Combine(current,"personal.txt"))=="keep","uninstall preserves personal files");
        Check(Directory.GetFiles(current).Length==2 && File.ReadAllText(Combine(current,"foreign.exe"))=="keep","uninstall preserves unknown executable");
        Reject(()=>updated.Accept("--install",original.Version,""),"reject implicit takeover");
        updated.Product="another-product";
        Reject(()=>updated.Validate(),"reject unowned receipt");
        updated.Product=Receipt.Identity;
        updated.Files.Add(@"..\invalid.exe",new string('A',64));
        Reject(()=>updated.Validate(),"reject traversing manifest");
    }
    static Settings Valid(){
        return new Settings{CageExe=@"E:\程序 目录\Cage\resources\cage.exe",MihomoExe=@"E:\程序 目录\Cage\resources\mihomo.exe",
            NodeExe=@"C:\Program Files\nodejs\node.exe",ExpectedCountry="US",OwnerSid=Guard.Sid};
    }
    static void Configuration(){
        Check(!Settings.IsManagedGuard(Child("MihomoAppGuard.exe"),"MihomoAppGuard.exe",0x14c),"AnyCPU exception excludes nonstandard locations");
        Check(!Settings.IsManagedGuard(Child("node.exe"),"node.exe",0x14c),"native dependencies still require x64");
        var s=Valid();
        s.Validate(Guard.Sid,false);
        Check(s.Strict&&s.CagePort==17896&&s.RelayPort==18447&&s.CheckSeconds==15&&s.ValidSeconds==60&&s.RecoveryMatches==2,"defaults and localized non-system-drive paths");
        s.ExpectedCountry="";s.ExpectedExitIps=new[]{"192.0.2.4","2001:db8::4"};
        s.Validate(Guard.Sid,false);
        string cfg=Child("config.json");
        File.WriteAllText(cfg,Install.Json.Serialize(s),Encoding.UTF8);
        Check(Settings.Load(cfg).CageExe==s.CageExe,"Unicode JSON roundtrip");
        File.WriteAllText(cfg,"{\"password\":\"test\"}");
        Reject(()=>Settings.Load(cfg),"unapproved fields rejected");
        Reject(()=>s.Validate("S-1-5-18-other",false),"owner mismatch");
        s=Valid();s.RelayPort=s.CagePort;Reject(()=>s.Validate(Guard.Sid,false),"port conflict");
        s=Valid();s.RelayPort=1023;Reject(()=>s.Validate(Guard.Sid,false),"reserved port");
        s=Valid();s.CheckSeconds=21;Reject(()=>s.Validate(Guard.Sid,false),"polling interval exceeds supported range");
        s=Valid();s.ValidSeconds=10;Reject(()=>s.Validate(Guard.Sid,false),"invalid expiry");
        s=Valid();s.RecoveryMatches=1;Reject(()=>s.Validate(Guard.Sid,false),"insufficient recovery matches");
        s=Valid();s.ExpectedCountry="";Reject(()=>s.Validate(Guard.Sid,false),"expected exit mandatory");
        s=Valid();s.ExpectedCountry="USA";Reject(()=>s.Validate(Guard.Sid,false),"bad country");
        s=Valid();s.ExpectedExitIps=new[]{"127.0.0.1"};Reject(()=>s.Validate(Guard.Sid,false),"loopback rejected");
        s=Valid();s.NodeExe=@"\\host\share\node.exe";Reject(()=>s.Validate(Guard.Sid,false),"UNC rejected");
        s=Valid();s.NodeExe=@"C:\folder\..\node.exe";Reject(()=>s.Validate(Guard.Sid,false),"noncanonical path rejected");
        s=Valid();s.CageExe=@"E:\apps\cage.exe:script";Reject(()=>s.Validate(Guard.Sid,false),"alternate streams rejected");
        s=Valid();s.FirefoxExe=@"C:\Program Files\Mozilla Firefox\firefox.exe";Reject(()=>s.Validate(Guard.Sid,false),"personal Firefox rejected");
        s=Valid();s.Linked=true;s.ClashGuardExe=@"E:\tools\MihomoAppGuard.exe";Reject(()=>s.Validate(Guard.Sid,false),"untrusted integration rejected");
    }
    static void LockedImages(string setup) {
        string current=Child("mapped-app"), backup=Child("mapped-reserve"), candidate=Child("mapped-update");
        Directory.CreateDirectory(backup);
        var old=Files(current,"1.0.0-rc.1","original");
        var newer=Files(candidate,"1.0.0-rc.2","replacement");
        var dll=Combine(current,"Filter.dll");
        using(var src=Assembly.Load(File.ReadAllBytes(setup)).GetManifestResourceStream("Payload.Filter.dll"))
        using(var dest=File.Create(dll))src.CopyTo(dest);
        old.Files["Filter.dll"]=Guard.Hash(dll);
        File.WriteAllText(Combine(candidate,"Filter.dll"),"changed image");
        newer.Files["Filter.dll"]=Guard.Hash(Combine(candidate,"Filter.dll"));
        var info=new ProcessStartInfo(Assembly.GetExecutingAssembly().Location,"--map \""+dll+"\"") {
            UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true
        };
        using(var proc=Process.Start(info)) {
            try {
                Check(proc.StandardOutput.ReadLine()=="MAPPED","real .NET LoadFrom of packaged Filter.dll in an independent process");
                bool blocked=false;
                try {ReplacementLocks.Preflight(current,old);}
                catch(InUseException e){blocked=e.Message.Contains("Filter.dll");}
                Check(blocked,"mapped image detected before maintenance");
                foreach(var target in new[]{newer,null}){
                    bool browserTouched=false,refused=false;
                    using(var txn=new FileTransaction(current,backup)){
                        try {txn.Replace(candidate,old,target,delegate{browserTouched=true;});}
                        catch(InUseException){refused=true;}
                    }
                    Check(refused && !browserTouched && Matches(current,old) && !Directory.GetFiles(backup).Any(),
                        target==null?"locked uninstall preserves all files and browser":"locked upgrade preserves all files and browser");
                }
            } finally {
                if(!proc.HasExited){proc.StandardInput.WriteLine("release");proc.StandardInput.Close();}
                Check(proc.WaitForExit(15000) && proc.ExitCode==0,"mapped process released normally");
            }
        }
        ReplacementLocks.Preflight(current,old);
        using(var txn=new FileTransaction(current,backup)){txn.Replace(candidate,old,newer);txn.Commit();}
        Check(Matches(current,newer)&&Matches(backup,old),"upgrade works after releasing loaded image");
        string final=Child("mapped-removed");
        Directory.CreateDirectory(final);
        using(var txn=new FileTransaction(current,final)){txn.Replace(null,newer,null);txn.Commit();}
        Check(!Directory.GetFiles(current).Any() && Matches(final,newer),"uninstall works after releasing loaded image");
    }
    static void LateCleanup() {
        string dir=Child("deferred");
        var r=Files(dir,"1.0.0-rc.1","late");
        var issues=new List<string>();var queued=new List<string>();
        Action<string> fakeLock=path=>{
            if(Path.GetFileName(path)=="ClaudeDesktopProtection.exe")throw new UnauthorizedAccessException();
            if(Path.GetFileName(path)=="Setup.exe")throw new IOException();
            File.Delete(path);
        };
        bool delayed=Install.CleanupManaged(dir,r.Files,path=>{},fakeLock,path=>{queued.Add(path);return true;},issues);
        Check(delayed && issues.Count==0 && queued.Count==3 && queued.Last()==dir &&
            Directory.GetFiles(dir).Length==2,"late lock queues only known files then directory while cleaning remaining entries");
        dir=Child("foreign-late");
        r=Files(dir,"1.0.0-rc.1","late");
        queued.Clear();
        File.WriteAllText(Path.Combine(dir,"foreign.log"),"user file");
        File.AppendAllText(Path.Combine(dir,"Setup.exe"),"modified");
        Install.CleanupManaged(dir,r.Files,path=>{},fakeLock,path=>{queued.Add(path);return true;},issues);
        Check(queued.Count==1 && Path.GetFileName(queued[0])=="ClaudeDesktopProtection.exe" && issues.Count!=0 &&
            File.Exists(Path.Combine(dir,"foreign.log")) && File.Exists(Path.Combine(dir,"Setup.exe")),"do not schedule unknown files, modified images or their directory");
        dir=Child("queue-failure");
        r=Files(dir,"1.0.0-rc.1","late");
        queued.Clear();issues.Clear();
        Install.CleanupManaged(dir,r.Files,path=>{},fakeLock,path=>{queued.Add(path);return false;},issues);
        Check(issues.Count>=2 && Directory.GetFiles(dir).Length==2 && queued.Count==2,"continue after failed reboot scheduling");
        dir=Child("desktop-removed");
        Directory.CreateDirectory(dir);
        var shortcuts=new Dictionary<string,string>();
        foreach(var name in new[]{"owned-desktop-0.lnk","owned-desktop-1.lnk"}){
            var shortcut=Path.Combine(dir,name);
            File.WriteAllText(shortcut,"previous shortcut");
            shortcuts.Add(name,Guard.Hash(shortcut));
        }
        issues.Clear();
        Install.CleanupManaged(dir,shortcuts,path=>{},File.Delete,path=>false,issues);
        Check(issues.Count==0 && !Directory.Exists(dir),"clean the two managed desktop shortcut backups");
        Check(!Receipt.SafeName("owned-desktop-0.lnk"),"desktop shortcut backups are never installer payload entries");
    }
    static void Recovery(){
        string owner=Guard.Sid;
        Install.RequireReusable(owner,null,null,false,false);
        Install.RequireReusable(owner,owner,owner,false,false);
        Check(true,"reuse retained product data after clean or configured uninstall");
        Reject(()=>Install.RequireReusable(owner,"S-1-0-0",null,false,false),"cross-user reinstall rejected");
        Reject(()=>Install.RequireReusable(owner,owner,"S-1-0-0",false,false),"other owner's retained backup rejected");
        Reject(()=>Install.RequireReusable(owner,owner,null,true,false),"active ledger or pending policy blocks takeover");
        Reject(()=>Install.RequireReusable(owner,owner,null,false,true),"interrupted maintenance blocks new installation");

        string folder=Child("incomplete"),marker=Child("browser.owner");
        Action<string,bool> verify=delegate(string p,bool directory){
            Guard.Require(p==(directory?folder:marker),"unexpected path");
        };
        File.WriteAllText(marker,Receipt.Identity);
        Check(Browser.ReleaseEmpty(folder,marker,verify) && !File.Exists(marker),"release orphaned receipt when no browser was written");
        Directory.CreateDirectory(folder);
        File.WriteAllText(marker,Receipt.Identity);
        Check(Browser.ReleaseEmpty(folder,marker,verify) && !File.Exists(marker) && !Directory.Exists(folder),"empty Firefox reservation recovered after failed installation");
        Directory.CreateDirectory(folder);
        File.WriteAllText(marker,"unknown");
        Reject(()=>Browser.ReleaseEmpty(folder,marker,verify),"do not remove unknown browser reservation");
        File.WriteAllText(marker,Receipt.Identity);
        string unknown=Path.Combine(folder,"preserve.txt");
        File.WriteAllText(unknown,"original");
        Check(!Browser.ReleaseEmpty(folder,marker,verify) && File.Exists(marker) && File.ReadAllText(unknown)=="original","partial installation preserves nonempty directory and receipt");
        File.Move(unknown,Child("preserved.txt"));
        Check(Browser.ReleaseEmpty(folder,marker,verify) && !File.Exists(marker),"retry removal after preserving unknown files");
        string template="{\"HTTPProxy\":\"127.0.0.1:@RELAY_PORT@\",\"handler\":\"@LINK_HANDLER@\"}";
        string path=@"C:\Program Files\ClaudeDesktopProtection\ClaudeLink.exe";
        string policy=Browser.RenderPolicy(template,path,18447);
        Browser.RequireManagedPolicy(policy,Browser.RenderPolicy(template,path,18447));
        Check(policy.Contains(@"\\ClaudeLink.exe") && policy.Contains("127.0.0.1:18447"),"render exact handler and relay in setup policy");
        Reject(()=>Browser.RequireManagedPolicy(policy.Replace("{","{\"custom\":true,"),policy),"policy with matching fragments but custom settings is preserved");
        Reject(()=>Browser.RequireManagedPolicy(Browser.RenderPolicy(template,path,18448),policy),"policy using another relay is preserved");
    }
    static void BrowserCompletion(){
        string folder=Child("draining"),marker=Child("draining.owner");
        string extra=Path.Combine(folder,"late.tmp");
        Directory.CreateDirectory(folder);
        File.WriteAllText(extra,"fixture");
        File.WriteAllText(marker,Receipt.Identity);
        Action<string,bool> verify=(p,d)=>Guard.Require(p==(d?folder:marker),"wrong path");
        Func<bool> finish=()=>Browser.ReleaseEmpty(folder,marker,verify);
        int ticks=0;
        Browser.WaitForCleanup(finish,3,ms=>{
            Check(ms==200 && File.Exists(marker) && File.ReadAllText(extra)=="fixture","pending vendor files preserved");
            if(++ticks==2)File.Move(extra,Child("vendor-finished.tmp"));
        });
        Check(ticks==2 && !File.Exists(marker) && !Directory.Exists(folder),"late vendor cleanup succeeds in a single uninstall");
        Directory.CreateDirectory(folder);
        File.WriteAllText(extra,"keep");
        File.WriteAllText(marker,Receipt.Identity);
        ticks=0;
        Reject(()=>Browser.WaitForCleanup(finish,2,ms=>ticks++),"persistent unknown contents block uninstall");
        Check(ticks==2 && File.Exists(marker) && File.ReadAllText(extra)=="keep","bounded wait retains marker and unknown file");
        ticks=0;
        Reject(()=>Browser.WaitForCleanup(finish,0,ms=>ticks++),"no vendor process means no retries");
        Check(ticks==0,"no unconditional delay");
        Reject(()=>Browser.WaitForCleanup(finish,3,ms=>{ticks++;File.WriteAllText(marker,"altered");}),"changed ownership halts cleanup");
        Check(ticks==1 && File.Exists(extra) && File.ReadAllText(marker)=="altered","ownership checked again on retry");
        ticks=0;
        Browser.WaitForCleanup(()=>{if(ticks==0)throw new IOException("busy",unchecked((int)0x80070020));return true;},1,ms=>ticks++);
        Check(ticks==1,"transient sharing violation retried");
        ticks=0;
        Reject(()=>Browser.WaitForCleanup(()=>{throw new IOException("other");},3,ms=>ticks++),"unexpected IO error propagates");
        Check(ticks==0,"no retry for unrelated IO error");
        var err=new InUseException(@"C:\private\Filter.dll",new IOException("secret",unchecked((int)0x80070020)));
        string line=Program.FailureLine(err,32);
        Check(line.Contains("code=32") && line.Contains("file=Filter.dll") && line.Contains("80070020") &&
            !line.Contains("private") && !line.Contains("secret"),"quiet failure redacts paths and exception messages");
        bool missing=false;
        try{using(ReplacementLocks.Reserve(Child("never-present"))){}}catch(FileNotFoundException){missing=true;}
        Check(missing,"missing file not falsely reported as a lock");
    }
    static void OptionalBrowser(){
        string record=Browser.PauseAdvice("更改配置");
        Check(record.Contains("停用保护") && record.Contains("中继") && record.Contains("直连") &&
            record.Contains("启用或修复保护"),"pause guidance distinguishes relay stop from disabling protection");
        foreach(string op in new[]{"--configure","--configure-file","--restore-config"}) {
            Check(Browser.Configuring(op),"configuration operation mapped "+op);
            Reject(()=>Browser.ConfirmMaintenance(op,BrowserState.DesktopOnly,true,false),"configuration blocked on ledger alone "+op);
            Reject(()=>Browser.ConfirmMaintenance(op,BrowserState.Installed,true,true),"configured Firefox protected "+op);
            Reject(()=>Browser.ConfirmMaintenance(op,BrowserState.Installed,false,true),"orphan Firefox policy preserved "+op);
            Reject(()=>Browser.ConfirmMaintenance(op,BrowserState.Other,false,false),"unknown Firefox ownership preserved "+op);
            Browser.ConfirmMaintenance(op,BrowserState.DesktopOnly,false,false);
            Browser.ConfirmMaintenance(op,BrowserState.Installed,false,false);
        }
        Check(!Browser.Configuring("--repair") && !Browser.Configuring("--remove-firefox"),"separate program repair and browser removal");
        string active=Browser.InstalledAdvice("153.9.0",true);
        Check(active.Contains("153.9.0") && active.Contains("无需重复安装") &&
            active.Contains("打开专用 Firefox") && active.Contains("停用保护"),"installed version and protected use visible");
        Check(Browser.InstalledAdvice("153.9.0",false).Contains("启用或修复保护"),"disabled browser needs protection before launch");
        Check(Browser.Describe(BrowserState.DesktopOnly,"").Contains("未安装") &&
            Browser.Describe(BrowserState.Incomplete,"").Contains("不完整") &&
            Browser.Describe(BrowserState.Other,"").Contains("归属"),"distinguish missing, partial and unowned Firefox");
        var empty=Browser.Classify(false,false,false,false,false);
        var installed=Browser.Classify(true,true,true,true,false);
        Check(empty==BrowserState.DesktopOnly && installed==BrowserState.Installed,"distinguish desktop-only from deployed Firefox");
        Browser.ConfirmMaintenance("--firefox-msi",empty,false,false);
        Browser.ConfirmMaintenance("--uninstall",empty,false,false);
        Browser.ConfirmMaintenance("--remove-firefox",installed,false,false);
        Check(true,"allow optional deployment, independent uninstall and owned removal while inactive");
        Reject(()=>Browser.ConfirmMaintenance("--firefox-msi",empty,true,false),"no deployment while desktop protected");
        Reject(()=>Browser.ConfirmMaintenance("--remove-firefox",installed,true,false),"no browser removal while protected");
        Reject(()=>Browser.ConfirmMaintenance("--uninstall",installed,true,false),"no protected application teardown");
        Reject(()=>Browser.ConfirmMaintenance("--remove-firefox",installed,false,true),"preserve old policy backup");
        Reject(()=>Browser.ConfirmMaintenance("--firefox-msi",installed,false,false),"no silent Firefox replacement");
        Reject(()=>Browser.ConfirmMaintenance("--remove-firefox",empty,false,false),"no browser removal when absent");
        var missing=Browser.Classify(true,true,false,true,false);
        Check(missing==BrowserState.Incomplete && Browser.Classify(true,false,false,false,false)==BrowserState.Incomplete,"partial deployment never treated as desktop-only");
        Reject(()=>Browser.ConfirmMaintenance("--firefox-msi",missing,false,false),"no recreation over partial installation");
        Browser.ConfirmMaintenance("--remove-firefox",missing,false,false);
        var unknown=Browser.Classify(false,true,true,true,false);
        Reject(()=>Browser.ConfirmMaintenance("--remove-firefox",unknown,false,false),"preserve Firefox without install receipt");
        Reject(()=>Browser.ConfirmMaintenance("--uninstall",Browser.Classify(false,false,false,false,true),false,true),"preserve orphaned backup");
        var c=Valid();
        var saved=Install.Json.Serialize(c);
        c.Validate(Guard.Sid,false);
        Check(saved==Install.Json.Serialize(c) && c.FirefoxExe==Browser.Executable,"desktop configuration independent of component state");
    }
    static void Inspect(string file) {
        var a=Assembly.Load(File.ReadAllBytes(file));
        var resources=a.GetManifestResourceNames();
        var expected=new HashSet<string>(new[]{"ClaudeDesktopProtection.exe","ClaudeLink.exe","Common.ps1","Enable.ps1","Repair.ps1","Disable.ps1","Open.ps1","DesktopLifecycle.ps1","Status.ps1","Filter.dll","Firefox-policies.json","relay.cjs","UserSetup.ps1","Watch.ps1","Manage-WebLinks.ps1","ClaudeWebLinks.exe"});
        expected.Add("ClaudeDesktop.ico");
        expected.Add("ProtectedFirefox.ico");
        Check(resources.Length==expected.Count+1 && resources.Contains("Hashes") && expected.All(x=>resources.Contains("Payload."+x)),"allowlisted payload only");
        using(var sr=new StreamReader(a.GetManifestResourceStream("Hashes"))){
            for(string line;(line=sr.ReadLine())!=null;){
                string[] parts=line.Split(' ');
                string name=parts[1];
                if(!expected.Remove(name)) throw new Exception("Unexpected resource: "+name);
                using(var item=a.GetManifestResourceStream("Payload."+name))
                using(var sha=SHA256.Create()) {
                    string hash=BitConverter.ToString(sha.ComputeHash(item)).Replace("-","");
                    if(parts[0]!=hash) throw new Exception("Resource mismatch: "+name);
                }
            }
        }
        Check(expected.Count==0,"every embedded file covered by SHA-256");
    }
    static int Main(string[] args) {
        if(args.Length==2 && args[0]=="--map"){
            var image=Assembly.LoadFrom(args[1]);
            if(image.GetType("DesktopProtectionFilter")==null)return 4;
            Console.WriteLine("MAPPED");Console.Out.Flush();Console.ReadLine();
            GC.KeepAlive(image);return 0;
        }
        if(args.Length!=2||Directory.Exists(args[0]))return 3;
        root=args[0];
        Directory.CreateDirectory(root);
        Check(WebAssociations.IsOurs("claudedesktopprotection.weblinks") && !WebAssociations.IsOurs("MSEdgeHTM") && !WebAssociations.IsOurs(null),"only own browser ProgID");
        Check(!WebAssociations.Chosen("MSEdgeHTM",WebAssociations.ProgId) && WebAssociations.Chosen(null,"",WebAssociations.ProgId),"effective protocol choice matches removal script");
        Transactions();Configuration();Recovery();BrowserCompletion();OptionalBrowser();Inspect(args[1]);LockedImages(args[1]);LateCleanup();
        Console.WriteLine("{0} setup checks passed.",passed);
        return 0;
    }
}
