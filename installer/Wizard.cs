using System;
using System.Drawing;
using System.Windows.Forms;
using System.IO;
using System.Collections.Generic;
using System.Linq;
using System.Text;

internal static class Wizard {
    static readonly Color Ink=Color.FromArgb(27,43,56);
    static readonly Color Accent=Color.FromArgb(19,97,90);
    static Font FontOf(float size,FontStyle style) { return new Font("Microsoft YaHei UI",size,style,GraphicsUnit.Point); }
    static Form Window(string title,int width,int height) {
        var f=new Form { Text=title, StartPosition=FormStartPosition.CenterScreen,
          ClientSize=new Size(width,height),Font=FontOf(9F,FontStyle.Regular),BackColor=Color.White,
          ForeColor=Ink, FormBorderStyle=FormBorderStyle.FixedDialog,MaximizeBox=false,MinimizeBox=true,AutoScroll=true };
        f.AutoScaleDimensions=new SizeF(96,96);f.AutoScaleMode=AutoScaleMode.Dpi;
        return f;
    }
    static Label Text(Control p,string text,int x,int y,int w,int h,bool heading=false) {
        var l=new Label { Text=text,Location=new Point(x,y),Size=new Size(w,h),UseMnemonic=false,TextAlign=ContentAlignment.MiddleLeft };
        if(heading)l.Font=FontOf(13F,FontStyle.Bold);
        p.Controls.Add(l);return l;
    }
    static Button ButtonOf(Control p,string text,int x,int y,int w,bool primary=false){
        var b=new Button { Text=text,Location=new Point(x,y),Size=new Size(w,33),FlatStyle=FlatStyle.Flat,Cursor=Cursors.Hand,
            BackColor=primary?Accent:Color.White,ForeColor=primary?Color.White:Ink };
        b.FlatAppearance.BorderColor=primary?Accent:Color.FromArgb(185,196,205);
        p.Controls.Add(b);return b;
    }
    static string LegacyWarning(){
        string legacy=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),@"NativeClaudeGuard\Launcher");
        string prior=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),@"Mihomo-Kill-Switch\protected\ClaudeFirefox");
        return Directory.Exists(legacy)||Directory.Exists(prior) ?
            "检测到旧版启动器或旧版专用浏览器。不会改动原文件、规则、链接或个人资料。请在面板核实后单独迁移。" :
            "保护默认关闭。安装后可先配置依赖和可信出口，再从面板明确启用。";
    }
    internal static int Run(Receipt old){
        string choice=null;
        using(var f=Window(Install.Title,610,405)){
            Text(f,old==null?"安装 Claude Desktop Protection":"维护 Claude Desktop Protection",24,17,568,37,true);
            Text(f,"Windows x64    ·    安装包 "+Release.Version+(old==null?"":"    ·    已安装 "+old.Version),26,57,555,26);
            Text(f,Install.Root,26,87,555,28);
            var notice=Text(f,old==null?LegacyWarning():"维护前请先退出受管应用，并在保护面板停用保护。",26,124,550,55);
            notice.ForeColor=Accent;
            var options=new List<KeyValuePair<string,string>>();
            Action<string,string> add=(op,desc)=>options.Add(new KeyValuePair<string,string>(op,desc));
            if(old==null)add("--install","独立安装");
            else {
                Install.RequireOwner(old,Guard.Sid);
                if(Receipt.Compare(Release.Version,old.Version)>0)add("--upgrade","升级并保留配置");
                else if(Receipt.Compare(Release.Version,old.Version)<0)add("--rollback","回退上一个版本");
                else{
                    add("--configure","配置代理与出口");
                    add("--repair","修复程序文件");
                    add("--restore-config","恢复上次配置");
                    var state=Browser.Inspect();
                    notice.Text=Browser.Describe(state)+(Browser.ProtectionRecorded?"\r\n更改配置或维护 Firefox 前，请先在保护面板「停用保护」。":"");
                    if(state!=BrowserState.DesktopOnly) add("--remove-firefox","移除专用 Firefox");
                    else add("--firefox","选装专用 Firefox");
                    add("--uninstall","卸载本项目");
                }
            }
            for(int i=0;i<options.Count;i++){
                var option=options[i];
                var b=ButtonOf(f,option.Value,26+(i%2)*282,194+(i/2)*44,267,i==0);
                b.Click+=delegate{choice=option.Key;f.DialogResult=DialogResult.OK;};
            }
            var cancel=ButtonOf(f,"关闭",471,350,104);cancel.DialogResult=DialogResult.Cancel;f.CancelButton=cancel;
            if(f.ShowDialog()!=DialogResult.OK)return 1223;
        }
        if(choice=="--configure")return Configure();
        if(choice=="--firefox")return Firefox();
        if(choice!="--install"&&!Program.Confirm(choice))return 1223;
        int rc=Program.Request(choice,null);
        if(rc==0 && choice=="--install"){
            if(MessageBox.Show("已安装，保护尚未启用。桌面保护可独立使用。\r\n现在配置 Claude、ClaudeCage、Node.js 与预期出口吗？\r\n需要保护网页链接时再选装专用 Firefox。",Install.Title,MessageBoxButtons.YesNo,MessageBoxIcon.Information)==DialogResult.Yes)
                Configure();
        } else if(rc==0) MessageBox.Show("操作已完成。",Install.Title);
        return rc;
    }
    internal static int Firefox(){
        Install.RequireOwner(Install.Read(),Guard.Sid);
        Install.VerifyData();
        var state=Browser.Inspect();
        bool enabled=Browser.ProtectionRecorded;
        if(state==BrowserState.Installed && (enabled || !Browser.PolicyBackup)) {
            MessageBox.Show(Browser.InstalledAdvice(Discovery.Describe(Browser.Executable),enabled),Install.Title,
                MessageBoxButtons.OK,MessageBoxIcon.Information);
            return 0;
        }
        if(enabled) {
            MessageBox.Show(Browser.Describe(state)+"\r\n"+Browser.PauseAdvice("维护专用 Firefox"),Install.Title,
                MessageBoxButtons.OK,MessageBoxIcon.Information);
            return 1223;
        }
        Browser.Preflight("--firefox-msi");
        using(var f=new OpenFileDialog { Title="选择 Mozilla 签名的 Firefox ESR x64 离线安装包",Filter="Firefox ESR (*.msi)|*.msi",CheckFileExists=true }){
            if(f.ShowDialog()!=DialogResult.OK)return 1223;
            if(MessageBox.Show("桌面保护可独立使用。网页保护和链接关联才需要此组件。\r\n安装在专用目录\r\n"+Browser.Folder+"\r\n\r\n只使用 Mozilla 官方发行的 x64 ESR 包。安装器将验证签名，不导入个人浏览器资料。",Install.Title,MessageBoxButtons.OKCancel,MessageBoxIcon.Question)!=DialogResult.OK)return 1223;
            int rc=Program.Request("--firefox-msi",f.FileName);
            if(rc==0)MessageBox.Show("已部署专用 Firefox。请在面板重新启用保护，确认就绪后再从面板启动。原有桌面配置未改动。",Install.Title);
            return rc;
        }
    }
    static TextBox Field(Control p,string name,string initial,int x,int y,int size){
        Text(p,name,x,y,132,27);
        var t=new TextBox { Text=initial??"",Location=new Point(x+132,y+1),Width=size,AccessibleName=name };
        p.Controls.Add(t);return t;
    }
    static TextBox PathField(Control p,string name,string value,string leaf,int y) {
        var t=Field(p,name,value,16,y,401);
        var pick=ButtonOf(p,"浏览…",558,y-3,88);
        pick.Click+=delegate{
            using(var d=new OpenFileDialog{Title="选择 "+leaf,Filter=leaf+"|"+leaf,CheckFileExists=true}){
                if(d.ShowDialog()==DialogResult.OK)t.Text=d.FileName;
            }
        };
        return t;
    }
    static int Number(TextBox field) {
        int n;
        Guard.Require(Int32.TryParse(field.Text.Trim(),out n),"请填写整数。");
        return n;
    }
    internal static int Configure() {
        var receipt=Install.Read();
        Install.RequireOwner(receipt,Guard.Sid);
        Install.CheckFiles(receipt,false);
        Install.VerifyData();
        if(Browser.ProtectionRecorded) {
            MessageBox.Show(Browser.PauseAdvice("更改配置"),Install.Title,MessageBoxButtons.OK,MessageBoxIcon.Information);
            return 1223;
        }
        Browser.Preflight("--configure");
        var cfg=Guard.Exists(Install.Config)?Settings.Load(Install.Config):Discovery.Scan();
        Guard.Require(cfg.OwnerSid==Guard.Sid,"仅可配置本人安装。");
        using(var f=Window("配置专项保护",724,559)){
            Text(f,"首次设置与配置维护",22,10,600,38,true);
            Text(f,"仅保存配置。请先停用现有专项保护，完成后从普通用户面板启用。",24,49,671,27);
            var tabs=new TabControl{Location=new Point(22,90),Size=new Size(680,393)};
            var paths=new TabPage("1   运行依赖"){BackColor=Color.White};
            var routes=new TabPage("2   代理和出口"){BackColor=Color.White};
            var checks=new TabPage("3   持续校验"){BackColor=Color.White};
            tabs.TabPages.AddRange(new[]{paths,routes,checks});f.Controls.Add(tabs);
            var claude=PathField(paths,"Claude（留空自动）",cfg.ClaudeExe,"Claude.exe",20);
            var cage=PathField(paths,"ClaudeCage",cfg.CageExe,"cage.exe",65);
            var core=PathField(paths,"Mihomo",cfg.MihomoExe,"mihomo.exe",110);
            var node=PathField(paths,"Node.js",cfg.NodeExe,"node.exe",155);
            var linkedExe=PathField(paths,"Clash 可选联动",cfg.ClashGuardExe,"MihomoAppGuard.exe",200);
            var summary=Text(paths,"",16,245,632,58);
            Action refresh=delegate {
                summary.Text=Discovery.Helpers(String.IsNullOrEmpty(claude.Text)?Discovery.Claude():claude.Text)+
                "\r\nCage "+Discovery.Describe(cage.Text)+" · Mihomo "+Discovery.Describe(core.Text)+" · Node "+Discovery.Describe(node.Text);
            };
            refresh();
            ButtonOf(paths,"重新定位",16,312,115).Click+=delegate{
                var found=Discovery.Scan();
                claude.Text=found.ClaudeExe;cage.Text=found.CageExe;core.Text=found.MihomoExe;node.Text=found.NodeExe;
                linkedExe.Text=found.ClashGuardExe;refresh();
            };
            ButtonOf(paths,"读取版本",143,312,113).Click+=delegate{refresh();};
            var state=Browser.Inspect();
            Text(paths,state==BrowserState.Incomplete ? "缺少专用 Firefox 策略。保存配置时将重建策略。" :
                Browser.Describe(state),272,308,379,40);
            var relay=Field(routes,"本地中继端口",cfg.RelayPort.ToString(),16,22,113);
            var cagePort=Field(routes,"Cage 监听端口",cfg.CagePort.ToString(),340,22,113);
            var route=Field(routes,"线路名（可选）",cfg.RouteName,16,73,476);
            var country=Field(routes,"国家或地区",cfg.ExpectedCountry,16,122,113);
            Text(routes,"两位代码，例如 US。也可以只填出口 IP。",280,119,365,33);
            var ips=Field(routes,"预期出口 IP",String.Join(", ",cfg.ExpectedExitIps??new string[0]),16,171,476);
            Text(routes,"多个地址用英文逗号分隔。国家或地区和出口 IP 至少填一项。请按你的实际线路填写，不要在此粘贴订阅、账户或密码。",18,215,620,60);
            var tunnel=Field(routes,"上游隧道网卡（可选）",cfg.CageTunInterface,16,280,148);
            Text(routes,"例如 Meta。需使用支持 UDP 的上游。留空使用 Cage 默认网卡。",312,280,318,42);
            var strict=new CheckBox{Text="严格模式，持续检查出口",Checked=cfg.Strict,AutoSize=true,Location=new Point(18,24)};
            var link=new CheckBox{Text="启用与 Clash Kill Switch 的联动",Checked=cfg.Linked,AutoSize=true,Location=new Point(18,68)};
            checks.Controls.AddRange(new Control[]{strict,link});
            var frequency=Field(checks,"间隔（秒）",cfg.CheckSeconds.ToString(),16,119,100);
            var validity=Field(checks,"有效期（秒）",cfg.ValidSeconds.ToString(),16,165,100);
            var recovery=Field(checks,"连续恢复次数",cfg.RecoveryMatches.ToString(),16,211,100);
            Text(checks,"间隔 5–20 秒，有效期至少为间隔的两倍，最长 3600 秒。异常时每 2 秒复测，连续成功 2–10 次后才允许恢复。",18,264,610,62);
            var back=ButtonOf(f,"上一步",24,501,109);
            var next=ButtonOf(f,"下一步",432,501,122,true);
            var close=ButtonOf(f,"取消",569,501,127); close.DialogResult=DialogResult.Cancel;
            back.Enabled=false;back.Click+=delegate{if(tabs.SelectedIndex>0)tabs.SelectedIndex--;};
            tabs.SelectedIndexChanged+=delegate{back.Enabled=tabs.SelectedIndex!=0; next.Text=tabs.SelectedIndex==2?"保存配置":"下一步";};
            next.Click+=delegate{
                try{
                    if(tabs.SelectedIndex<2){tabs.SelectedIndex++;return;}
                    cfg.ClaudeExe=claude.Text.Trim();cfg.CageExe=cage.Text.Trim();cfg.MihomoExe=core.Text.Trim();
                    cfg.NodeExe=node.Text.Trim();cfg.ClashGuardExe=linkedExe.Text.Trim();cfg.FirefoxExe=Browser.Executable;
                    cfg.CagePort=Number(cagePort);cfg.RelayPort=Number(relay);cfg.RouteName=route.Text.Trim();
                    cfg.CageTunInterface=tunnel.Text.Trim();
                    if(String.IsNullOrEmpty(cfg.CageTunInterface)) cfg.CageTcpUpstreamHash="";
                    cfg.ExpectedCountry=country.Text.Trim();cfg.ExpectedExitIps=ips.Text.Split(new[]{',',' ','，',';'},StringSplitOptions.RemoveEmptyEntries);
                    cfg.Strict=strict.Checked;cfg.Linked=link.Checked;cfg.CheckSeconds=Number(frequency);
                    cfg.ValidSeconds=Number(validity);cfg.RecoveryMatches=Number(recovery);
                    cfg.Validate(Guard.Sid,true);
                    int rc=Program.Request("--configure",Install.Json.Serialize(cfg));
                    if(rc==0){MessageBox.Show("配置已保存。请从开始菜单打开保护面板完成启用。",Install.Title);f.DialogResult=DialogResult.OK;}
                } catch(Exception ex){MessageBox.Show(ex.Message,Install.Title,MessageBoxButtons.OK,MessageBoxIcon.Warning);}
            };
            return f.ShowDialog()==DialogResult.OK?0:1223;
        }
    }
}
