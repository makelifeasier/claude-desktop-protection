using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using System.Web.Script.Serialization;

internal static class DesktopPanel
{
    [DllImport("user32.dll")] private static extern bool SetProcessDPIAware();
    const string Product = "ClaudeDesktopProtection";
    const string Label = "Claude Desktop Protection";
    static readonly string Root = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\');
    static readonly string Shell = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
    const string Unknown = "{\"SchemaVersion\":1,\"Product\":\"ClaudeDesktopProtection\",\"Version\":\"1.0.8\",\"State\":\"Unknown\",\"Reason\":\"ReadFailed\",\"Ready\":false,\"Enabled\":false,\"Linked\":false,\"ClashCompatible\":false,\"RelayPort\":0,\"CheckedUtc\":\"@utc@\",\"ValidUntilUtc\":null}";

    [STAThread]
    static int Main(string[] args)
    {
        bool status = args.Length == 1 && args[0] == "--integration-status";
        try
        {
            string expected = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Product);
            if (!String.Equals(expected, Root, StringComparison.OrdinalIgnoreCase) ||
                (File.GetAttributes(Root) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("请从正式安装目录启动。");
            if (status)
            {
                var raw = RunScript("Status.ps1", "", false, 10500);
                var state = new JavaScriptSerializer().Deserialize<Snapshot>(raw);
                if (state == null || state.SchemaVersion != 1 || state.Product != Product) throw new InvalidOperationException();
                if (raw.Contains("\n") || raw.Contains("\r")) throw new InvalidOperationException();
                Console.WriteLine(raw);
                return 0;
            }
            using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                if (!Environment.UserInteractive || new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator))
                    throw new InvalidOperationException("请在普通用户桌面启动，不要以管理员身份打开。");
            if (args.Length != 0)
            {
                if (args.Length != 1) return 2;
                if (args[0] == "--safe-launch") RunScript("Open.ps1", "-App Integration");
                else if (args[0] == "--browser") OpenBrowser();
                else if (args[0] == "--relay") RunScript("Open.ps1", "-App Relay");
                else return 2;
                return 0;
            }
            bool created;
            using (var showRequested = new EventWaitHandle(false,EventResetMode.AutoReset,@"Local\ClaudeDesktopProtection.Show"))
            using (var single = new Mutex(true, @"Local\ClaudeDesktopProtection.Panel", out created))
            {
                if (!created) { showRequested.Set(); return 0; }
                SetProcessDPIAware();
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                ShowPanel(showRequested);
            }
            return 0;
        }
        catch (Exception error)
        {
            if (status) { Console.WriteLine(Unknown.Replace("@utc@", DateTime.UtcNow.ToString("o"))); return 1; }
            MessageBox.Show(error.GetBaseException().Message, Label, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return 1;
        }
    }

    public sealed class Snapshot
    {
        public int SchemaVersion { get; set; }
        public string Product { get; set; }
        public string State { get; set; }
        public string Reason { get; set; }
        public bool Ready { get; set; }
    }

    static string RunScript(string script, string args = "", bool elevate = false, int timeout = 210000)
    {
        string path = Path.Combine(Root, script);
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) throw new InvalidOperationException("安装文件异常，请修复安装。");
        var info = new ProcessStartInfo(Shell, "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File \"" + path + "\" " + args);
        info.WorkingDirectory = Root;
        info.WindowStyle = ProcessWindowStyle.Hidden;
        info.UseShellExecute = elevate;
        if (elevate) info.Verb = "runas";
        else
        {
            info.CreateNoWindow = true;
            // Desktop children can keep redirected pipes open long after Open.ps1 exits.
            info.RedirectStandardOutput = info.RedirectStandardError = true;
            info.EnvironmentVariables["PSModulePath"] = Path.Combine(Path.GetDirectoryName(Shell), "Modules");
            // Restrict elevated tray reads without stripping the user's PATH from the desktop app and its helpers.
            if (script == "Status.ps1")
                info.EnvironmentVariables["PATH"] = Environment.SystemDirectory + ";" + Path.GetDirectoryName(Shell);
        }
        using (var p = Process.Start(info))
        {
            var output = !info.RedirectStandardOutput ? null : p.StandardOutput.ReadToEndAsync();
            var error = !info.RedirectStandardError ? null : p.StandardError.ReadToEndAsync();
            if (!p.WaitForExit(timeout))
            {
                if (!elevate) { try { p.Kill(); } catch (InvalidOperationException) {} }
                throw new TimeoutException("检查超时，请检查本地保护状态。");
            }
            if (p.ExitCode != 0)
            {
                string detail = error == null || !error.Wait(1500) ? "" : error.Result.Trim();
                if (elevate && script == "Enable.ps1")
                {
                    string log = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),Product,"last-enable.txt");
                    if (File.Exists(log) && new FileInfo(log).Length < 128) detail = File.ReadAllText(log);
                }
                string reason = detail.Split('\r','\n')[0];
                if (!System.Text.RegularExpressions.Regex.IsMatch(reason,"^[a-zA-Z]{2,64}$")) reason = "CheckFailed";
                throw new InvalidOperationException(Explain(reason));
            }
            return output == null || script == "Open.ps1" ? "" : output.Result.Trim();
        }
    }

    static void RequireBrowser()
    {
        if (!File.Exists(Path.Combine(Root,"Browser","firefox.exe")))
            throw new InvalidOperationException(Explain("FirefoxNotInstalled"));
    }

    static void OpenBrowser()
    {
        RequireBrowser();
        RunScript("Open.ps1", "-App Browser");
    }

    static string Explain(string reason)
    {
        switch (reason)
        {
            case "Disabled": case "NotConfigured": return "请先配置线路并启用保护。";
            case "MigrationPending": case "LegacyMigrationRequired": return "检测到旧版保护。请退出旧中继和应用，使用“迁移旧版”。";
            case "RelayPortConflict": case "RelayOwnerUnknown": return "中继端口由无法核实的进程占用。请在“配置线路”选择空闲端口，保留未知进程。";
            case "CageListenerConflict": return "ClaudeCage 监听端口或核心路径不符，请检查“配置线路”。";
            case "CageTunUnavailable": return "指定的上游隧道网卡未就绪。请确认网卡有 IPv4 默认路由，上游代理支持 UDP。";
            case "CageTunConfigInvalid": return "当前 Cage 线路无法安全绑定到指定隧道。";
            case "CageTcpUpstreamInvalid": return "专项 TCP 首跳未通过配置核验，保护仍阻断受管应用。";
            case "CloseDedicatedFirefox": return "请先关闭专用 Firefox，再打开此链接。";
            case "BrowserStillRunning": return "请在专用 Firefox 中确认关闭窗口，保存工作后再试。";
            case "RouteNotReady": return "线路正在重新核验，请稍后再试。";
            case "WrongUser": return "请使用配置专项保护的原 Windows 账户操作。";
            case "CloseManagedApp": return "请先退出 Claude、Cowork、专用 Firefox 和相关辅助进程，再重试。";
            case "OperationInProgress": return "正在安装或修改配置，请完成后重试。";
            case "ProbeTimeout": case "VerificationExpired": case "VerificationTimedOut": return "专用线路未能按时完成出口核验，应用仍被隔离。请确认 ClaudeCage 节点可以访问 Cloudflare，再点“连接保护线路”重试。";
            case "CageFailure": return "ClaudeCage 无法建立核验连接。请检查专用线路、监听端口和节点。";
            case "InvalidResponse": return "出口核验未收到有效的 HTTPS 响应。请检查 ClaudeCage 节点能否访问 Cloudflare，或是否被上游代理拦截。";
            case "ExitMismatch": return "线路的实际出口与配置的 IP 或地区不符。请核对专用节点和预期出口。";
            case "InvalidLink": return "此链接不在允许的 Claude 地址范围内。";
            case "RelayStillRunning": return "中继仍在运行。请先停止保护中继，再重试。";
            case "UnexpectedCageConfig": case "CageConfigInvalid": return "ClaudeCage 线路不符合专用规则，请检查认证、首跳和出口。";
            case "CloseClaudeFirst": case "UnprotectedInstance": return "请先退出 Claude 桌面版及其后台进程。";
            case "ClashPortConflict": case "ClashClaudeConflict": return "Clash 正在管理相同程序或端口，请先解除重复接管。";
            case "ClashNotReady": case "ClashIsolated": case "ClashUnavailable":
                return "联动保护未就绪，当前禁止连接。已运行的中继会在 Clash 恢复后重新核验线路。";
            case "ClashMissing":
                return "联动保护未就绪，请检查 Clash 的保护状态和版本。";
            case "RouteChanged": case "RouteSelectionMismatch":
                return "线路或出口不匹配。请检查 ClaudeCage 与预期出口。";
            case "ConfigurationMissing": case "ConfigurationInvalid": case "ConfigurationChanged":
                return "配置缺失或有变动。请先退出受管应用并停用保护，再重新配置。";
            case "CageUnavailable": case "MonitorStartFailed":
                return "中继启动失败。请检查 ClaudeCage、上游监听和线路配置，再启动中继。";
            case "ApplicationUpdated": case "RulesMissing": case "RuleReadbackFailed": case "DesktopPolicyChanged":
            case "DependencyChanged": case "RepairRequired":
                return "程序或规则有变动，请退出相关应用并修复保护。";
            case "FirefoxNotInstalled": return "此操作需要专用 Firefox。请先停用保护，通过向导安装后重新启用。";
            case "FirefoxMissing": case "FirefoxNotVerified": case "FirefoxRecordInvalid": case "FirefoxPolicyChanged":
                return "专用 Firefox 的安装或保护记录异常，已阻止启动。请核对安装并修复。";
            default: return "检查未通过，请检查配置、代理和专用浏览器。(" + reason + ")";
        }
    }

    static Snapshot ReadSnapshot()
    {
        return new JavaScriptSerializer().Deserialize<Snapshot>(RunScript("Status.ps1", "", false, 10500));
    }

    static string Describe() { return Describe(ReadSnapshot()); }

    static string Describe(Snapshot s)
    {
        switch (s.State)
        {
            case "Disabled": return s.Reason == "NotConfigured" ? "请先配置线路，再启用保护。" : "专项保护已停用。请点击“启用保护”。";
            case "NotRunning": return "规则已保留。打开 Claude 或专用 Firefox 时会自动连接。";
            case "Ready": return "出口与规则已验证，可以安全启动。";
            case "Checking": return "正在验证，请稍候。";
            case "Isolated": return s.Reason == "ProbeTimeout"
                ? "已隔离。专用线路出口核验超时，请检查 ClaudeCage 线路。"
                : "已隔离。"+Explain(s.Reason);
            default: return Explain(s.Reason);
        }
    }


    static PanelMaintenance InspectMaintenance()
    {
        return PanelMaintenance.Inspect(Root,Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),Product));
    }

    static void DisableProtection(bool forMaintenance)
    {
        // Maintenance checks the ordinary user's ledger and open apps before stopping
        // the monitor. Disable.ps1 checks the apps again under the administrator lock.
        if (forMaintenance) RunScript("Open.ps1","-App MaintenanceCheck");
        RunScript("Open.ps1","-App Stop");
        try
        {
            RunScript("Disable.ps1","-Remove",true);
            RunScript("UserSetup.ps1","-Remove");
        }
        catch (Exception error)
        {
            string recovery = InspectMaintenance().HasProtection
                ? "请检查保护状态。若规则仍在，点击“启动保护中继”恢复。"
                : "请勿启动敏感应用。点击“启用保护”并确认就绪。";
            throw new InvalidOperationException("未能完成停用。中继已停止。" + recovery + "\r\n" + error.Message);
        }
    }

    static string MaintenanceTool()
    {
        string setup = Path.Combine(Root,"Setup.exe");
        if (!File.Exists(setup) || (File.GetAttributes(setup) & FileAttributes.ReparsePoint) != 0)
            throw new InvalidOperationException("未找到可用的维护向导，请修复安装。");
        return setup;
    }

    static void StartMaintenance(string verb)
    {
        try
        {
            using (var process = Process.Start(new ProcessStartInfo(MaintenanceTool(),verb) {
                WorkingDirectory = Root, UseShellExecute = false }))
            {
                if (process == null) throw new InvalidOperationException();
            }
        }
        catch (Exception)
        {
            throw new InvalidOperationException("无法打开维护向导。若保护已停用，请点击“启用保护”，确认就绪后再打开应用。");
        }
    }

    static void ShowPanel(EventWaitHandle showRequested)
    {
        using (var form = new PanelView())
        using (var timer = new System.Windows.Forms.Timer { Interval = 15000 })
        using (var showTimer = new System.Windows.Forms.Timer { Interval = 200 })
        using (var menu = new ContextMenuStrip())
        using (var icon = System.Drawing.Icon.ExtractAssociatedIcon(Application.ExecutablePath))
        using (var tray = new NotifyIcon())
        {
            Action show = delegate { form.Show(); form.WindowState = FormWindowState.Normal; form.Activate(); };
            bool busy = false, closing = false, refreshing = false;
            int revision = 0;
            DateTime fastRefreshUntil = DateTime.MinValue;
            Func<Task> refresh = async () => {
                if (busy || refreshing || closing || !form.Visible) return;
                refreshing = true;
                int started = revision;
                try
                {
                    Snapshot state = await Task.Run((Func<Snapshot>)ReadSnapshot);
                    if (closing || form.IsDisposed || revision != started) return;
                    form.StatusLabel.Text = Describe(state);
                    form.ShowMaintenance(InspectMaintenance());
                    if (DateTime.UtcNow >= fastRefreshUntil || state.State == "Ready" ||
                        state.State == "Fault" || state.State == "Disabled")
                        timer.Interval = 15000;
                }
                catch (Exception error)
                {
                    if (!closing && !form.IsDisposed && revision == started)
                        form.StatusLabel.Text = error.GetBaseException().Message;
                }
                finally { refreshing = false; }
            };
            Action requestRefresh = delegate {
                fastRefreshUntil = DateTime.UtcNow.AddSeconds(20);
                timer.Interval = 1400;
            };
            Func<Func<string>,string,Task> run = async (operation, progress) =>
            {
                if (busy) return;
                revision++;
                busy = true;
                form.StatusLabel.Text = progress;
                form.SetBusy(true);
                try { form.StatusLabel.Text = await Task.Run(operation); }
                catch (Exception e)
                {
                    form.StatusLabel.Text = e.GetBaseException().Message;
                    MessageBox.Show(form,form.StatusLabel.Text,Label,MessageBoxButtons.OK,MessageBoxIcon.Warning);
                }
                finally
                {
                    form.ShowMaintenance(InspectMaintenance());
                    form.SetBusy(false);
                    busy = false;
                }
            };
            form.ShowMaintenance(InspectMaintenance());
            Func<bool,bool,Task> enable = async (migrate,repair) =>
            {
                if (busy) return;
                if (!migrate && !repair && InspectMaintenance().HasProtection)
                {
                    await run(delegate {
                        RunScript("Open.ps1","-App Relay -StartOnly");
                        return "正在核验保护线路。就绪后可安全打开 Claude 或专用 Firefox。";
                    },"正在连接保护线路…");
                    requestRefresh();
                    return;
                }
                string text = migrate ? "交接旧版桌面规则，保留旧专用 Firefox 限制和资料。请先退出原中继和受管程序。验证失败时保持限制。" :
                    "将配置受管程序网络规则、Claude 链接和浏览器访问策略，并停用 Cowork 虚拟机功能。如已安装专用 Firefox，将同时保护它。请先退出受管应用。";
                text += " 如 Cowork 服务仍在运行，将请求停止它。";
                if (MessageBox.Show(form,text,Label,MessageBoxButtons.OKCancel,MessageBoxIcon.Information,MessageBoxDefaultButton.Button2)!=DialogResult.OK) return;
                await run(delegate {
                    if (RunScript("DesktopLifecycle.ps1","-Action Status")=="COWORK_RUNNING")
                        RunScript("DesktopLifecycle.ps1","-Action Close");
                    // Stop only our own monitor before the repair writes a new ledger. WFP
                    // remains active, and Enable still refuses an unrelated port owner.
                    if (!migrate && repair && InspectMaintenance().HasProtection)
                        RunScript("Open.ps1","-App Stop");
                    RunScript("UserSetup.ps1","-Prepare");
                    RunScript("Enable.ps1",migrate ? "-MigrateLegacy" : "-Repair",true);
                    RunScript("UserSetup.ps1");
                    if(migrate)
                    {
                        RunScript("Open.ps1","-App Relay -MigrationProbe");
                        RunScript("Enable.ps1","-CompleteMigration",true);
                        // Recheck the committed ledger and restart a stopped monitor before reporting success.
                        RunScript("Open.ps1","-App Relay");
                        return Describe();
                    }
                    RunScript("Open.ps1","-App Relay -StartOnly");
                    return "专项规则已启用。正在核验出口，就绪后才可打开受管应用。";
                },"正在核对应用并启用保护…");
                requestRefresh();
            };

            Func<bool,Task> maintain = async firefox =>
            {
                if (busy) return;
                var state = InspectMaintenance();
                form.ShowMaintenance(state);
                if (!state.CanMaintain(firefox))
                {
                    MessageBox.Show(form,state.Details,Label,MessageBoxButtons.OK,MessageBoxIcon.Information);
                    return;
                }
                bool confirmed = false;
                if (state.HasProtection)
                {
                    string action = firefox ? "安装专用 Firefox" : "修改线路";
                    string warning = action + "前需要停用专项保护。请先保存工作并退出 Claude、Cowork、专用 Firefox 和相关后台程序。\r\n\r\n" +
                        "继续会停止中继、解除专项规则并恢复本账户策略。应用可能恢复直连。即使取消后续向导，也需要手动点击“启用保护”，确认就绪后再打开应用。\r\n\r\n确定停用专项保护并继续吗？";
                    if (MessageBox.Show(form,warning,Label,MessageBoxButtons.YesNo,MessageBoxIcon.Warning,
                        MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
                    confirmed = true;
                }
                await run(delegate {
                    MaintenanceTool(); // Never disable protection for a missing setup tool.
                    PanelMaintenance.Continue(firefox,confirmed,InspectMaintenance,()=>DisableProtection(true),StartMaintenance);
                    return "完成向导后请启用保护，确认就绪再打开应用。";
                },"正在打开配置向导…");
            };
            form.SettingsButton.Click += async (s,e) => await maintain(false);
            form.EnableButton.Click += async (s,e) => await enable(false,false);
            form.RepairItem.Click += async (s,e) => await enable(false,true);
            form.MigrateItem.Click += async (s,e) => await enable(true,false);
            form.BrowserButton.Click += async (s,e) =>
            {
                if (InspectMaintenance().Browser != PanelMaintenance.BrowserState.Installed)
                    await maintain(true);
                else
                    await run(delegate { OpenBrowser(); return "已启动专用 Firefox。"; },"正在核验线路并打开专用 Firefox…");
            };
            form.FirefoxDetailsItem.Click += async (s,e) => await maintain(true);
            form.OpenButton.Click += async (s,e) => await run(delegate { RunScript("Open.ps1","-App Desktop"); return "已请求安全启动 Claude。"; },"正在核验线路并打开 Claude…");
            form.DisableButton.Click += async (s,e) =>
            {
                if(MessageBox.Show(form,"请先退出受管应用。停用后将解除专项规则并恢复本账户策略，应用可直接联网。如专用浏览器策略已被修改，将保留当前策略及已有备份。",Label,MessageBoxButtons.OKCancel,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.OK) return;
                await run(delegate {
                    DisableProtection(false);
                    return Describe();
                },"正在停用专项保护…");
            };
            EventHandler closeApps = async (s,e) =>
            {
                if (busy || MessageBox.Show(form,"将关闭 Claude、Cowork、专用 Firefox 和专项中继。请先保存工作。启动器、托盘和网络限制会保留。",Label,MessageBoxButtons.OKCancel,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.OK) return;
                await run(delegate {
                    string ledger=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),Product,"protection.json");
                    if (!File.Exists(ledger)) return "专项保护未启用。";
                    RunScript("DesktopLifecycle.ps1","-Action CloseAll");
                    RunScript("Open.ps1","-App Stop");
                    return "应用和中继已退出。下次打开时会自动连接。";
                },"正在退出应用和保护中继…");
            };
            EventHandler exitLauncher = (s,e) => {
                if (busy) return;
                closing = true;
                form.Close();
            };
            form.QuitButton.Click += closeApps;
            form.ExitLauncherItem.Click += exitLauncher;
            tray.Icon = icon ?? System.Drawing.SystemIcons.Shield;
            tray.Text = form.Text;
            tray.ContextMenuStrip = menu;
            menu.Items.Add("打开控制面板",null,(s,e)=>show());
            Func<bool,Task> webLinks = async remove =>
            {
                show();
                if (busy) return;
                string message = remove
                    ? "请先在 Windows 默认应用中为 HTTP 和 HTTPS 选择其他浏览器。然后可移除本账户的网页分派登记。"
                    : "将登记网页分派程序并打开 Windows 默认应用。请自行选择是否将 HTTP 和 HTTPS 交给它。Claude 链接使用专用 Firefox，其他网站使用普通浏览器。";
                if (MessageBox.Show(form,message,Label,MessageBoxButtons.OKCancel,MessageBoxIcon.Information,
                    MessageBoxDefaultButton.Button2)!=DialogResult.OK) return;
                await run(delegate {
                    if (!remove) RequireBrowser();
                    try { RunScript("Manage-WebLinks.ps1",remove ? "-Action Remove" : "-Action Configure"); }
                    catch (Exception)
                    {
                        throw new InvalidOperationException(remove
                            ? "未能解除关联。请在 Windows 默认应用中为 HTTP 和 HTTPS 改选其他浏览器后再试。"
                            : "未完成网页登记或未能打开系统设置。请在 Windows 默认应用中检查当前关联。");
                    }
                    return remove ? "已解除网页分派登记。" : "已登记网页分派。请在系统设置中确认关联。";
                },"正在更新网页关联…");
            };
            menu.Items.Add("配置网页关联",null,async (s,e)=>await webLinks(false));
            menu.Items.Add("解除网页关联",null,async (s,e)=>await webLinks(true));
            menu.Items.Add("一键退出全部",null,closeApps);
            menu.Items.Add("退出启动器",null,exitLauncher);
            tray.MouseClick += (s,e)=>{if(e.Button==MouseButtons.Left)show();};
            showTimer.Tick += (s,e)=>{ if(showRequested.WaitOne(0))show(); };
            tray.Visible=true;
            form.FormClosing += (s,e)=>{ if(!closing && e.CloseReason==CloseReason.UserClosing){ e.Cancel=true;form.Hide(); } };
            timer.Tick += async (s,e)=>await refresh();
            form.VisibleChanged += async (s,e)=>{ if(form.Visible) await refresh(); };
            form.Shown += (s,e)=>{ showTimer.Start();timer.Start(); };
            Application.Run(form);
            tray.Visible=false;
        }
    }
}

// Installation evidence drives only the maintenance UI. Open.ps1 still verifies identity,
// policy hashes, the protected relay and WFP before launching an application.
internal sealed class PanelMaintenance
{
    internal enum BrowserState { Absent, Installed, Incomplete, Unknown }
    internal BrowserState Browser;
    internal bool HasProtection, PendingRestore, MissingPolicy;
    internal string Version;

    static bool Exists(string path, bool directory)
    {
        FileAttributes attributes;
        try { attributes = File.GetAttributes(path); }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
        if ((attributes & FileAttributes.ReparsePoint) != 0 ||
            ((attributes & FileAttributes.Directory) != 0) != directory)
            throw new IOException("Unexpected file type.");
        return true;
    }

    internal static PanelMaintenance Inspect(string root, string data)
    {
        var state = new PanelMaintenance { Browser = BrowserState.Unknown };
        try
        {
            if (!Exists(root,true) || !Exists(data,true)) return state;
            state.HasProtection = Exists(Path.Combine(data,"protection.json"),false);
            state.PendingRestore = Exists(Path.Combine(data,"before-firefox.json"),false);
            string folder = Path.Combine(root,"Browser");
            string marker = Path.Combine(data,"browser.owner");
            bool present = Exists(folder,true), owned = Exists(marker,false);
            if (!present && !owned && !state.PendingRestore)
            {
                state.Browser = BrowserState.Absent;
                return state;
            }
            state.Browser = BrowserState.Incomplete;
            string binary = Path.Combine(folder,"firefox.exe");
            string distribution = Path.Combine(folder,"distribution");
            if (!present || !owned || new FileInfo(marker).Length > 128 ||
                File.ReadAllText(marker) != "9282FE68-5E0F-444B-9ABC-EAA559C3894F" ||
                !Exists(binary,false)) return state;
            if (!Exists(distribution,true) || !Exists(Path.Combine(distribution,"policies.json"),false))
            {
                state.MissingPolicy = true;
                return state;
            }
            string version = FileVersionInfo.GetVersionInfo(binary).ProductVersion;
            if (String.IsNullOrEmpty(version) ||
                !System.Text.RegularExpressions.Regex.IsMatch(version,@"^\d{1,4}(\.\d{1,4}){1,3}$")) return state;
            state.Version = version;
            state.Browser = BrowserState.Installed;
        }
        catch (Exception) { state.Browser = BrowserState.Unknown; }
        return state;
    }

    internal string ButtonText
    {
        get
        {
            if (Browser == BrowserState.Absent) return "安装 Firefox";
            if (Browser == BrowserState.Installed) return "Firefox " + Version;
            return "检查 Firefox";
        }
    }

    internal string Hint
    {
        get
        {
            if (Browser == BrowserState.Unknown) return "无法核实安装记录，请检查文件权限或修复安装。";
            if (!HasProtection && PendingRestore) return "专用 Firefox 策略尚未恢复。请先完成停用，保留原备份。";
            if (MissingPolicy && !HasProtection) return "缺少专用 Firefox 策略。请通过“配置线路”核对并保存设置。";
            if (Browser == BrowserState.Incomplete) return "浏览器安装记录不完整。点击“检查 Firefox”查看处理方法。";
            if (Browser == BrowserState.Installed)
                return "已安装专用 Firefox " + Version + "。安装详情见“更多操作”。";
            return "网页保护可选装专用 Firefox。桌面保护可单独使用。";
        }
    }

    internal string Details
    {
        get
        {
            if (Browser != BrowserState.Installed) return Hint +
                "\r\n\r\n请勿手动删除浏览器目录或保护记录。请使用与当前安装匹配的维护向导检查组件。";
            return "已安装专用 Firefox " + Version + "，无需重复安装。\r\n\r\n请在“启用保护”完成并确认就绪后，选择“打开专用 Firefox”。安装状态不代表浏览器已受保护。";
        }
    }

    internal bool CanMaintain(bool firefox)
    {
        if (Browser == BrowserState.Unknown) return false;
        if (Browser == BrowserState.Incomplete) return MissingPolicy && !firefox && !HasProtection && !PendingRestore;
        if (firefox && Browser != BrowserState.Absent) return false;
        return !PendingRestore || HasProtection;
    }

    internal static void Continue(bool firefox, bool confirmed, Func<PanelMaintenance> inspect,
        Action disable, Action<string> setup)
    {
        var current = inspect();
        if (!current.CanMaintain(firefox)) throw new InvalidOperationException(current.Details);
        if (current.HasProtection)
        {
            if (!confirmed) throw new InvalidOperationException("专项保护已开启。请重新确认是否停用后继续。");
            disable();
            current = inspect();
            if (current.HasProtection || !current.CanMaintain(firefox))
                throw new InvalidOperationException("尚未确认停用和策略恢复，未打开向导。请检查保护状态，保留原备份。");
        }
        setup(firefox ? "--firefox" : "--configure");
    }
}
