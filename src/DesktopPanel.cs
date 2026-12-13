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
    const string Unknown = "{\"SchemaVersion\":1,\"Product\":\"ClaudeDesktopProtection\",\"Version\":\"1.0.0-rc.6\",\"State\":\"Unknown\",\"Reason\":\"ReadFailed\",\"Ready\":false,\"Enabled\":false,\"Linked\":false,\"ClashCompatible\":false,\"RelayPort\":0,\"CheckedUtc\":\"@utc@\",\"ValidUntilUtc\":null}";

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
            using (var single = new Mutex(true, @"Local\ClaudeDesktopProtection.Panel", out created))
            {
                if (!created) { MessageBox.Show("请从任务栏通知区域打开已有面板。", Label); return 0; }
                SetProcessDPIAware();
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                ShowPanel();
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
            case "RelayPortConflict": case "RelayOwnerUnknown": case "CageListenerConflict": return "专用端口已被占用，请核实进程后再试。";
            case "CloseDedicatedFirefox": return "请先关闭专用 Firefox，再打开此链接。";
            case "CloseManagedApp": return "请先关闭 Claude、专用 Firefox 和相关辅助进程，再重试。";
            case "OperationInProgress": return "正在安装或修改配置，请完成后重试。";
            case "VerificationExpired": case "VerificationTimedOut": return "出口核验超时，请检查专用线路并重新启动中继。";
            case "InvalidLink": return "此链接不在允许的 Claude 地址范围内。";
            case "RelayStillRunning": return "中继仍在运行。请先停止保护中继，再重试。";
            case "UnexpectedCageConfig": case "CageConfigInvalid": return "ClaudeCage 线路不符合专用规则，请检查认证、首跳和出口。";
            case "CloseClaudeFirst": case "UnprotectedInstance": return "请先退出 Claude 桌面版及其后台进程。";
            case "ClashPortConflict": case "ClashClaudeConflict": return "Clash 正在管理相同程序或端口，请先解除重复接管。";
            case "ClashNotReady": case "ClashIsolated": case "ClashUnavailable":
                return "联动保护未就绪，当前禁止连接。已运行的中继会在 Clash 恢复后重新核验线路。";
            case "ClashMissing":
                return "联动保护未就绪，请检查 Clash 的保护状态和版本。";
            case "RouteChanged": case "RouteSelectionMismatch": case "ExitMismatch":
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

    static string Describe()
    {
        var s = new JavaScriptSerializer().Deserialize<Snapshot>(RunScript("Status.ps1", "", false, 10500));
        switch (s.State)
        {
            case "Disabled": return "尚未启用。请先配置，再启用保护。";
            case "NotRunning": return "规则已保留。请启动保护中继。";
            case "Ready": return "出口与规则已验证，可以安全启动。";
            case "Checking": return "正在验证，请稍候。";
            case "Isolated": return "已隔离，暂不允许连接。(" + s.Reason + ")";
            default: return Explain(s.Reason);
        }
    }

    static void ShowPanel()
    {
        using (var form = new PanelView())
        using (var timer = new System.Windows.Forms.Timer { Interval = 15000 })
        using (var menu = new ContextMenuStrip())
        using (var icon = System.Drawing.Icon.ExtractAssociatedIcon(Application.ExecutablePath))
        using (var tray = new NotifyIcon())
        {
            Action show = delegate { form.Show(); form.WindowState = FormWindowState.Normal; form.Activate(); };
            bool busy = false, closing = false;
            Func<Func<string>,bool,Task> run = async (operation, notify) =>
            {
                if (busy) return;
                busy = true;
                form.Enabled = false;
                if (notify) form.StatusLabel.Text = "正在检查…";
                try { form.StatusLabel.Text = await Task.Run(operation); }
                catch (Exception e)
                {
                    form.StatusLabel.Text = e.GetBaseException().Message;
                    if (notify) MessageBox.Show(form,form.StatusLabel.Text,Label,MessageBoxButtons.OK,MessageBoxIcon.Warning);
                }
                finally { form.Enabled = true; busy = false; }
            };
            Action<string> setup = verb => Process.Start(new ProcessStartInfo(Path.Combine(Root,"Setup.exe"),verb) { WorkingDirectory = Root,UseShellExecute = false });
            Func<bool,Task> enable = async migrate =>
            {
                string text = migrate ? "交接旧版桌面规则，保留旧专用 Firefox 限制和资料。请先退出原中继和受管程序。验证失败时保持限制。" :
                    "将配置受管程序网络规则、Claude 链接和浏览器访问策略，并停用 Cowork 虚拟机功能。如已安装专用 Firefox，将同时保护它。请先退出受管应用。";
                text += " 如 Cowork 服务仍在运行，将请求停止它。";
                if (MessageBox.Show(form,text,Label,MessageBoxButtons.OKCancel,MessageBoxIcon.Information,MessageBoxDefaultButton.Button2)!=DialogResult.OK) return;
                await run(delegate {
                    if (RunScript("DesktopLifecycle.ps1","-Action Status")=="COWORK_RUNNING")
                        RunScript("DesktopLifecycle.ps1","-Action Close");
                    RunScript("UserSetup.ps1","-Prepare");
                    RunScript("Enable.ps1",migrate ? "-MigrateLegacy" : "-Repair",true);
                    RunScript("UserSetup.ps1");
                    RunScript("Open.ps1",migrate ? "-App Relay -MigrationProbe" : "-App Relay");
                    if(migrate)
                    {
                        RunScript("Enable.ps1","-CompleteMigration",true);
                        // Recheck the committed ledger and restart a stopped monitor before reporting success.
                        RunScript("Open.ps1","-App Relay");
                    }
                    return Describe();
                },true);
            };
            form.SettingsButton.Click += delegate { setup("--configure"); };
            form.InstallButton.Click += delegate { setup("--firefox"); };
            form.EnableButton.Click += async (s,e) => await enable(false);
            form.MigrateButton.Click += async (s,e) => await enable(true);
            form.BrowserButton.Click += async (s,e) => await run(delegate { OpenBrowser(); return "已启动专用 Firefox。"; },true);
            form.OpenButton.Click += async (s,e) => await run(delegate { RunScript("Open.ps1","-App Desktop"); return "已请求安全启动 Claude。"; },true);
            form.RelayButton.Click += async (s,e) => await run(delegate { RunScript("Open.ps1","-App Relay");return Describe(); },true);
            form.DisableButton.Click += async (s,e) =>
            {
                if(MessageBox.Show(form,"请先退出受管应用。停用后将解除专项规则并恢复本账户策略，应用可直接联网。如专用浏览器策略已被修改，将保留当前策略及已有备份。",Label,MessageBoxButtons.OKCancel,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.OK) return;
                await run(delegate {
                    RunScript("Open.ps1","-App Stop");
                    RunScript("Disable.ps1","-Remove",true);
                    RunScript("UserSetup.ps1","-Remove");
                    return Describe();
                },true);
            };
            EventHandler quit = async (s,e) =>
            {
                if (busy || MessageBox.Show(form,"将关闭 Claude 和 Cowork，停止专用中继。请保存任务并退出专用 Firefox。网络限制仍保留。",Label,MessageBoxButtons.OKCancel,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.OK) return;
                await run(delegate {
                    string ledger=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),Product,"protection.json");
                    if (File.Exists(ledger))
                    {
                        try { RunScript("DesktopLifecycle.ps1","-Action Close"); }
                        finally { RunScript("Open.ps1","-App Stop"); }
                    }
                    return "Stopped";
                },true);
                if (form.StatusLabel.Text=="Stopped"){ closing=true;form.Close(); }
            };
            form.QuitButton.Click += quit;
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
                },true);
            };
            menu.Items.Add("配置网页关联",null,async (s,e)=>await webLinks(false));
            menu.Items.Add("解除网页关联",null,async (s,e)=>await webLinks(true));
            menu.Items.Add("完全退出",null,quit);
            tray.MouseClick += (s,e)=>{if(e.Button==MouseButtons.Left)show();};
            tray.Visible=true;
            form.FormClosing += (s,e)=>{ if(!closing && e.CloseReason==CloseReason.UserClosing){ e.Cancel=true;form.Hide(); } };
            timer.Tick += async (s,e)=>await run(Describe,false);
            form.Shown += async (s,e)=>{ await run(Describe,false);timer.Start(); };
            Application.Run(form);
            tray.Visible=false;
        }
    }
}
