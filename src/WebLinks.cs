using System;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Security.Principal;
using System.Reflection;
using System.Windows.Forms;

[assembly: AssemblyFileVersion("1.0.0.0")]
[assembly: AssemblyInformationalVersion("1.0.0-rc.6")]

internal static class ClaudeWebLinks
{
    private enum Browser { GuardedFirefox, Edge }

    private sealed class Destination
    {
        public Browser Browser;
        public string Url;
    }

    [STAThread]
    private static int Main(string[] args)
    {
        try
        {
            if (args.Length != 1)
                throw new ArgumentException("Expected one web address.");

            Destination destination = Resolve(args[0]);
            if (new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
                throw new InvalidOperationException("Open links from a standard user desktop.");
            Launch(destination);
            return 0;
        }
        catch (Exception)
        {
            MessageBox.Show("Link blocked. Check the companion and browser configuration. Protected links require the dedicated Firefox.",
                "Web link", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }

    private static Destination Resolve(string input)
    {
        if (String.IsNullOrEmpty(input) || input.Length > 20000)
            throw new ArgumentException("Invalid web address.");

        foreach (char value in input)
        {
            if (Char.IsControl(value) || Char.IsWhiteSpace(value) || value == '"' || value == '\\')
                throw new ArgumentException("Invalid web address.");
        }

        Uri url;
        if (!Uri.TryCreate(input, UriKind.Absolute, out url) ||
            (url.Scheme != Uri.UriSchemeHttp && url.Scheme != Uri.UriSchemeHttps) ||
            String.IsNullOrEmpty(url.Host) || url.UserInfo.Length != 0)
            throw new ArgumentException("Invalid web address.");

        string authority = input.Substring(input.IndexOf("://",StringComparison.Ordinal)+3).Split('/', '?', '#')[0];
        if (input.IndexOf("://", StringComparison.Ordinal) < 0 || authority.IndexOfAny(new[] { '%', '@' }) >= 0)
            throw new ArgumentException("Ambiguous authority.");
        string host = url.IdnHost.TrimEnd('.');
        var domains = GuardedDomains();
        bool guarded = false;
        foreach (string domain in domains)
        {
            if (String.Equals(host, domain, StringComparison.OrdinalIgnoreCase) ||
                host.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase))
            {
                guarded = true;
                break;
            }
        }

        if (!guarded)
            return new Destination { Browser = Browser.Edge, Url = input };

        if (!url.IsDefaultPort)
            throw new ArgumentException("Protected links require HTTPS.");

        string safeUrl = new UriBuilder(url)
        {
            Scheme = Uri.UriSchemeHttps,
            Host = host,
            Port = url.Scheme == Uri.UriSchemeHttp ? -1 : url.Port
        }.Uri.AbsoluteUri;
        return new Destination { Browser = Browser.GuardedFirefox, Url = safeUrl };
    }


    private static string[] GuardedDomains()
    {
        return new string[] { "claude.ai", "claude.com", "anthropic.com", "api.anthropic.com", "anthropic.auth0.com", "claudeusercontent.com", "claudemcpcontent.com", "clau.de", "claude.app", "claude.dev", "ant.dev" };
    }

    private static void Launch(Destination destination)
    {
        if (destination.Browser == Browser.Edge)
        {
            foreach (var pf in new[] { Environment.SpecialFolder.ProgramFilesX86, Environment.SpecialFolder.ProgramFiles })
            {
                string root = Environment.GetFolderPath(pf);
                if (String.IsNullOrEmpty(root)) continue;
                string edge = Path.Combine(root, @"Microsoft\Edge\Application\msedge.exe");
                if (!File.Exists(edge)) continue;
                using (var browser = Process.Start(new ProcessStartInfo(edge, "--single-argument \"" + destination.Url + "\"") { UseShellExecute = false }))
                {
                    if (browser == null) throw new IOException("Browser unavailable.");
                    return;
                }
            }
            throw new FileNotFoundException("Edge is not installed.");
        }
        // No fallback. Open.ps1 verifies the actual companion rules and exit again.
        string launcher = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "Open.ps1");
        if (!File.Exists(launcher)) throw new FileNotFoundException("Missing companion.");
        string ps = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
        var start = new ProcessStartInfo(ps, "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File \"" + launcher + "\" -App Browser -ReadLink") {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true
        };
        using (Process child = Process.Start(start))
        {
            child.StandardInput.WriteLine(Convert.ToBase64String(Encoding.UTF8.GetBytes(destination.Url)));
            child.StandardInput.Close();
            child.WaitForExit();
            if (child.ExitCode != 0) throw new InvalidOperationException("Protected browser unavailable.");
        }
    }
}
