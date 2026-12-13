using System;
using System.Diagnostics;
using System.IO;
using System.Text;

internal static class ClaudeLink
{
    private static int Main(string[] args)
    {
        if (args.Length != 1 || !ValidUri(args[0])) return 2;

        try
        {
            string launcher = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "Open.ps1");
            string powershell = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
            var start = new ProcessStartInfo(powershell, "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File \"" + launcher + "\" -App Desktop -ReadLink")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true
            };
            using (Process child = Process.Start(start))
            {
                child.StandardInput.WriteLine(Convert.ToBase64String(Encoding.UTF8.GetBytes(args[0])));
                child.StandardInput.Close();
                child.WaitForExit();
                return child.ExitCode;
            }

        }
        catch (Exception)
        {
            return 1;
        }
    }

    private static bool ValidUri(string value)
    {
        if (String.IsNullOrEmpty(value) || value.Length > 20000 || !value.StartsWith("claude://", StringComparison.OrdinalIgnoreCase))
            return false;
        foreach (char character in value)
            if (Char.IsControl(character) || character == '"' || character == '\\') return false;
        Uri uri;
        return Uri.TryCreate(value, UriKind.Absolute, out uri) && uri.Host.Length > 0;
    }
}

