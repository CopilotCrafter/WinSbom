using System.Diagnostics;
using System.Text;

namespace WinSbom.Core.Util;

public static class ProcessRunner
{
    /// <summary>Runs a process without a window, returns (exitCode, stdout). Never throws.</summary>
    public static (int ExitCode, string Output) Run(string fileName, string arguments, int timeoutMs = 120_000, CancellationToken ct = default)
    {
        try
        {
            var psi = new ProcessStartInfo(fileName, arguments)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
                StandardOutputEncoding = Encoding.UTF8,
            };
            using var p = Process.Start(psi);
            if (p == null) return (-1, "");
            var stdout = new StringBuilder();
            p.OutputDataReceived += (_, e) => { if (e.Data != null) lock (stdout) stdout.AppendLine(e.Data); };
            p.ErrorDataReceived += (_, _) => { };
            p.BeginOutputReadLine();
            p.BeginErrorReadLine();
            var sw = Stopwatch.StartNew();
            while (!p.WaitForExit(250))
            {
                if (ct.IsCancellationRequested || sw.ElapsedMilliseconds > timeoutMs)
                {
                    try { p.Kill(true); } catch { }
                    return (-2, stdout.ToString());
                }
            }
            p.WaitForExit();
            return (p.ExitCode, stdout.ToString());
        }
        catch (Exception ex)
        {
            return (-1, ex.Message);
        }
    }

    /// <summary>Runs a PowerShell script (Windows PowerShell 5.1, always present) and returns stdout.</summary>
    public static (int ExitCode, string Output) PowerShell(string script, int timeoutMs = 180_000, CancellationToken ct = default)
    {
        // Force UTF-8 output so non-ASCII names survive.
        var full = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; $ProgressPreference='SilentlyContinue'; " + script;
        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(full));
        return Run("powershell.exe", $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}", timeoutMs, ct);
    }
}
