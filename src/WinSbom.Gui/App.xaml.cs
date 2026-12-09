using System.IO;
using System.Windows;
using System.Windows.Threading;

namespace WinSbom.Gui;

public partial class App : Application
{
    /// <summary>Set WINSBOM_SMOKETEST=1 to start, show the main window and exit (used by CI).</summary>
    internal static readonly bool SmokeTest = Environment.GetEnvironmentVariable("WINSBOM_SMOKETEST") == "1";

    public static string CrashLogPath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "WinSbom", "crash.log");

    protected override void OnStartup(StartupEventArgs e)
    {
        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
        {
            if (args.ExceptionObject is Exception ex) LogCrash(ex);
        };
        TaskScheduler.UnobservedTaskException += (_, args) => { LogCrash(args.Exception); args.SetObserved(); };
        base.OnStartup(e);
    }

    private void OnUnhandled(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        LogCrash(e.Exception);
        if (SmokeTest)
        {
            Console.Error.WriteLine(e.Exception);
            Shutdown(1);
            e.Handled = true;
            return;
        }
        var inner = e.Exception;
        while (inner.InnerException != null) inner = inner.InnerException;
        MessageBox.Show($"{inner.Message}\n\n({inner.GetType().Name})\n\nDetails were written to:\n{CrashLogPath}",
            "WinSbom - unexpected error", MessageBoxButton.OK, MessageBoxImage.Error);
        e.Handled = true;
    }

    internal static void LogCrash(Exception ex)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(CrashLogPath)!);
            File.AppendAllText(CrashLogPath, $"==== {DateTime.Now:yyyy-MM-dd HH:mm:ss} WinSbom {typeof(App).Assembly.GetName().Version}\n{ex}\n\n");
        }
        catch { }
    }
}
