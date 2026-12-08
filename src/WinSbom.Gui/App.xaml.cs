using System.Windows;
using System.Windows.Threading;

namespace WinSbom.Gui;

public partial class App : Application
{
    private void OnUnhandled(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        MessageBox.Show(e.Exception.Message + "\n\n" + e.Exception.GetType().Name, "WinSbom - unexpected error",
            MessageBoxButton.OK, MessageBoxImage.Error);
        e.Handled = true;
    }
}
