// Starting point of UISP-Discovery.exe: opens the window.

using System;
using System.Windows.Forms;

namespace UispDiscovery
{
    static class Program
    {
        [STAThread]   // required for the clipboard and file dialogs
        static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.ThreadException += (s, e) =>
                MessageBox.Show("Unexpected error: " + e.Exception.Message, "UISP Device Discovery", MessageBoxButtons.OK, MessageBoxIcon.Error);
            Application.Run(new MainForm());
        }
    }
}
