// The window: same features as UISP-Discovery-GUI.ps1.
//   Scan button, Extra subnets, Listen (s), Filter, Export CSV/JSON,
//   double-click a device to open its web UI, right-click for more.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace UispDiscovery
{
    public sealed class MainForm : Form
    {
        const string AppTitle = "UISP Device Discovery";

        // Columns shown in the table (property name -> header text).
        static readonly string[] Columns = { "IP", "MAC", "Model", "Hostname", "Firmware", "SSID", "WirelessMode", "Uptime", "AllIPs" };
        static readonly Dictionary<string, string> Headers = new Dictionary<string, string> { { "WirelessMode", "Mode" }, { "AllIPs", "All IPs" } };

        readonly TextBox txtSubnets, txtFilter;
        readonly NumericUpDown numTimeout;
        readonly Button btnScan, btnExport;
        readonly DataGridView grid;
        readonly ToolStripStatusLabel lblStatus;
        readonly ToolStripProgressBar progress;
        readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer { Interval = 200 };

        List<Device> lastResults = new List<Device>();
        CancellationTokenSource scanCts;
        DateTime scanStarted;

        public MainForm()
        {
            Text = AppTitle;
            Font = new Font("Segoe UI", 9f);
            AutoScaleMode = AutoScaleMode.Dpi;
            Size = new Size(1150, 600);
            MinimumSize = new Size(800, 350);
            StartPosition = FormStartPosition.CenterScreen;
            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }

            var settings = Settings.Load();

            // ---- top bar ---------------------------------------------------------
            var top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, WrapContents = false, Padding = new Padding(6) };
            txtSubnets = new TextBox { Width = 260, Text = settings.Subnets };
            numTimeout = new NumericUpDown { Minimum = 1, Maximum = 30, Width = 50, Value = Math.Min(30, Math.Max(1, settings.Timeout)) };
            btnScan = new Button { Text = "Scan", Width = 90, Height = 28 };
            btnExport = new Button { Text = "Export CSV...", Width = 100, Height = 28, Enabled = false };
            txtFilter = new TextBox { Width = 180 };

            var tip = new ToolTip();
            tip.SetToolTip(txtSubnets, "Optional. Routed subnets to probe address-by-address, e.g.\n10.20.0.0/24, 10.30.0.0/23\nLocal networks are always searched by broadcast.");
            tip.SetToolTip(txtFilter, "Show only rows containing this text (any column).");

            top.Controls.Add(NewLabel("Extra subnets:")); top.Controls.Add(txtSubnets);
            top.Controls.Add(NewLabel("Listen (s):"));    top.Controls.Add(numTimeout);
            top.Controls.Add(btnScan);                     top.Controls.Add(btnExport);
            top.Controls.Add(NewLabel("   Filter:"));     top.Controls.Add(txtFilter);

            // ---- table -----------------------------------------------------------
            grid = new DataGridView
            {
                Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, AllowUserToDeleteRows = false,
                SelectionMode = DataGridViewSelectionMode.FullRowSelect, MultiSelect = true, RowHeadersVisible = false,
                AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.DisplayedCells, BackgroundColor = SystemColors.Window,
                BorderStyle = BorderStyle.None, ClipboardCopyMode = DataGridViewClipboardCopyMode.EnableWithAutoHeaderText
            };
            grid.AlternatingRowsDefaultCellStyle.BackColor = Color.FromArgb(245, 247, 250);
            foreach (var c in Columns)
            {
                string h;
                int i = grid.Columns.Add(c, Headers.TryGetValue(c, out h) ? h : c);
                grid.Columns[i].SortMode = DataGridViewColumnSortMode.Automatic;
            }
            grid.Columns["Firmware"].AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill;
            grid.SortCompare += Grid_SortCompare;
            grid.CellMouseDown += Grid_CellMouseDown;
            grid.CellDoubleClick += (s, e) => { if (e.RowIndex >= 0) OpenUrl("https"); };
            grid.ContextMenuStrip = BuildMenu();

            // ---- status bar ------------------------------------------------------
            var status = new StatusStrip();
            lblStatus = new ToolStripStatusLabel { Text = "Ready. Click Scan. Double-click a device to open its web UI; right-click for more.", Spring = true, TextAlign = ContentAlignment.MiddleLeft };
            progress = new ToolStripProgressBar { Style = ProgressBarStyle.Marquee, Visible = false, MarqueeAnimationSpeed = 30 };
            status.Items.Add(lblStatus); status.Items.Add(progress);

            Controls.Add(grid); Controls.Add(top); Controls.Add(status);

            // ---- events ----------------------------------------------------------
            btnScan.Click += (s, e) => StartScan();
            btnExport.Click += (s, e) => Export();
            txtFilter.TextChanged += (s, e) =>
            {
                int n = ApplyFilter();
                if (lastResults.Count > 0) lblStatus.Text = lastResults.Count + " device(s) found, " + n + " shown.";
            };
            timer.Tick += (s, e) => lblStatus.Text = string.Format("Scanning... {0:0}s", (DateTime.Now - scanStarted).TotalSeconds);
            AcceptButton = btnScan;
            Shown += (s, e) => StartScan();       // scan once on open
            FormClosing += (s, e) => { SaveSettings(); if (scanCts != null) scanCts.Cancel(); };
        }

        static Label NewLabel(string text)
        {
            return new Label { Text = text, AutoSize = true, Margin = new Padding(3, 7, 3, 3) };
        }

        void SaveSettings()
        {
            new Settings { Subnets = txtSubnets.Text, Timeout = (int)numTimeout.Value }.Save();
        }

        static void ShowError(IWin32Window owner, string msg, MessageBoxIcon icon = MessageBoxIcon.Error)
        {
            MessageBox.Show(owner, msg, AppTitle, MessageBoxButtons.OK, icon);
        }

        // ---- scanning (on a background thread so the window stays responsive) ---------

        async void StartScan()
        {
            if (scanCts != null) return;     // already scanning

            var subnets = Regex.Split(txtSubnets.Text, @"[,;\s]+").Where(x => x.Length > 0).ToList();
            foreach (var s in subnets)
            {
                if (!Scanner.IsValidSubnet(s))
                {
                    ShowError(this, "'" + s + "' isn't a valid subnet.\nUse CIDR form from /16 to /32, e.g. 10.20.0.0/24.", MessageBoxIcon.Warning);
                    return;
                }
            }
            SaveSettings();

            int timeout = (int)numTimeout.Value;
            var cts = scanCts = new CancellationTokenSource();
            btnScan.Enabled = false; btnExport.Enabled = false; progress.Visible = true;
            scanStarted = DateTime.Now;
            lblStatus.Text = "Scanning...";
            timer.Start();

            List<Device> result = null;
            Exception error = null;
            try { result = await Task.Run(() => Scanner.Scan(subnets, timeout, 2, cts.Token, null)); }
            catch (OperationCanceledException) { return; }      // window is closing
            catch (Exception ex) { error = ex; }
            finally { scanCts = null; }

            if (IsDisposed) return;
            timer.Stop();
            progress.Visible = false; btnScan.Enabled = true;
            string when = DateTime.Now.ToString("HH:mm:ss");

            if (error != null)
            {
                lblStatus.Text = "Scan failed at " + when + ": " + error.Message;
                return;
            }

            grid.Rows.Clear();
            foreach (var d in result)
            {
                int i = grid.Rows.Add(Columns.Select(c => (object)(d.Get(c) ?? "")).ToArray());
                grid.Rows[i].Tag = d;
            }
            grid.Sort(grid.Columns["IP"], System.ComponentModel.ListSortDirection.Ascending);
            lastResults = result;
            btnExport.Enabled = result.Count > 0;
            int shown = ApplyFilter();

            if (result.Count == 0)
                lblStatus.Text = "No devices answered (" + when + "). Same network? Firewall allowing UDP 10001? Try Extra subnets for routed networks.";
            else
                lblStatus.Text = result.Count + " device(s) found at " + when + (shown != result.Count ? ", " + shown + " shown." : ".");
        }

        // ---- table behaviour ---------------------------------------------------------

        void Grid_SortCompare(object sender, DataGridViewSortCompareEventArgs e)
        {
            if (e.Column.Name != "IP") return;    // other columns: normal text sort
            e.SortResult = Scanner.IpSortKey(e.CellValue1 as string).CompareTo(Scanner.IpSortKey(e.CellValue2 as string));
            e.Handled = true;
        }

        void Grid_CellMouseDown(object sender, DataGridViewCellMouseEventArgs e)
        {
            // Right-click selects the row under the mouse before the menu opens.
            if (e.Button != MouseButtons.Right || e.RowIndex < 0) return;
            if (!grid.Rows[e.RowIndex].Selected) { grid.ClearSelection(); grid.Rows[e.RowIndex].Selected = true; }
            grid.CurrentCell = grid.Rows[e.RowIndex].Cells[Math.Max(0, e.ColumnIndex)];
        }

        /// <summary>Hides rows that don't contain the filter text. Returns how many rows are shown.</summary>
        int ApplyFilter()
        {
            string f = txtFilter.Text.Trim();
            grid.CurrentCell = null;     // the current row can't be hidden
            int shown = 0;
            foreach (DataGridViewRow row in grid.Rows)
            {
                bool vis = f.Length == 0 || row.Cells.Cast<DataGridViewCell>()
                    .Any(c => Convert.ToString(c.Value).IndexOf(f, StringComparison.OrdinalIgnoreCase) >= 0);
                row.Visible = vis;
                if (vis) shown++;
            }
            return shown;
        }

        /// <summary>IP of the row the user clicked, or null. Checked to be a real IP address before use.</summary>
        string SelectedIP()
        {
            if (grid.CurrentRow == null) return null;
            var s = Convert.ToString(grid.CurrentRow.Cells["IP"].Value);
            IPAddress a;
            return IPAddress.TryParse(s, out a) ? a.ToString() : null;
        }

        ContextMenuStrip BuildMenu()
        {
            var m = new ContextMenuStrip();
            m.Items.Add("Open web UI (https)", null, (s, e) => OpenUrl("https"));
            m.Items.Add("Open web UI (http)", null, (s, e) => OpenUrl("http"));
            m.Items.Add(new ToolStripSeparator());
            m.Items.Add("SSH...", null, (s, e) => RunConsole("ssh "));
            m.Items.Add("Ping continuously", null, (s, e) => RunConsole("ping -t "));
            m.Items.Add(new ToolStripSeparator());
            m.Items.Add("Copy IP", null, (s, e) => CopyText(SelectedIP()));
            m.Items.Add("Copy MAC", null, (s, e) => { if (grid.CurrentRow != null) CopyText(Convert.ToString(grid.CurrentRow.Cells["MAC"].Value)); });
            m.Items.Add("Copy selected rows", null, (s, e) => { var d = grid.GetClipboardContent(); if (d != null) Clipboard.SetDataObject(d); });
            return m;
        }

        void OpenUrl(string scheme)
        {
            var ip = SelectedIP();
            if (ip == null) return;
            try { Process.Start(new ProcessStartInfo(scheme + "://" + ip + "/") { UseShellExecute = true }); }
            catch (Exception ex) { ShowError(this, "Couldn't open the browser: " + ex.Message); }
        }

        void RunConsole(string commandPrefix)
        {
            var ip = SelectedIP();
            if (ip == null) return;
            try { Process.Start(new ProcessStartInfo("cmd.exe", "/k " + commandPrefix + ip) { UseShellExecute = true }); }
            catch (Exception ex) { ShowError(this, "Couldn't start it: " + ex.Message); }
        }

        static void CopyText(string text)
        {
            if (!string.IsNullOrEmpty(text)) Clipboard.SetText(text);
        }

        // ---- export ------------------------------------------------------------------

        void Export()
        {
            using (var dlg = new SaveFileDialog
            {
                Filter = "CSV files (*.csv)|*.csv|JSON files (*.json)|*.json",
                FileName = "uisp-devices-" + DateTime.Now.ToString("yyyyMMdd-HHmm") + ".csv"
            })
            {
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                try
                {
                    bool json = dlg.FileName.EndsWith(".json", StringComparison.OrdinalIgnoreCase);
                    File.WriteAllText(dlg.FileName, json ? Exporter.ToJson(lastResults) : Exporter.ToCsv(lastResults), new UTF8Encoding(true));
                    lblStatus.Text = "Saved " + lastResults.Count + " device(s) to " + dlg.FileName;
                }
                catch (Exception ex) { ShowError(this, "Couldn't save: " + ex.Message); }
            }
        }
    }
}
