<#
.SYNOPSIS
    Windows GUI for Find-UbntDevices.ps1 (Ubiquiti / UISP device discovery).
    Start it with UISP-Discovery.bat, or:
    powershell -NoProfile -ExecutionPolicy Bypass -STA -File .\UISP-Discovery-GUI.ps1
#>
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()
try {
    Add-Type -Namespace Win32 -Name Dpi -MemberDefinition '[DllImport("user32.dll")] public static extern bool SetProcessDPIAware();'
    [void][Win32.Dpi]::SetProcessDPIAware()
} catch {}

$ScriptDir    = Split-Path -Parent $MyInvocation.MyCommand.Path
$ScannerPath  = Join-Path $ScriptDir 'Find-UbntDevices.ps1'
$SettingsDir  = Join-Path $env:APPDATA 'UISP-Discovery'
$SettingsPath = Join-Path $SettingsDir 'settings.json'

if (-not (Test-Path $ScannerPath)) {
    [System.Windows.Forms.MessageBox]::Show("Can't find Find-UbntDevices.ps1 next to this file:`n$ScriptDir", 'UISP Discovery', 'OK', 'Error') | Out-Null
    return
}

# --- settings ----------------------------------------------------------------
$Settings = [pscustomobject]@{ Subnets = ''; Timeout = 3 }
if (Test-Path $SettingsPath) {
    try { $s = Get-Content $SettingsPath -Raw | ConvertFrom-Json
          if ($s.Subnets) { $Settings.Subnets = $s.Subnets }
          if ($s.Timeout) { $Settings.Timeout = [int]$s.Timeout } } catch {}
}
function Save-Settings {
    try { if (-not (Test-Path $SettingsDir)) { New-Item -ItemType Directory $SettingsDir | Out-Null }
          [pscustomobject]@{ Subnets = $txtSubnets.Text; Timeout = [int]$numTimeout.Value } |
              ConvertTo-Json | Set-Content $SettingsPath -Encoding UTF8 } catch {}
}

# --- form --------------------------------------------------------------------
$font = New-Object System.Drawing.Font('Segoe UI', 9)
$form = New-Object System.Windows.Forms.Form -Property @{
    Text = 'UISP Device Discovery'; Size = New-Object System.Drawing.Size(1150, 600)
    MinimumSize = New-Object System.Drawing.Size(800, 350); StartPosition = 'CenterScreen'
    Font = $font; AutoScaleMode = 'Dpi'
}

$top = New-Object System.Windows.Forms.TableLayoutPanel -Property @{
    Dock = 'Top'; AutoSize = $true; ColumnCount = 9; RowCount = 1; Padding = New-Object System.Windows.Forms.Padding(6)
}
function New-Label($t) { New-Object System.Windows.Forms.Label -Property @{ Text = $t; AutoSize = $true; Anchor = 'Left'; Margin = New-Object System.Windows.Forms.Padding(3, 7, 3, 3) } }

$txtSubnets = New-Object System.Windows.Forms.TextBox -Property @{ Width = 260; Text = $Settings.Subnets; Anchor = 'Left' }
$numTimeout = New-Object System.Windows.Forms.NumericUpDown -Property @{ Minimum = 1; Maximum = 30; Value = [Math]::Min(30, [Math]::Max(1, $Settings.Timeout)); Width = 50; Anchor = 'Left' }
$btnScan    = New-Object System.Windows.Forms.Button -Property @{ Text = 'Scan'; Width = 90; Height = 28; Anchor = 'Left' }
$btnExport  = New-Object System.Windows.Forms.Button -Property @{ Text = 'Export CSV...'; Width = 100; Height = 28; Anchor = 'Left'; Enabled = $false }
$txtFilter  = New-Object System.Windows.Forms.TextBox -Property @{ Width = 180; Anchor = 'Left' }

$tip = New-Object System.Windows.Forms.ToolTip
$tip.SetToolTip($txtSubnets, "Optional. Routed subnets to probe address-by-address, e.g.`n10.20.0.0/24, 10.30.0.0/23`nLocal networks are always searched by broadcast.")
$tip.SetToolTip($txtFilter, 'Show only rows containing this text (any column).')

$top.Controls.Add((New-Label 'Extra subnets:'), 0, 0); $top.Controls.Add($txtSubnets, 1, 0)
$top.Controls.Add((New-Label 'Listen (s):'), 2, 0);    $top.Controls.Add($numTimeout, 3, 0)
$top.Controls.Add($btnScan, 4, 0);                     $top.Controls.Add($btnExport, 5, 0)
$top.Controls.Add((New-Label '   Filter:'), 6, 0);     $top.Controls.Add($txtFilter, 7, 0)

# --- grid --------------------------------------------------------------------
$grid = New-Object System.Windows.Forms.DataGridView -Property @{
    Dock = 'Fill'; ReadOnly = $true; AllowUserToAddRows = $false; AllowUserToDeleteRows = $false
    SelectionMode = 'FullRowSelect'; MultiSelect = $true; RowHeadersVisible = $false
    AutoSizeColumnsMode = 'DisplayedCells'; BackgroundColor = [System.Drawing.SystemColors]::Window
    BorderStyle = 'None'; ClipboardCopyMode = 'EnableWithAutoHeaderText'
}
$grid.AlternatingRowsDefaultCellStyle.BackColor = [System.Drawing.Color]::FromArgb(245, 247, 250)
$Columns = 'IP', 'MAC', 'Model', 'Hostname', 'Firmware', 'SSID', 'WirelessMode', 'Uptime', 'AllIPs'
$Headers = @{ WirelessMode = 'Mode'; AllIPs = 'All IPs' }
foreach ($c in $Columns) {
    $i = $grid.Columns.Add($c, $(if ($Headers[$c]) { $Headers[$c] } else { $c }))
    $grid.Columns[$i].SortMode = 'Automatic'
}
$grid.Columns['Firmware'].AutoSizeMode = 'Fill'

# sort IPs numerically
$grid.Add_SortCompare({
    param($s, $e)
    if ($e.Column.Name -eq 'IP') {
        try { $e.SortResult = ([version][string]$e.CellValue1).CompareTo([version][string]$e.CellValue2); $e.Handled = $true } catch {}
    }
})

# --- context menu ------------------------------------------------------------
function Get-SelectedIP { if ($grid.CurrentRow) { [string]$grid.CurrentRow.Cells['IP'].Value } }
$menu = New-Object System.Windows.Forms.ContextMenuStrip
function Add-MenuItem($text, [scriptblock]$action) { $mi = $menu.Items.Add($text); $mi.Add_Click($action) }
Add-MenuItem 'Open web UI (https)' { $ip = Get-SelectedIP; if ($ip) { Start-Process "https://$ip" } }
Add-MenuItem 'Open web UI (http)'  { $ip = Get-SelectedIP; if ($ip) { Start-Process "http://$ip" } }
[void]$menu.Items.Add('-')
Add-MenuItem 'SSH...'              { $ip = Get-SelectedIP; if ($ip) { Start-Process powershell -ArgumentList '-NoExit', '-Command', "ssh $ip" } }
Add-MenuItem 'Ping continuously'   { $ip = Get-SelectedIP; if ($ip) { Start-Process cmd -ArgumentList '/k', "ping -t $ip" } }
[void]$menu.Items.Add('-')
Add-MenuItem 'Copy IP'             { $ip = Get-SelectedIP; if ($ip) { [System.Windows.Forms.Clipboard]::SetText($ip) } }
Add-MenuItem 'Copy MAC'            { if ($grid.CurrentRow) { [System.Windows.Forms.Clipboard]::SetText([string]$grid.CurrentRow.Cells['MAC'].Value) } }
Add-MenuItem 'Copy selected rows'  { $d = $grid.GetClipboardContent(); if ($d) { [System.Windows.Forms.Clipboard]::SetDataObject($d) } }
$grid.ContextMenuStrip = $menu
$grid.Add_CellMouseDown({
    param($s, $e)
    if ($e.Button -eq 'Right' -and $e.RowIndex -ge 0) {
        if (-not $grid.Rows[$e.RowIndex].Selected) { $grid.ClearSelection(); $grid.Rows[$e.RowIndex].Selected = $true }
        $grid.CurrentCell = $grid.Rows[$e.RowIndex].Cells[[Math]::Max(0, $e.ColumnIndex)]
    }
})
$grid.Add_CellDoubleClick({ param($s, $e) if ($e.RowIndex -ge 0) { $ip = Get-SelectedIP; if ($ip) { Start-Process "https://$ip" } } })

# --- status bar --------------------------------------------------------------
$status = New-Object System.Windows.Forms.StatusStrip
$lblStatus = New-Object System.Windows.Forms.ToolStripStatusLabel -Property @{ Text = 'Ready. Click Scan. Double-click a device to open its web UI; right-click for more.'; Spring = $true; TextAlign = 'MiddleLeft' }
$progress  = New-Object System.Windows.Forms.ToolStripProgressBar -Property @{ Style = 'Marquee'; Visible = $false; MarqueeAnimationSpeed = 30 }
[void]$status.Items.Add($lblStatus); [void]$status.Items.Add($progress)

$form.Controls.Add($grid); $form.Controls.Add($top); $form.Controls.Add($status)

# --- filter ------------------------------------------------------------------
function Update-Filter {
    $f = $txtFilter.Text.Trim()
    $grid.CurrentCell = $null
    $shown = 0
    foreach ($row in $grid.Rows) {
        # plain text search (IndexOf), so characters like [ ] * ? in the filter are not treated as wildcards
        $vis = (-not $f) -or ($row.Cells | Where-Object { ([string]$_.Value).IndexOf($f, [StringComparison]::OrdinalIgnoreCase) -ge 0 })
        $row.Visible = [bool]$vis
        if ($vis) { $shown++ }
    }
    return $shown
}
$txtFilter.Add_TextChanged({
    $n = Update-Filter
    if ($script:LastResults) { $lblStatus.Text = "$($script:LastResults.Count) device(s) found, $n shown." }
})

# --- scanning (background runspace so the window stays responsive) -----------
$script:Job = $null; $script:LastResults = @()
$timer = New-Object System.Windows.Forms.Timer -Property @{ Interval = 200 }

$btnScan.Add_Click({
    $subnets = @($txtSubnets.Text -split '[,;\s]+' | Where-Object { $_ })
    foreach ($s in $subnets) {
        if ($s -notmatch '^(\d{1,3}\.){3}\d{1,3}/(1[6-9]|2\d|3[0-2])$') {
            [System.Windows.Forms.MessageBox]::Show("'$s' isn't a valid subnet.`nUse CIDR form from /16 to /32, e.g. 10.20.0.0/24.", 'UISP Discovery', 'OK', 'Warning') | Out-Null
            return
        }
    }
    Save-Settings

    $iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    $iss.ExecutionPolicy = 'Bypass'
    $rs = [runspacefactory]::CreateRunspace($iss); $rs.Open()
    $ps = [powershell]::Create(); $ps.Runspace = $rs
    [void]$ps.AddCommand($ScannerPath).AddParameter('PassThru').AddParameter('Timeout', [int]$numTimeout.Value)
    if ($subnets) { [void]$ps.AddParameter('Subnet', [string[]]$subnets) }

    $script:Job = [pscustomobject]@{ PS = $ps; Handle = $ps.BeginInvoke(); Started = Get-Date }
    $btnScan.Enabled = $false; $btnExport.Enabled = $false; $progress.Visible = $true
    $lblStatus.Text = 'Scanning...'
    $timer.Start()
})

$timer.Add_Tick({
    $j = $script:Job
    if (-not $j) { $timer.Stop(); return }
    if (-not $j.Handle.IsCompleted) {
        $lblStatus.Text = 'Scanning... {0:0}s' -f ((Get-Date) - $j.Started).TotalSeconds; return
    }
    $timer.Stop(); $script:Job = $null
    $progress.Visible = $false; $btnScan.Enabled = $true
    try {
        $out = @($j.PS.EndInvoke($j.Handle) | Where-Object { $_ -and $_.PSObject.Properties['MAC'] })
        $errs = @($j.PS.Streams.Error)
    } catch { $out = @(); $errs = @($_) }
    finally { $j.PS.Runspace.Dispose(); $j.PS.Dispose() }

    $grid.Rows.Clear()
    foreach ($d in $out) {
        $vals = foreach ($c in $Columns) { [string]$d.$c }
        [void]$grid.Rows.Add([object[]]$vals)
    }
    $grid.Sort($grid.Columns['IP'], 'Ascending')
    $script:LastResults = $out
    $btnExport.Enabled = $out.Count -gt 0
    $shown = Update-Filter

    $when = Get-Date -Format 'HH:mm:ss'
    if ($errs) {
        $lblStatus.Text = "Scan finished with errors at ${when}: $($errs[0])"
    } elseif ($out.Count -eq 0) {
        $lblStatus.Text = "No devices answered ($when). Same network? Firewall allowing UDP 10001? Try Extra subnets for routed networks."
    } else {
        $lblStatus.Text = "$($out.Count) device(s) found at $when" + $(if ($shown -ne $out.Count) { ", $shown shown." } else { '.' })
    }
})

# Device names come from the network; prefix values Excel would run as formulas (= + - @) with '
function ConvertTo-CsvSafe {
    process {
        $o = [ordered]@{}
        foreach ($pr in $_.PSObject.Properties) {
            $v = $pr.Value
            if ($v -is [string] -and $v -match '^[=+\-@\t\r]') { $v = "'" + $v }
            $o[$pr.Name] = $v
        }
        [pscustomobject]$o
    }
}

$btnExport.Add_Click({
    $dlg = New-Object System.Windows.Forms.SaveFileDialog -Property @{
        Filter = 'CSV files (*.csv)|*.csv|JSON files (*.json)|*.json'
        FileName = 'uisp-devices-{0:yyyyMMdd-HHmm}.csv' -f (Get-Date)
    }
    if ($dlg.ShowDialog($form) -ne 'OK') { return }
    try {
        if ($dlg.FileName -like '*.json') { $script:LastResults | ConvertTo-Json -Depth 3 | Set-Content $dlg.FileName -Encoding UTF8 }
        else { $script:LastResults | ConvertTo-CsvSafe | Export-Csv -NoTypeInformation -Path $dlg.FileName }
        $lblStatus.Text = "Saved $($script:LastResults.Count) device(s) to $($dlg.FileName)"
    } catch { [System.Windows.Forms.MessageBox]::Show("Couldn't save: $_", 'UISP Discovery', 'OK', 'Error') | Out-Null }
})

$form.AcceptButton = $btnScan
$form.Add_Shown({ $btnScan.PerformClick() })   # scan once on open
$form.Add_FormClosing({ Save-Settings; if ($script:Job) { try { $script:Job.PS.Stop() } catch {} } })
[void]$form.ShowDialog()
