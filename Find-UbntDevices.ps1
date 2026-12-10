<#
.SYNOPSIS
    Discovers Ubiquiti / UISP devices (airMAX, EdgeRouter, EdgeSwitch, UFiber, UniFi, LTU, airFiber, ...)
    using the Ubiquiti discovery protocol on UDP port 10001.

.DESCRIPTION
    Sends the discovery probe (01 00 00 00) as a broadcast out of every IPv4 interface, and optionally
    as unicast to every host in one or more subnets (for routed networks, where broadcasts don't reach).
    Parses the TLV replies into MAC, IP, model, firmware, hostname, SSID, uptime, and so on.

.EXAMPLE
    .\Find-UbntDevices.ps1
    Broadcast on all local networks, wait 3 seconds, print a table.

.EXAMPLE
    .\Find-UbntDevices.ps1 -Subnet 10.20.0.0/24,10.30.0.0/23 -Timeout 5
    Also probe every address in those routed subnets.

.EXAMPLE
    .\Find-UbntDevices.ps1 -Csv devices.csv
    .\Find-UbntDevices.ps1 -Json | Out-File devices.json
#>
[CmdletBinding()]
param(
    [string[]]$Subnet,          # CIDR ranges to unicast-probe, e.g. 192.168.1.0/24
    [int]$Timeout = 3,          # seconds to listen for replies
    [int]$Retries = 2,          # probe rounds (UDP is lossy)
    [string]$Csv,               # write results to this CSV path
    [switch]$Json,              # print JSON instead of a table
    [switch]$PassThru           # emit objects for the pipeline
)

$ErrorActionPreference = 'Stop'
$Port  = 10001
$Probe = [byte[]](0x01, 0x00, 0x00, 0x00)

# --- helpers ---------------------------------------------------------------
function ConvertTo-Mac([byte[]]$b, [int]$o = 0) {
    ($b[$o..($o + 5)] | ForEach-Object { $_.ToString('x2') }) -join ':'
}
function Get-BE([byte[]]$b, [int]$o, [int]$n) {
    $v = [uint64]0; for ($i = 0; $i -lt $n; $i++) { $v = ($v -shl 8) -bor $b[$o + $i] }; $v
}
function Format-Uptime([uint64]$s) {
    $t = [TimeSpan]::FromSeconds($s); '{0}d {1:hh\:mm\:ss}' -f [int]$t.TotalDays, $t
}
function Get-SubnetHosts([string]$cidr) {
    $ip, $bits = $cidr.Split('/'); $bits = [int]$bits
    if ($bits -lt 16) { throw "Subnet $cidr is too large (min /16)." }
    $b = ([Net.IPAddress]$ip).GetAddressBytes(); [Array]::Reverse($b)
    $n = [BitConverter]::ToUInt32($b, 0)
    $mask = [uint32]([math]::Pow(2, 32) - [math]::Pow(2, 32 - $bits))
    $net = $n -band $mask; $size = [uint64]1 -shl (32 - $bits)
    $first = if ($size -gt 2) { 1 } else { 0 }; $last = if ($size -gt 2) { $size - 2 } else { $size - 1 }
    for ($i = $first; $i -le $last; $i++) {
        $x = [BitConverter]::GetBytes([uint32]($net + $i)); [Array]::Reverse($x); [Net.IPAddress]::new($x)
    }
}

# Device names come from the network, so a hostname like "=HYPERLINK(...)" could run as a
# formula when the CSV is opened in Excel. Prefix such values with ' so Excel shows them as text.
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

$WModes = @{ 1 = 'Auto'; 2 = 'Ad-hoc'; 3 = 'Station'; 4 = 'AP'; 5 = 'Repeater'; 6 = 'Secondary'; 7 = 'Monitor' }

function Read-Reply([byte[]]$d, [Net.IPEndPoint]$from) {
    if ($d.Length -lt 4) { return $null }
    $ver = $d[0]; $cmd = $d[1]
    if ($ver -notin 1, 2) { return $null }
    if ($ver -eq 1 -and $cmd -ne 0) { return $null }   # our own probe echoed back
    $len = Get-BE $d 2 2
    if ($len -eq 0) { return $null }

    $dev = [ordered]@{
        IP = $from.Address.ToString(); MAC = $null; Model = $null; ModelShort = $null; Hostname = $null
        Firmware = $null; SSID = $null; WirelessMode = $null; Uptime = $null; AllIPs = @()
        IsDefault = $null; Protocol = "v$ver"
    }
    $p = 4; $end = [Math]::Min($d.Length, 4 + $len)
    while ($p + 3 -le $end) {
        $t = $d[$p]; $l = [int](Get-BE $d ($p + 1) 2); $v = $p + 3; $p = $v + $l
        if ($p -gt $end) { break }
        $str = { [Text.Encoding]::UTF8.GetString($d, $v, $l).Trim([char]0) }
        switch ($t) {
            0x01 { if ($l -ge 6) { $dev.MAC = ConvertTo-Mac $d $v } }
            0x02 { if ($l -ge 10) {
                       if (-not $dev.MAC) { $dev.MAC = ConvertTo-Mac $d $v }
                       $dev.AllIPs += ([Net.IPAddress]::new($d[($v + 6)..($v + 9)])).ToString() } }
            0x03 { $dev.Firmware = & $str }
            0x0A { if ($l -ge 4) { $dev.Uptime = Format-Uptime (Get-BE $d $v 4) } }
            0x0B { $dev.Hostname = & $str }
            0x0C { $dev.ModelShort = & $str }
            0x0D { $dev.SSID = & $str }
            0x0E { if ($l -ge 1) { $dev.WirelessMode = $WModes[[int]$d[$v]] } }
            0x14 { $dev.Model = & $str }
            0x15 { if (-not $dev.Model) { $dev.Model = & $str } }
            0x16 { if (-not $dev.Firmware) { $dev.Firmware = & $str } }
            0x17 { if ($l -ge 1) { $dev.IsDefault = [bool]$d[$v] } }
        }
    }
    if (-not $dev.Model) { $dev.Model = $dev.ModelShort }
    $dev.AllIPs = ($dev.AllIPs | Select-Object -Unique) -join ', '
    [pscustomobject]$dev
}

# --- sockets: one per local IPv4 so broadcasts leave every interface --------
$locals = [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
    Where-Object { $_.OperationalStatus -eq 'Up' -and $_.NetworkInterfaceType -ne 'Loopback' } |
    ForEach-Object { $_.GetIPProperties().UnicastAddresses } |
    Where-Object { $_.Address.AddressFamily -eq 'InterNetwork' -and -not $_.Address.ToString().StartsWith('169.254.') }

if (-not $locals) { throw 'No active IPv4 interfaces found.' }

$sockets = foreach ($a in $locals) {
    try {
        $u = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new($a.Address, 0))
        $u.EnableBroadcast = $true
        $u.Client.ReceiveBufferSize = 1MB
        # directed broadcast for this interface's subnet
        $ipB = $a.Address.GetAddressBytes(); $mB = $a.IPv4Mask.GetAddressBytes()
        $bc = [Net.IPAddress]::new([byte[]](0..3 | ForEach-Object { $ipB[$_] -bor (255 -bxor $mB[$_]) }))
        [pscustomobject]@{ Client = $u; Local = $a.Address; Broadcast = $bc; Prefix = $a.PrefixLength }
    } catch { Write-Verbose "Skip $($a.Address): $_" }
}

Write-Host ("Probing UDP/{0} on: {1}" -f $Port, (($sockets | ForEach-Object { "$($_.Local)/$($_.Prefix)" }) -join ', ')) -ForegroundColor DarkGray

$targets = @()
$unicast = $null
if ($Subnet) {
    foreach ($s in $Subnet) { $targets += Get-SubnetHosts $s }
    Write-Host "Unicast probing $($targets.Count) addresses in $($Subnet -join ', ')" -ForegroundColor DarkGray
    # Unbound socket (0.0.0.0) for unicast probes: Windows picks the right adapter for each
    # destination from its routing table, so routed subnets work on PCs with several adapters/VPNs.
    $uc = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Any, 0))
    $uc.Client.ReceiveBufferSize = 1MB
    $unicast = [pscustomobject]@{ Client = $uc; Local = [Net.IPAddress]::Any; Broadcast = $null; Prefix = 0 }
}
$allSockets = @($sockets) + @($unicast | Where-Object { $_ })

$found = @{}
$script:RxBuf = [byte[]]::new(65535)
function Receive-All {
    foreach ($s in $allSockets) {
        while ($s.Client.Available -gt 0) {
            [Net.EndPoint]$ep = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
            try { $n = $s.Client.Client.ReceiveFrom($script:RxBuf, [ref]$ep) } catch { break }
            $data = [byte[]]::new($n); [Array]::Copy($script:RxBuf, $data, $n)
            if ($sockets.Local -contains $ep.Address) { continue }
            $dev = Read-Reply $data $ep
            if (-not $dev) { continue }
            $key = if ($dev.MAC) { $dev.MAC } else { $dev.IP }
            if (-not $found.ContainsKey($key)) { $found[$key] = $dev }
            else { foreach ($pr in $dev.PSObject.Properties) { if ($pr.Value -and -not $found[$key].$($pr.Name)) { $found[$key].$($pr.Name) = $pr.Value } } }
        }
    }
}

for ($r = 0; $r -lt $Retries; $r++) {
    foreach ($s in $sockets) {
        foreach ($dst in @([Net.IPAddress]::Broadcast, $s.Broadcast)) {
            try { [void]$s.Client.Send($Probe, $Probe.Length, [Net.IPEndPoint]::new($dst, $Port)) } catch { Write-Verbose "$($s.Local) -> $dst : $_" }
        }
    }
    if ($targets) {
        $tx = $unicast.Client; $i = 0
        foreach ($t in $targets) {
            try { [void]$tx.Send($Probe, $Probe.Length, [Net.IPEndPoint]::new($t, $Port)) } catch {}
            if ((++$i % 256) -eq 0) { Receive-All; Start-Sleep -Milliseconds 20 }
        }
    }
    Receive-All
    Start-Sleep -Milliseconds 300
}

$deadline = [DateTime]::UtcNow.AddSeconds($Timeout)
while ([DateTime]::UtcNow -lt $deadline) { Receive-All; Start-Sleep -Milliseconds 50 }
$allSockets | ForEach-Object { $_.Client.Close() }

$results = @(@($found.Values) | Sort-Object { [version]($_.IP -replace '[^\d.]', '') })

if (-not $results) {
    Write-Host 'No Ubiquiti devices answered. Check: same L2 segment (or use -Subnet), firewall allowing inbound UDP 10001 replies, and discovery enabled on the devices.' -ForegroundColor Yellow
    return
}

if ($Csv) { $results | ConvertTo-CsvSafe | Export-Csv -NoTypeInformation -Path $Csv; Write-Host "Saved $($results.Count) devices to $Csv" -ForegroundColor Green }
if ($Json) { $results | ConvertTo-Json -Depth 3 }
elseif ($PassThru) { $results }
else {
    $results | Format-Table IP, MAC, Model, Hostname, Firmware, SSID, WirelessMode, Uptime -AutoSize | Out-String -Width 250 | Write-Host
    Write-Host "$($results.Count) device(s) found." -ForegroundColor Green
}
