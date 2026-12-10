// The scanner: finds Ubiquiti devices using Ubiquiti's discovery protocol on UDP port 10001.
// Same logic as Find-UbntDevices.ps1, written in C#.
//
// How it works, in short:
//   1. Send a 4-byte "who's there?" probe (01 00 00 00) as a broadcast out of every network adapter.
//   2. Optionally send the same probe to every address in routed subnets the user typed in.
//   3. Ubiquiti devices answer with a packet full of TLV fields (Type, Length, Value):
//      MAC address, IP, model, firmware, hostname, SSID, uptime, ...
//   4. Collect and decode those answers.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace UispDiscovery
{
    /// <summary>One device that answered. Every field is text so it can go straight into the table.</summary>
    public sealed class Device
    {
        public string IP { get; set; }
        public string MAC { get; set; }
        public string Model { get; set; }
        public string ModelShort { get; set; }
        public string Hostname { get; set; }
        public string Firmware { get; set; }
        public string SSID { get; set; }
        public string WirelessMode { get; set; }
        public string Uptime { get; set; }
        public string AllIPs { get; set; }
        public string IsDefault { get; set; }
        public string Protocol { get; set; }

        /// <summary>Field names in display/export order.</summary>
        public static readonly string[] Fields =
        {
            "IP", "MAC", "Model", "ModelShort", "Hostname", "Firmware", "SSID",
            "WirelessMode", "Uptime", "AllIPs", "IsDefault", "Protocol"
        };

        public string Get(string field)
        {
            var p = typeof(Device).GetProperty(field);
            return p == null ? null : (string)p.GetValue(this, null);
        }

        /// <summary>A device often answers more than once; keep whatever the first answer was missing.</summary>
        public void FillBlanksFrom(Device other)
        {
            foreach (var f in Fields)
            {
                var p = typeof(Device).GetProperty(f);
                if (string.IsNullOrEmpty((string)p.GetValue(this, null)))
                    p.SetValue(this, p.GetValue(other, null), null);
            }
        }
    }

    public static class Scanner
    {
        public const int Port = 10001;
        static readonly byte[] Probe = { 0x01, 0x00, 0x00, 0x00 };

        static readonly Dictionary<int, string> WirelessModes = new Dictionary<int, string>
        {
            { 1, "Auto" }, { 2, "Ad-hoc" }, { 3, "Station" }, { 4, "AP" },
            { 5, "Repeater" }, { 6, "Secondary" }, { 7, "Monitor" }
        };

        // ---- helpers -------------------------------------------------------------

        static string Mac(byte[] b, int o)
        {
            return string.Join(":", Enumerable.Range(o, 6).Select(i => b[i].ToString("x2")));
        }

        static uint BigEndian(byte[] b, int o, int n)
        {
            uint v = 0;
            for (int i = 0; i < n; i++) v = (v << 8) | b[o + i];
            return v;
        }

        static string FormatUptime(uint seconds)
        {
            var t = TimeSpan.FromSeconds(seconds);
            return string.Format("{0}d {1:00}:{2:00}:{3:00}", (int)t.TotalDays, t.Hours, t.Minutes, t.Seconds);
        }

        static uint ToUInt(IPAddress a)
        {
            var b = a.GetAddressBytes();
            return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        }

        static IPAddress FromUInt(uint v)
        {
            return new IPAddress(new[] { (byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v });
        }

        /// <summary>Numeric sort key for an IPv4 address string (so 10.0.0.9 comes before 10.0.0.10).</summary>
        public static long IpSortKey(string ip)
        {
            IPAddress a;
            if (ip != null && IPAddress.TryParse(ip, out a) && a.AddressFamily == AddressFamily.InterNetwork)
                return ToUInt(a);
            return long.MaxValue;
        }

        static readonly Regex CidrRx = new Regex(@"^(\d{1,3}\.){3}\d{1,3}/(1[6-9]|2\d|3[0-2])$");

        /// <summary>True for CIDR ranges from /16 to /32, e.g. 10.20.0.0/24.</summary>
        public static bool IsValidSubnet(string cidr)
        {
            if (!CidrRx.IsMatch(cidr)) return false;
            IPAddress a;
            return IPAddress.TryParse(cidr.Split('/')[0], out a);
        }

        /// <summary>Every usable host address in a CIDR range (/16 to /32).</summary>
        public static IEnumerable<IPAddress> SubnetHosts(string cidr)
        {
            if (!IsValidSubnet(cidr)) throw new ArgumentException("'" + cidr + "' isn't a valid subnet (use /16 to /32).");
            var parts = cidr.Split('/');
            int bits = int.Parse(parts[1]);
            uint mask = bits == 0 ? 0 : uint.MaxValue << (32 - bits);
            uint net = ToUInt(IPAddress.Parse(parts[0])) & mask;
            ulong size = 1UL << (32 - bits);
            ulong first = size > 2 ? 1UL : 0UL;
            ulong last = size > 2 ? size - 2 : size - 1;
            for (ulong i = first; i <= last; i++) yield return FromUInt((uint)(net + i));
        }

        // ---- reply decoding --------------------------------------------------------

        /// <summary>Decodes one reply packet. Returns null if it isn't a discovery reply.</summary>
        public static Device ParseReply(byte[] d, int n, IPAddress from)
        {
            if (n < 4) return null;
            int ver = d[0], cmd = d[1];
            if (ver != 1 && ver != 2) return null;
            if (ver == 1 && cmd != 0) return null;           // not a v1 reply
            int len = (int)BigEndian(d, 2, 2);
            if (len == 0) return null;                       // our own empty probe echoed back

            var dev = new Device { IP = from.ToString(), Protocol = "v" + ver };
            var ips = new List<string>();
            int p = 4, end = Math.Min(n, 4 + len);

            while (p + 3 <= end)
            {
                int t = d[p];
                int l = (int)BigEndian(d, p + 1, 2);
                int v = p + 3;
                p = v + l;
                if (p > end) break;                          // truncated field: stop

                Func<string> str = () => Encoding.UTF8.GetString(d, v, l).Trim('\0');
                switch (t)
                {
                    case 0x01: if (l >= 6) dev.MAC = Mac(d, v); break;
                    case 0x02:                               // MAC + IPv4 pair
                        if (l >= 10)
                        {
                            if (dev.MAC == null) dev.MAC = Mac(d, v);
                            ips.Add(new IPAddress(new[] { d[v + 6], d[v + 7], d[v + 8], d[v + 9] }).ToString());
                        }
                        break;
                    case 0x03: dev.Firmware = str(); break;
                    case 0x0A: if (l >= 4) dev.Uptime = FormatUptime(BigEndian(d, v, 4)); break;
                    case 0x0B: dev.Hostname = str(); break;
                    case 0x0C: dev.ModelShort = str(); break;
                    case 0x0D: dev.SSID = str(); break;
                    case 0x0E:
                        if (l >= 1) { string m; if (WirelessModes.TryGetValue(d[v], out m)) dev.WirelessMode = m; }
                        break;
                    case 0x14: dev.Model = str(); break;
                    case 0x15: if (dev.Model == null) dev.Model = str(); break;
                    case 0x16: if (dev.Firmware == null) dev.Firmware = str(); break;
                    case 0x17: if (l >= 1) dev.IsDefault = d[v] != 0 ? "True" : "False"; break;
                }
            }
            if (string.IsNullOrEmpty(dev.Model)) dev.Model = dev.ModelShort;
            dev.AllIPs = string.Join(", ", ips.Distinct());
            return dev;
        }

        // ---- scanning --------------------------------------------------------------

        sealed class Sock
        {
            public Socket Socket;
            public IPAddress Local;
            public IPAddress Broadcast;   // null for the unicast socket
            public int Prefix;
        }

        static Socket NewUdpSocket(IPAddress bindTo)
        {
            var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            s.EnableBroadcast = true;
            s.ReceiveBufferSize = 1 << 20;
            // Windows reports "port unreachable" from hosts with nothing on UDP 10001 as an error on
            // the next receive. Turn that off (SIO_UDP_CONNRESET) so it can't interrupt the scan.
            try { s.IOControl(unchecked((int)0x9800000C), new byte[] { 0, 0, 0, 0 }, null); } catch { }
            s.Bind(new IPEndPoint(bindTo, 0));
            return s;
        }

        /// <summary>
        /// Runs one scan. Blocks for roughly timeoutSec seconds (plus sending time), so call it from a
        /// background thread. <paramref name="log"/> receives progress messages and may be null.
        /// </summary>
        public static List<Device> Scan(IList<string> subnets, int timeoutSec, int retries,
                                        CancellationToken ct, Action<string> log)
        {
            log = log ?? (_ => { });

            // Every active IPv4 address on this PC (skipping loopback and 169.254.x.x "no DHCP" addresses).
            var locals = NetworkInterface.GetAllNetworkInterfaces()
                .Where(i => i.OperationalStatus == OperationalStatus.Up && i.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                .SelectMany(i => i.GetIPProperties().UnicastAddresses)
                .Where(a => a.Address.AddressFamily == AddressFamily.InterNetwork && !a.Address.ToString().StartsWith("169.254."))
                .ToList();
            if (locals.Count == 0) throw new InvalidOperationException("No active IPv4 network adapters found.");

            var socks = new List<Sock>();
            try
            {
                // One socket per local address, so broadcasts leave through every adapter.
                foreach (var a in locals)
                {
                    try
                    {
                        var ip = a.Address.GetAddressBytes();
                        var mask = a.IPv4Mask != null ? a.IPv4Mask.GetAddressBytes() : new byte[] { 255, 255, 255, 0 };
                        var bc = new byte[4];
                        for (int i = 0; i < 4; i++) bc[i] = (byte)(ip[i] | (mask[i] ^ 255));   // directed broadcast
                        int prefix = 0;
                        try { prefix = a.PrefixLength; } catch { }
                        socks.Add(new Sock { Socket = NewUdpSocket(a.Address), Local = a.Address, Broadcast = new IPAddress(bc), Prefix = prefix });
                    }
                    catch (Exception ex) { log("Skipping " + a.Address + ": " + ex.Message); }
                }
                if (socks.Count == 0) throw new InvalidOperationException("Couldn't open a UDP socket on any network adapter.");
                log("Probing UDP/" + Port + " on: " + string.Join(", ", socks.Select(s => s.Local + "/" + s.Prefix)));

                // Routed subnets: probe each address from an unbound socket so Windows picks the right adapter.
                var targets = new List<IPAddress>();
                Sock unicast = null;
                if (subnets != null && subnets.Count > 0)
                {
                    foreach (var s in subnets) targets.AddRange(SubnetHosts(s));
                    unicast = new Sock { Socket = NewUdpSocket(IPAddress.Any), Local = IPAddress.Any };
                    socks.Add(unicast);
                    log("Unicast probing " + targets.Count + " addresses in " + string.Join(", ", subnets));
                }

                var ownAddresses = new HashSet<string>(locals.Select(a => a.Address.ToString()));
                var found = new Dictionary<string, Device>();
                var buf = new byte[65535];

                Action receiveAll = () =>
                {
                    foreach (var s in socks)
                    {
                        while (s.Socket.Available > 0)
                        {
                            EndPoint ep = new IPEndPoint(IPAddress.Any, 0);
                            int n;
                            try { n = s.Socket.ReceiveFrom(buf, ref ep); } catch (SocketException) { break; }
                            var from = ((IPEndPoint)ep).Address;
                            if (ownAddresses.Contains(from.ToString())) continue;   // our own broadcast
                            var dev = ParseReply(buf, n, from);
                            if (dev == null) continue;
                            var key = dev.MAC ?? dev.IP;
                            Device existing;
                            if (found.TryGetValue(key, out existing)) existing.FillBlanksFrom(dev);
                            else found[key] = dev;
                        }
                    }
                };

                for (int r = 0; r < retries; r++)
                {
                    ct.ThrowIfCancellationRequested();
                    foreach (var s in socks.Where(x => x.Broadcast != null))
                    {
                        foreach (var dst in new[] { IPAddress.Broadcast, s.Broadcast })
                        {
                            try { s.Socket.SendTo(Probe, new IPEndPoint(dst, Port)); }
                            catch (SocketException ex) { log(s.Local + " -> " + dst + ": " + ex.Message); }
                        }
                    }
                    if (unicast != null)
                    {
                        int i = 0;
                        foreach (var t in targets)
                        {
                            try { unicast.Socket.SendTo(Probe, new IPEndPoint(t, Port)); } catch (SocketException) { }
                            if (++i % 256 == 0)
                            {
                                ct.ThrowIfCancellationRequested();
                                receiveAll();
                                Thread.Sleep(20);     // pace the sweep a little
                            }
                        }
                    }
                    receiveAll();
                    Thread.Sleep(300);
                }

                var deadline = DateTime.UtcNow.AddSeconds(timeoutSec);
                while (DateTime.UtcNow < deadline)
                {
                    ct.ThrowIfCancellationRequested();
                    receiveAll();
                    Thread.Sleep(50);
                }

                return found.Values.OrderBy(d => IpSortKey(d.IP)).ToList();
            }
            finally
            {
                foreach (var s in socks) { try { s.Socket.Close(); } catch { } }
            }
        }
    }
}
