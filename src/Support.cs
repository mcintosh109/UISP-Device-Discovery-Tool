// Small helpers: saving settings and writing CSV/JSON files.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace UispDiscovery
{
    /// <summary>
    /// Remembers the subnets and listen time in %APPDATA%\UISP-Discovery\settings.json
    /// (the same file and format the PowerShell version uses).
    /// </summary>
    public sealed class Settings
    {
        public string Subnets = "";
        public int Timeout = 3;

        static string FilePath
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "UISP-Discovery", "settings.json"); }
        }

        public static Settings Load()
        {
            var s = new Settings();
            try
            {
                if (!File.Exists(FilePath)) return s;
                var text = File.ReadAllText(FilePath);
                var m = Regex.Match(text, "\"Subnets\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"");
                if (m.Success) s.Subnets = Regex.Unescape(m.Groups[1].Value);
                m = Regex.Match(text, "\"Timeout\"\\s*:\\s*(\\d+)");
                int t;
                if (m.Success && int.TryParse(m.Groups[1].Value, out t)) s.Timeout = t;
            }
            catch { }   // a broken settings file just means defaults
            return s;
        }

        public void Save()
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(FilePath));
                File.WriteAllText(FilePath,
                    "{\r\n    \"Subnets\":  " + Exporter.JsonString(Subnets) + ",\r\n    \"Timeout\":  " + Timeout + "\r\n}\r\n",
                    new UTF8Encoding(false));
            }
            catch { }   // not being able to save settings shouldn't stop the tool
        }
    }

    public static class Exporter
    {
        /// <summary>CSV with a header row; one row per device.</summary>
        public static string ToCsv(IEnumerable<Device> devices)
        {
            var sb = new StringBuilder();
            sb.AppendLine(string.Join(",", Device.Fields.Select(CsvCell)));
            foreach (var d in devices)
                sb.AppendLine(string.Join(",", Device.Fields.Select(f => CsvCell(CsvSafe(d.Get(f))))));
            return sb.ToString();
        }

        /// <summary>
        /// Device names come from the network, so a hostname like "=HYPERLINK(...)" could run as a
        /// formula when the CSV is opened in Excel. Prefix such values with ' so Excel shows them as text.
        /// </summary>
        static string CsvSafe(string v)
        {
            if (!string.IsNullOrEmpty(v) && "=+-@\t\r".IndexOf(v[0]) >= 0) return "'" + v;
            return v;
        }

        static string CsvCell(string v)
        {
            return "\"" + (v ?? "").Replace("\"", "\"\"") + "\"";
        }

        /// <summary>JSON array of device objects.</summary>
        public static string ToJson(IEnumerable<Device> devices)
        {
            var items = devices.Select(d =>
                "    {\r\n" +
                string.Join(",\r\n", Device.Fields.Select(f => "        " + JsonString(f) + ": " + JsonString(d.Get(f)))) +
                "\r\n    }");
            return "[\r\n" + string.Join(",\r\n", items) + "\r\n]\r\n";
        }

        public static string JsonString(string s)
        {
            if (s == null) return "null";
            var sb = new StringBuilder("\"");
            foreach (char c in s)
            {
                switch (c)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 0x20) sb.AppendFormat("\\u{0:x4}", (int)c); else sb.Append(c);
                        break;
                }
            }
            return sb.Append('"').ToString();
        }
    }
}
