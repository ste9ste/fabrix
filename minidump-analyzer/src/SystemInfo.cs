using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Management;
using System.Text;

namespace MinidumpAnalyzer
{
    static class SystemInfo
    {
        public static string Collect()
        {
            var sb = new StringBuilder();
            sb.AppendLine("Computer:      " + Environment.MachineName);
            Wmi(sb, "Sistema:       ", "SELECT Caption, Version, OSArchitecture, LastBootUpTime FROM Win32_OperatingSystem",
                o => o["Caption"] + " " + o["OSArchitecture"] + " (build " + o["Version"] + "), ultimo avvio " + WmiDate(o["LastBootUpTime"]));
            Wmi(sb, "Produttore PC: ", "SELECT Manufacturer, Model FROM Win32_ComputerSystem", o => o["Manufacturer"] + " " + o["Model"]);
            Wmi(sb, "Scheda madre:  ", "SELECT Manufacturer, Product FROM Win32_BaseBoard", o => o["Manufacturer"] + " " + o["Product"]);
            Wmi(sb, "BIOS:          ", "SELECT SMBIOSBIOSVersion, ReleaseDate FROM Win32_BIOS", o => o["SMBIOSBIOSVersion"] + " del " + WmiDate(o["ReleaseDate"], false));
            Wmi(sb, "CPU:           ", "SELECT Name FROM Win32_Processor", o => (o["Name"] + "").Trim());
            Wmi(sb, "Scheda video:  ", "SELECT Name, DriverVersion FROM Win32_VideoController", o => o["Name"] + " (driver " + o["DriverVersion"] + ")");

            sb.AppendLine();
            sb.AppendLine("Moduli RAM installati:");
            int n = 0;
            ulong total = 0;
            try
            {
                using (var s = new ManagementObjectSearcher("SELECT BankLabel, DeviceLocator, Capacity, Speed, ConfiguredClockSpeed, Manufacturer, PartNumber FROM Win32_PhysicalMemory"))
                    foreach (ManagementObject o in s.Get())
                    {
                        ulong cap = Convert.ToUInt64(o["Capacity"] ?? 0UL);
                        total += cap;
                        n++;
                        sb.AppendLine(string.Format("  - {0} {1}: {2} GB, {3} MHz (configurata {4} MHz), {5} {6}",
                            o["BankLabel"], o["DeviceLocator"], cap / (1024 * 1024 * 1024), o["Speed"], o["ConfiguredClockSpeed"],
                            (o["Manufacturer"] + "").Trim(), (o["PartNumber"] + "").Trim()));
                    }
                sb.AppendLine("  Totale: " + total / (1024 * 1024 * 1024) + " GB in " + n + " moduli");
            }
            catch (Exception ex) { sb.AppendLine("  (non disponibile: " + ex.Message + ")"); }

            sb.AppendLine();
            sb.AppendLine("Dischi:");
            try
            {
                using (var s = new ManagementObjectSearcher("SELECT Model, Size, Status FROM Win32_DiskDrive"))
                    foreach (ManagementObject o in s.Get())
                        sb.AppendLine("  - " + (o["Model"] + "").Trim() + ", " + Convert.ToUInt64(o["Size"] ?? 0UL) / 1000000000 + " GB, stato SMART: " + o["Status"]);
            }
            catch (Exception ex) { sb.AppendLine("  (non disponibile: " + ex.Message + ")"); }

            return sb.ToString();
        }

        // Errori hardware registrati da Windows (WHEA-Logger) negli ultimi 30 giorni
        public static string WheaErrors(out int count)
        {
            count = 0;
            var sb = new StringBuilder();
            try
            {
                string q = "*[System[Provider[@Name='Microsoft-Windows-WHEA-Logger'] and TimeCreated[timediff(@SystemTime) <= 2592000000]]]";
                using (var reader = new EventLogReader(new EventLogQuery("System", PathType.LogName, q) { ReverseDirection = true }))
                {
                    EventRecord rec;
                    while ((rec = reader.ReadEvent()) != null)
                    {
                        using (rec)
                        {
                            count++;
                            if (count <= 5)
                            {
                                string msg = "";
                                try { msg = (rec.FormatDescription() ?? "").Replace("\r", " ").Replace("\n", " "); } catch { }
                                if (msg.Length > 300) msg = msg.Substring(0, 300) + "...";
                                sb.AppendLine("  - " + rec.TimeCreated + " (ID " + rec.Id + ", " + rec.LevelDisplayName + "): " + msg);
                            }
                        }
                    }
                }
            }
            catch (Exception ex) { return "  (registro eventi non leggibile: " + ex.Message + ")"; }
            return sb.ToString();
        }

        // Produttore e versione di un driver presente sul disco
        public static string DriverDetails(string name)
        {
            string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            foreach (var dir in new[] { @"System32\drivers", "System32" })
            {
                string p = Path.Combine(win, dir, name);
                if (!File.Exists(p)) continue;
                try
                {
                    var v = FileVersionInfo.GetVersionInfo(p);
                    var parts = new List<string>();
                    if (!string.IsNullOrWhiteSpace(v.CompanyName)) parts.Add(v.CompanyName.Trim());
                    if (!string.IsNullOrWhiteSpace(v.FileDescription)) parts.Add(v.FileDescription.Trim());
                    if (!string.IsNullOrWhiteSpace(v.FileVersion)) parts.Add("v" + v.FileVersion.Trim());
                    parts.Add("data file " + File.GetLastWriteTime(p).ToString("dd/MM/yyyy"));
                    return string.Join(", ", parts);
                }
                catch { return null; }
            }
            return null;
        }

        public static bool IsMicrosoft(string name)
        {
            string d = DriverDetails(name);
            return d != null && d.IndexOf("Microsoft", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        static void Wmi(StringBuilder sb, string label, string query, Func<ManagementBaseObject, string> fmt)
        {
            try
            {
                using (var s = new ManagementObjectSearcher(query))
                    foreach (ManagementObject o in s.Get())
                        sb.AppendLine(label + fmt(o));
            }
            catch (Exception ex) { sb.AppendLine(label + "(non disponibile: " + ex.Message + ")"); }
        }

        static string WmiDate(object v, bool withTime = true)
        {
            try
            {
                var d = ManagementDateTimeConverter.ToDateTime(v + "");
                return withTime ? d.ToString("dd/MM/yyyy HH:mm") : d.ToString("dd/MM/yyyy");
            }
            catch { return v + ""; }
        }
    }
}
