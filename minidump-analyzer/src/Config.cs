using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace MinidumpAnalyzer
{
    class Config
    {
        public string To = "";
        public string From = "";
        public string SmtpServer = "smtp.gmail.com";
        public int SmtpPort = 587;
        public bool UseSsl = true;
        public string Username = "";
        public string Password = "";
        public bool AttachDumps = true;
        public string MinidumpDir = @"C:\Windows\Minidump";
        public string CdbPath = "";
        public int MaxDumps = 10;

        public static string DataDir
        {
            get
            {
                string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "MinidumpAnalyzer");
                Directory.CreateDirectory(dir);
                return dir;
            }
        }

        public static string FilePath => Path.Combine(DataDir, "config.ini");

        // invio automatico possibile solo con un account SMTP configurato
        public bool SmtpReady => !string.IsNullOrWhiteSpace(To) && !string.IsNullOrWhiteSpace(Username) && !string.IsNullOrWhiteSpace(SmtpServer);

        public bool EmailConfigured => !string.IsNullOrWhiteSpace(To) && !string.IsNullOrWhiteSpace(SmtpServer);

        // true se la configurazione è incorporata nell'exe (creato con --prepara)
        public bool Embedded;
        public bool AutoInstallTask;

        public static Config Load()
        {
            var emb = EmbeddedConfig.Read();
            if (emb != null) return emb;
            if (!File.Exists(FilePath)) return null;
            return Parse(File.ReadAllLines(FilePath), true);
        }

        public static Config Parse(IEnumerable<string> lines, bool protectedPassword)
        {
            var c = new Config();
            foreach (var raw in lines)
            {
                string line = raw.Trim();
                if (line.Length == 0 || line.StartsWith(";") || line.StartsWith("#") || line.StartsWith("[")) continue;
                int eq = line.IndexOf('=');
                if (eq <= 0) continue;
                string k = line.Substring(0, eq).Trim().ToLowerInvariant();
                string v = line.Substring(eq + 1).Trim();
                switch (k)
                {
                    case "to": c.To = v; break;
                    case "from": c.From = v; break;
                    case "smtpserver": c.SmtpServer = v; break;
                    case "smtpport": int.TryParse(v, out c.SmtpPort); break;
                    case "usessl": c.UseSsl = ParseBool(v, true); break;
                    case "username": c.Username = v; break;
                    case "password": c.Password = protectedPassword ? Unprotect(v) : v; break;
                    case "autoinstalltask": c.AutoInstallTask = ParseBool(v, false); break;
                    case "attachdumps": c.AttachDumps = ParseBool(v, true); break;
                    case "minidumpdir": if (v.Length > 0) c.MinidumpDir = v; break;
                    case "cdbpath": c.CdbPath = v; break;
                    case "maxdumps": if (int.TryParse(v, out int m) && m > 0) c.MaxDumps = m; break;
                }
            }
            return c;
        }

        public void Save() => File.WriteAllText(FilePath, Serialize(true), Encoding.UTF8);

        public string Serialize(bool protectPassword)
        {
            var sb = new StringBuilder();
            sb.AppendLine("; Configurazione di MinidumpAnalyzer");
            sb.AppendLine("; La password è cifrata con DPAPI e funziona solo su questo PC.");
            sb.AppendLine("[Email]");
            sb.AppendLine("To=" + To);
            sb.AppendLine("From=" + From);
            sb.AppendLine("SmtpServer=" + SmtpServer);
            sb.AppendLine("SmtpPort=" + SmtpPort);
            sb.AppendLine("UseSsl=" + UseSsl.ToString().ToLowerInvariant());
            sb.AppendLine("Username=" + Username);
            sb.AppendLine("Password=" + (protectPassword ? Protect(Password) : Password));
            sb.AppendLine("AttachDumps=" + AttachDumps.ToString().ToLowerInvariant());
            sb.AppendLine();
            sb.AppendLine("[Analisi]");
            sb.AppendLine("MinidumpDir=" + MinidumpDir);
            sb.AppendLine("; Percorso di cdb.exe (Debugging Tools for Windows). Vuoto = ricerca automatica");
            sb.AppendLine("CdbPath=" + CdbPath);
            sb.AppendLine("MaxDumps=" + MaxDumps);
            sb.AppendLine("AutoInstallTask=" + AutoInstallTask.ToString().ToLowerInvariant());
            return sb.ToString();
        }

        static bool ParseBool(string v, bool def)
        {
            v = v.ToLowerInvariant();
            if (v == "true" || v == "1" || v == "si" || v == "sì" || v == "yes") return true;
            if (v == "false" || v == "0" || v == "no") return false;
            return def;
        }

        // LocalMachine: la password resta leggibile anche dall'attività pianificata (account SYSTEM)
        static readonly byte[] Entropy = Encoding.UTF8.GetBytes("MinidumpAnalyzer-v1");

        static string Protect(string plain)
        {
            if (string.IsNullOrEmpty(plain)) return "";
            var enc = ProtectedData.Protect(Encoding.UTF8.GetBytes(plain), Entropy, DataProtectionScope.LocalMachine);
            return "dpapi:" + Convert.ToBase64String(enc);
        }

        static string Unprotect(string stored)
        {
            if (string.IsNullOrEmpty(stored)) return "";
            if (!stored.StartsWith("dpapi:")) return stored; // scritta a mano in chiaro
            try
            {
                var dec = ProtectedData.Unprotect(Convert.FromBase64String(stored.Substring(6)), Entropy, DataProtectionScope.LocalMachine);
                return Encoding.UTF8.GetString(dec);
            }
            catch { return ""; }
        }
    }

    // Ricorda quali dump sono già stati inviati (usato in modalità automatica)
    static class SentState
    {
        static string FilePath => Path.Combine(Config.DataDir, "inviati.txt");

        static string Key(string dumpPath)
        {
            var fi = new FileInfo(dumpPath);
            return fi.Name + "|" + fi.Length + "|" + fi.LastWriteTimeUtc.Ticks;
        }

        public static HashSet<string> Load()
        {
            if (!File.Exists(FilePath)) return new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            return new HashSet<string>(File.ReadAllLines(FilePath).Where(l => l.Length > 0), StringComparer.OrdinalIgnoreCase);
        }

        public static bool IsSent(HashSet<string> set, string dumpPath) => set.Contains(Key(dumpPath));

        public static void MarkSent(IEnumerable<string> dumpPaths)
        {
            var set = Load();
            foreach (var p in dumpPaths) set.Add(Key(p));
            File.WriteAllLines(FilePath, set);
        }
    }
}
