using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;

namespace MinidumpAnalyzer
{
    class DebuggerResult
    {
        public string ModuleName;
        public string ImageName;
        public string FailureBucket;
        public string ProcessName;
        public string SymbolName;
        public string FullOutput;
        public string Error;
    }

    // Analisi approfondita con "!analyze -v" se sono installati i Debugging Tools for Windows (cdb.exe)
    static class Debugger
    {
        public static string FindCdb(string configured)
        {
            var candidates = new List<string>();
            if (!string.IsNullOrWhiteSpace(configured)) candidates.Add(configured);
            foreach (var pf in new[] { Environment.GetEnvironmentVariable("ProgramFiles(x86)"), Environment.GetEnvironmentVariable("ProgramFiles") })
            {
                if (string.IsNullOrEmpty(pf)) continue;
                candidates.Add(Path.Combine(pf, @"Windows Kits\10\Debuggers\x64\cdb.exe"));
                candidates.Add(Path.Combine(pf, @"Windows Kits\11\Debuggers\x64\cdb.exe"));
                candidates.Add(Path.Combine(pf, @"Windows Kits\8.1\Debuggers\x64\cdb.exe"));
            }
            foreach (var dir in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(';'))
            {
                try { if (dir.Trim().Length > 0) candidates.Add(Path.Combine(dir.Trim(), "cdb.exe")); } catch { }
            }
            return candidates.FirstOrDefault(File.Exists);
        }

        public static DebuggerResult Analyze(string cdb, string dumpPath, int timeoutSeconds = 300)
        {
            var r = new DebuggerResult();
            try
            {
                string symCache = Path.Combine(Config.DataDir, "symbols");
                Directory.CreateDirectory(symCache);
                var psi = new ProcessStartInfo(cdb)
                {
                    Arguments = "-z \"" + dumpPath + "\" -y \"srv*" + symCache + "*https://msdl.microsoft.com/download/symbols\" -c \"!analyze -v; q\"",
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true,
                    StandardOutputEncoding = Encoding.UTF8,
                };
                using (var p = Process.Start(psi))
                {
                    var outTask = p.StandardOutput.ReadToEndAsync();
                    var errTask = p.StandardError.ReadToEndAsync();
                    if (!p.WaitForExit(timeoutSeconds * 1000))
                    {
                        try { p.Kill(); } catch { }
                        r.Error = "cdb.exe non ha terminato entro " + timeoutSeconds + " secondi";
                    }
                    r.FullOutput = outTask.Result + errTask.Result;
                }
                foreach (var line in r.FullOutput.Split('\n'))
                {
                    string l = line.Trim();
                    Take(l, "MODULE_NAME:", ref r.ModuleName);
                    Take(l, "IMAGE_NAME:", ref r.ImageName);
                    Take(l, "FAILURE_BUCKET_ID:", ref r.FailureBucket);
                    Take(l, "PROCESS_NAME:", ref r.ProcessName);
                    Take(l, "SYMBOL_NAME:", ref r.SymbolName);
                }
            }
            catch (Exception ex)
            {
                r.Error = ex.Message;
            }
            return r;
        }

        static void Take(string line, string key, ref string field)
        {
            if (field == null && line.StartsWith(key, StringComparison.OrdinalIgnoreCase))
                field = line.Substring(key.Length).Trim();
        }
    }
}
