using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace MinidumpAnalyzer
{
    class ReportResult
    {
        public string Text;
        public string Summary;   // una riga per l'oggetto dell'email
    }

    static class Report
    {
        static readonly HashSet<string> CoreModules = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "ntoskrnl.exe", "ntkrnlmp.exe", "ntkrnlpa.exe", "ntkrpamp.exe", "ntkrla57.exe", "hal.dll", "kdcom.dll", "pshed.dll", "nt",
        };

        public class Suspect
        {
            public string Module;
            public bool ThirdParty;
            public string Source;
        }

        public static Suspect FindSuspect(DumpInfo d)
        {
            var dbg = d.Debugger;
            if (dbg != null && !string.IsNullOrEmpty(dbg.ImageName) && !CoreModules.Contains(dbg.ImageName))
                return new Suspect { Module = dbg.ImageName, ThirdParty = !SystemInfo.IsMicrosoft(dbg.ImageName), Source = "!analyze (WinDbg)" };

            var candidates = new List<KeyValuePair<string, string>>();
            if (d.ExceptionModule != null) candidates.Add(new KeyValuePair<string, string>(d.ExceptionModule, "indirizzo dell'eccezione"));
            if (d.IpModule != null) candidates.Add(new KeyValuePair<string, string>(d.IpModule, "istruzione in esecuzione"));
            foreach (var m in d.ParameterModules) candidates.Add(new KeyValuePair<string, string>(m, "parametri del bugcheck"));
            foreach (var m in d.StackModules) candidates.Add(new KeyValuePair<string, string>(m.Key, "stack del thread"));

            var nonCore = candidates.Where(c => !CoreModules.Contains(c.Key)).ToList();
            var third = nonCore.FirstOrDefault(c => !SystemInfo.IsMicrosoft(c.Key));
            if (third.Key != null) return new Suspect { Module = third.Key, ThirdParty = true, Source = third.Value };
            if (nonCore.Count > 0) return new Suspect { Module = nonCore[0].Key, ThirdParty = false, Source = nonCore[0].Value };
            if (dbg != null && !string.IsNullOrEmpty(dbg.ImageName))
                return new Suspect { Module = dbg.ImageName, ThirdParty = false, Source = "!analyze (WinDbg)" };
            return null;
        }

        public static ReportResult Build(List<DumpInfo> dumps, List<string> errors, string sysInfo, string whea, int wheaCount, bool deepAnalysis)
        {
            var sb = new StringBuilder();
            var line = new string('=', 70);
            sb.AppendLine(line);
            sb.AppendLine(" REPORT CRASH (BSOD) - " + Environment.MachineName + " - " + DateTime.Now.ToString("dd/MM/yyyy HH:mm"));
            sb.AppendLine(line);
            sb.AppendLine();

            var suspects = dumps.ToDictionary(d => d, FindSuspect);
            string verdict = Verdict(dumps, suspects, wheaCount, out string summary, out Cause cause);

            sb.AppendLine("DIAGNOSI");
            sb.AppendLine(new string('-', 70));
            sb.AppendLine(verdict);
            sb.AppendLine();
            sb.AppendLine("COSA FARE");
            sb.AppendLine(new string('-', 70));
            sb.AppendLine(Advice(cause, suspects.Values.Where(s => s != null && s.ThirdParty).Select(s => s.Module).Distinct().ToList()));
            sb.AppendLine();

            if (dumps.Count > 0)
            {
                sb.AppendLine("RIEPILOGO CRASH (" + dumps.Count + ")");
                sb.AppendLine(new string('-', 70));
                foreach (var g in dumps.GroupBy(d => d.BugCheckCode).OrderByDescending(g => g.Count()))
                    sb.AppendLine(string.Format("  {0,3}x  {1}  {2}", g.Count(), BugCheckDb.Hex(g.Key), BugCheckDb.Get(g.Key).Name));
                sb.AppendLine();
            }

            sb.AppendLine("DETTAGLIO DI OGNI CRASH (dal più recente)");
            sb.AppendLine(new string('-', 70));
            foreach (var d in dumps)
            {
                var desc = BugCheckDb.Get(d.BugCheckCode);
                sb.AppendLine();
                sb.AppendLine("[" + d.CrashTime.ToString("dd/MM/yyyy HH:mm:ss") + "]  " + d.FileName + "  (" + d.FileSize / 1024 + " KB)");
                sb.AppendLine("  Codice:     " + desc.Name + " (" + BugCheckDb.Hex(d.BugCheckCode) + ")");
                sb.AppendLine("  Parametri:  " + string.Join("  ", d.Parameters.Select(p => "0x" + p.ToString("X"))));
                sb.AppendLine("  Significato: " + desc.Meaning);
                string sub = BugCheckDb.Subtype(d.BugCheckCode, d.Parameters[0]);
                if (sub != null) sb.AppendLine("  Sottotipo 0x" + d.Parameters[0].ToString("X") + ": " + sub);
                if (d.WindowsBuild > 0) sb.AppendLine("  Build Windows: " + d.WindowsBuild + (d.Processors > 0 ? ", " + d.Processors + " processori logici" : ""));

                var s = suspects[d];
                if (s != null)
                {
                    string det = SystemInfo.DriverDetails(s.Module);
                    sb.AppendLine("  Modulo sospetto: " + s.Module + (s.ThirdParty ? "  [driver di terze parti]" : "  [componente Microsoft]") + "  (fonte: " + s.Source + ")");
                    if (det != null) sb.AppendLine("     -> " + det);
                }
                else if (d.Drivers.Count > 0)
                {
                    sb.AppendLine("  Modulo sospetto: nessun driver specifico (crash dentro il kernel di Windows: tipico di RAM/hardware)");
                }
                if (d.StackModules.Count > 0)
                    sb.AppendLine("  Moduli sullo stack: " + string.Join(", ", d.StackModules.Take(12).Select(m => m.Key + (m.Value > 1 ? " x" + m.Value : ""))));
                if (d.Debugger != null)
                {
                    if (d.Debugger.Error != null) sb.AppendLine("  WinDbg: " + d.Debugger.Error);
                    if (d.Debugger.FailureBucket != null) sb.AppendLine("  WinDbg FAILURE_BUCKET_ID: " + d.Debugger.FailureBucket);
                    if (d.Debugger.ModuleName != null) sb.AppendLine("  WinDbg MODULE_NAME: " + d.Debugger.ModuleName + "   IMAGE_NAME: " + d.Debugger.ImageName);
                    if (d.Debugger.SymbolName != null) sb.AppendLine("  WinDbg SYMBOL_NAME: " + d.Debugger.SymbolName);
                    if (d.Debugger.ProcessName != null) sb.AppendLine("  Processo attivo: " + d.Debugger.ProcessName);
                }
                if (d.ParseWarning != null) sb.AppendLine("  Nota: " + d.ParseWarning);
            }
            if (dumps.Count == 0) sb.AppendLine("  Nessun minidump trovato.");
            foreach (var e in errors) sb.AppendLine("  ERRORE: " + e);
            sb.AppendLine();

            sb.AppendLine("ERRORI HARDWARE (WHEA) NEGLI ULTIMI 30 GIORNI: " + wheaCount);
            sb.AppendLine(new string('-', 70));
            sb.AppendLine(string.IsNullOrWhiteSpace(whea) ? "  Nessuno." : whea);
            sb.AppendLine();

            sb.AppendLine("INFORMAZIONI SUL SISTEMA");
            sb.AppendLine(new string('-', 70));
            sb.AppendLine(sysInfo);

            if (!deepAnalysis)
            {
                sb.AppendLine("NOTA: analisi eseguita senza WinDbg. Per un'analisi più precisa installare i");
                sb.AppendLine("\"Debugging Tools for Windows\" (Windows SDK): il programma userà cdb.exe in automatico.");
            }
            sb.AppendLine("Generato da MinidumpAnalyzer 1.0");

            return new ReportResult { Text = sb.ToString(), Summary = summary };
        }

        static string Verdict(List<DumpInfo> dumps, Dictionary<DumpInfo, Suspect> suspects, int whea, out string summary, out Cause cause)
        {
            cause = Cause.Unknown;
            if (dumps.Count == 0)
            {
                summary = "nessun minidump trovato";
                return "Nessun minidump trovato. Verificare che Windows salvi i minidump:\n" +
                       "Pannello di controllo > Sistema > Impostazioni di sistema avanzate > Avvio e ripristino >\n" +
                       "\"Scrivi informazioni di debug\" = \"Immagine memoria ridotta (256 KB)\".";
            }

            int n = dumps.Count;
            var codes = dumps.Select(d => d.BugCheckCode).Distinct().ToList();
            int memoryLike = dumps.Count(d => BugCheckDb.Get(d.BugCheckCode).Likely == Cause.Memory);
            int hardwareLike = dumps.Count(d => BugCheckDb.Get(d.BugCheckCode).Likely == Cause.Hardware);
            int storageLike = dumps.Count(d => BugCheckDb.Get(d.BugCheckCode).Likely == Cause.Storage);
            var topDriver = suspects.Values.Where(s => s != null && s.ThirdParty)
                .GroupBy(s => s.Module, StringComparer.OrdinalIgnoreCase)
                .OrderByDescending(g => g.Count()).FirstOrDefault();
            int topCount = topDriver?.Count() ?? 0;
            string mostCommon = BugCheckDb.Get(dumps.GroupBy(d => d.BugCheckCode).OrderByDescending(g => g.Count()).First().Key).Name;

            var sb = new StringBuilder();
            sb.AppendLine("Analizzati " + n + " crash, " + codes.Count + " codici di errore diversi. Il più frequente: " + mostCommon + ".");

            if (topDriver != null && (topCount >= 2 || n == 1) && topCount * 2 >= n)
            {
                cause = Cause.Driver;
                string det = SystemInfo.DriverDetails(topDriver.Key);
                sb.AppendLine("CAUSA PIÙ PROBABILE: il driver " + topDriver.Key + " (coinvolto in " + topCount + " crash su " + n + ").");
                if (det != null) sb.AppendLine("  " + det);
                if (memoryLike * 2 >= n)
                    sb.AppendLine("Dato che si tratta di errori di memoria, se aggiornare/rimuovere il driver non basta va testata anche la RAM.");
                summary = "probabile driver " + topDriver.Key;
            }
            else if (hardwareLike > 0 || whea > 0)
            {
                cause = Cause.Hardware;
                sb.AppendLine("CAUSA PIÙ PROBABILE: problema HARDWARE" + (whea > 0 ? " (Windows ha registrato " + whea + " errori hardware WHEA)" : "") + ".");
                sb.AppendLine("Possibili colpevoli: overclock/XMP instabile, RAM, CPU, temperature, alimentatore, BIOS non aggiornato.");
                summary = "probabile problema hardware";
            }
            else if (memoryLike * 2 >= n || (codes.Count >= 3 && topCount < 2))
            {
                cause = Cause.Memory;
                sb.AppendLine("CAUSA PIÙ PROBABILE: RAM difettosa o instabile.");
                if (codes.Count >= 3)
                    sb.AppendLine("Molti codici di errore diversi senza un driver ricorrente sono il segnale tipico di un problema di memoria fisica.");
                else
                    sb.AppendLine("Gli errori (" + mostCommon + ") indicano corruzione della memoria e nessun driver di terze parti risulta ricorrente.");
                sb.AppendLine("Meno probabile ma possibile: un driver che corrompe la memoria, oppure il disco/file di paging.");
                summary = "probabile RAM (" + mostCommon + ")";
            }
            else if (storageLike * 2 >= n)
            {
                cause = Cause.Storage;
                sb.AppendLine("CAUSA PIÙ PROBABILE: disco/SSD o driver del controller di archiviazione.");
                summary = "probabile disco/SSD";
            }
            else if (topDriver != null)
            {
                cause = Cause.Driver;
                sb.AppendLine("CAUSA POSSIBILE: il driver " + topDriver.Key + " (coinvolto in " + topCount + " crash su " + n + "). Non è un risultato certo.");
                summary = "possibile driver " + topDriver.Key;
            }
            else
            {
                cause = BugCheckDb.Get(dumps[0].BugCheckCode).Likely;
                sb.AppendLine("Nessun driver di terze parti identificato con certezza. Vedere il significato dei codici qui sotto.");
                summary = mostCommon;
            }
            return sb.ToString().TrimEnd();
        }

        static string Advice(Cause cause, List<string> drivers)
        {
            var steps = new List<string>();
            switch (cause)
            {
                case Cause.Driver:
                    steps.Add("Aggiornare (o disinstallare e reinstallare) il driver indicato dal sito del produttore: " + string.Join(", ", drivers) + ".");
                    steps.Add("Se è legato a un programma (antivirus, VPN, RGB, anti-cheat, overclock), disinstallare quel programma per qualche giorno.");
                    steps.Add("Aggiornare driver video e chipset dal sito del produttore e Windows Update.");
                    steps.Add("Se i crash continuano, testare la RAM (vedi sotto).");
                    break;
                case Cause.Hardware:
                    steps.Add("Nel BIOS disattivare overclock, XMP/EXPO e undervolt (tornare ai valori predefiniti).");
                    steps.Add("Aggiornare il BIOS della scheda madre.");
                    steps.Add("Controllare le temperature di CPU/GPU (es. HWiNFO) e la pulizia delle ventole.");
                    steps.Add("Testare la RAM con MemTest86 e, se possibile, provare con un altro alimentatore.");
                    break;
                case Cause.Storage:
                    steps.Add("Controllare lo stato del disco (CrystalDiskInfo) e aggiornare il firmware dell'SSD.");
                    steps.Add("Eseguire da prompt amministratore: chkdsk C: /scan");
                    steps.Add("Ricollegare/sostituire il cavo SATA; aggiornare i driver del controller (chipset/RST).");
                    break;
                default:
                    steps.Add("Testare la RAM: Windows Memory Diagnostic (premere Win+R, scrivere mdsched.exe) oppure, meglio,");
                    steps.Add("   MemTest86 da chiavetta USB per almeno 4 passaggi. Un solo errore = RAM da sostituire.");
                    steps.Add("Nel BIOS disattivare XMP/EXPO e overclock: se i crash spariscono la RAM era instabile a quella frequenza.");
                    steps.Add("Con più banchi, provarli uno alla volta per trovare quello difettoso. Non mescolare modelli diversi.");
                    steps.Add("Aggiornare il BIOS della scheda madre.");
                    break;
            }
            steps.Add("Riparare i file di sistema da prompt amministratore: DISM /Online /Cleanup-Image /RestoreHealth  e poi  sfc /scannow");
            var sb = new StringBuilder();
            int num = 0;
            foreach (var s in steps)
                sb.AppendLine(s.StartsWith("   ") ? "  " + s : (++num) + ". " + s);
            return sb.ToString().TrimEnd();
        }
    }
}
