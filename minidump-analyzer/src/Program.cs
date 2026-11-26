using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Principal;
using System.Text;

namespace MinidumpAnalyzer
{
    static class Program
    {
        const string TaskName = "MinidumpAnalyzer";
        static bool interactive = true;

        // Destinatario predefinito quando non è configurato un server SMTP:
        // il programma apre Outlook con l'email già pronta e il cliente deve solo premere "Invia".
        const string DefaultRecipient = "ste29@me.com";

        static bool pauseAtEnd = true;

        static int Main(string[] args)
        {
            try { Console.OutputEncoding = Encoding.UTF8; } catch { }
            try { Console.Title = "Analisi crash di Windows"; } catch { }
            var a = new HashSet<string>(args.Select(x => x.ToLowerInvariant()));
            interactive = !a.Contains("--auto");
            pauseAtEnd = interactive;
            int rc;
            try
            {
                var cfg = Config.Load();
                bool smtp = cfg != null && cfg.SmtpReady;
                bool plainRun = !a.Contains("--setup") && !a.Contains("--install-task") && !a.Contains("--uninstall-task");

                if (a.Contains("--help") || a.Contains("/?")) { PrintHelp(); rc = 0; }
                else if (a.Contains("--prepara") || a.Contains("--prepare")) rc = Prepare() ? 0 : 1;
                else if (a.Contains("--analizza-in")) { pauseAtEnd = false; rc = AnalyzeInto(args, cfg ?? new Config()); }
                else if (!IsAdmin() && plainRun && !smtp && !a.Contains("--no-email")) rc = ClientFlow(args);
                else if (!IsAdmin()) { pauseAtEnd = false; rc = RunElevated(string.Join(" ", args.Select(Quote)), false); }
                else if (a.Contains("--setup")) { Setup(cfg ?? new Config(), true); rc = 0; }
                else if (a.Contains("--install-task")) rc = InstallTask() ? 0 : 1;
                else if (a.Contains("--uninstall-task")) rc = Schtasks("/Delete /TN \"" + TaskName + "\" /F") == 0 ? 0 : 1;
                else rc = Run(args, a, cfg);
            }
            catch (Exception ex)
            {
                Log("ERRORE: " + ex);
                rc = 1;
            }
            if (pauseAtEnd)
            {
                Console.WriteLine();
                Console.Write("Premi INVIO per chiudere...");
                Console.ReadLine();
            }
            return rc;
        }

        static void PrintHelp()
        {
            Console.WriteLine("MinidumpAnalyzer - analizza i crash (BSOD) e invia il report via email\n");
            Console.WriteLine("  (nessun parametro)   analizza i minidump e prepara l'email in Outlook per " + DefaultRecipient);
            Console.WriteLine("                       (oppure la invia da solo se è configurato un server SMTP)");
            Console.WriteLine("  --prepara            crea un exe con invio SMTP automatico da inviare a un'altra persona");
            Console.WriteLine("  --setup              configura l'invio SMTP su questo PC");
            Console.WriteLine("  --no-email           solo analisi, senza invio");
            Console.WriteLine("  --file <percorso>    analizza un singolo file .dmp");
            Console.WriteLine("  --auto               modalità silenziosa: invia solo i crash nuovi (richiede SMTP)");
            Console.WriteLine("  --install-task       analisi automatica a ogni avvio di Windows (richiede SMTP)");
            Console.WriteLine("  --uninstall-task     rimuove l'analisi automatica");
        }

        static bool IsAdmin()
        {
            try { return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator); }
            catch { return false; }
        }

        static string Quote(string s) => s.Contains(" ") || s.Length == 0 ? "\"" + s + "\"" : s;

        static int RunElevated(string args, bool wait = true)
        {
            try
            {
                var psi = new ProcessStartInfo(EmbeddedConfig.ExePath, args) { UseShellExecute = true, Verb = "runas" };
                using (var p = Process.Start(psi))
                {
                    if (!wait) return 0;
                    p.WaitForExit();
                    return p.ExitCode;
                }
            }
            catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
            {
                Console.WriteLine("Hai annullato la richiesta di amministratore: senza i permessi non è possibile leggere i crash.");
                pauseAtEnd = true;
                return 1223;
            }
        }

        // Modalità senza SMTP, avviata senza permessi: l'analisi gira in un processo amministratore,
        // mentre l'email viene aperta da questo processo (Outlook rifiuta i comandi da processi elevati).
        static int ClientFlow(string[] args)
        {
            Console.WriteLine("Analisi dei crash di Windows");
            Console.WriteLine("Conferma con \"Sì\" la richiesta di amministratore che sta per comparire...");
            string dir = NewOutboxDir();
            var extra = string.Join(" ", args.Select(Quote));
            int rc = RunElevated("--analizza-in " + Quote(dir) + (extra.Length > 0 ? " " + extra : ""));
            if (rc != 0)
            {
                if (rc != 1223) Console.WriteLine("Analisi non riuscita (codice " + rc + "). Dettagli in " + Path.Combine(Config.DataDir, "log.txt"));
                return 1;
            }
            return ComposeFromDir(dir);
        }

        static string NewOutboxDir() => Path.Combine(Config.DataDir, "invio", DateTime.Now.ToString("yyyyMMdd_HHmmss"));

        static int ComposeFromDir(string dir)
        {
            string subject = File.ReadAllText(Path.Combine(dir, "oggetto.txt"), Encoding.UTF8).Trim();
            string body = File.ReadAllText(Path.Combine(dir, "corpo.txt"), Encoding.UTF8);
            string zip = Directory.GetFiles(dir, "*.zip").FirstOrDefault();
            var cfg = Config.Load();
            string to = cfg != null && !string.IsNullOrWhiteSpace(cfg.To) ? cfg.To : DefaultRecipient;

            Console.WriteLine();
            Console.WriteLine("Apertura dell'email in corso...");
            string via = MailClient.Compose(to, subject, body, zip);
            Console.WriteLine();
            if (via != null)
            {
                Console.WriteLine("========================================================");
                Console.WriteLine("  L'email per " + to + " è pronta con il report allegato.");
                Console.WriteLine("  Premi INVIA nella finestra dell'email. Grazie!");
                Console.WriteLine("========================================================");
            }
            else
            {
                Console.WriteLine("========================================================");
                Console.WriteLine("  Non è stato possibile allegare il file in automatico.");
                Console.WriteLine("  Si è aperta un'email per " + to + " e la cartella con il file:");
                Console.WriteLine("  " + zip);
                Console.WriteLine("  Trascina il file nell'email e premi INVIA.");
                Console.WriteLine("========================================================");
            }
            return 0;
        }

        // Eseguito dal processo amministratore: analizza e lascia report + zip nella cartella indicata
        static int AnalyzeInto(string[] rawArgs, Config cfg)
        {
            int i = Array.FindIndex(rawArgs, x => x.Equals("--analizza-in", StringComparison.OrdinalIgnoreCase));
            string dir = rawArgs[i + 1];
            var res = Analyze(rawArgs, cfg, false);
            WriteOutbox(dir, res);
            return 0;
        }

        static void WriteOutbox(string dir, AnalysisResult res)
        {
            Directory.CreateDirectory(dir);
            string zip = Path.Combine(dir, "ReportCrash_" + Environment.MachineName + "_" + DateTime.Now.ToString("yyyyMMdd_HHmm") + ".zip");
            Mailer.CreateZip(zip, res.ReportPath, res.DumpsToAttach);
            File.WriteAllText(Path.Combine(dir, "oggetto.txt"), res.Subject, Encoding.UTF8);
            File.WriteAllText(Path.Combine(dir, "corpo.txt"),
                "Report generato automaticamente da MinidumpAnalyzer. In allegato il report e i file dei crash.\r\n\r\n" + res.Report.Text, Encoding.UTF8);
        }

        class AnalysisResult
        {
            public ReportResult Report;
            public string ReportPath;
            public string Subject;
            public List<string> Files;
            public List<string> DumpsToAttach;
        }

        static AnalysisResult Analyze(string[] rawArgs, Config cfg, bool onlyNew)
        {
            // Elenco dei dump
            var files = new List<string>();
            int fileIdx = Array.FindIndex(rawArgs, x => x.Equals("--file", StringComparison.OrdinalIgnoreCase));
            if (fileIdx >= 0 && fileIdx + 1 < rawArgs.Length) files.Add(rawArgs[fileIdx + 1]);
            else
            {
                if (Directory.Exists(cfg.MinidumpDir))
                    files.AddRange(Directory.GetFiles(cfg.MinidumpDir, "*.dmp").OrderByDescending(File.GetLastWriteTime));
                else
                    Log("Cartella " + cfg.MinidumpDir + " non trovata (nessun minidump salvato finora).");
                string full = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "MEMORY.DMP");
                if (File.Exists(full) && (files.Count == 0 || File.GetLastWriteTime(full) > File.GetLastWriteTime(files[0]).AddMinutes(5)))
                    files.Insert(0, full);
            }

            if (onlyNew)
            {
                var sent = SentState.Load();
                files = files.Where(f => !SentState.IsSent(sent, f)).ToList();
                if (files.Count == 0) return null; // nessun crash nuovo: nessuna email
            }
            files = files.Take(cfg.MaxDumps).ToList();

            Log("Trovati " + files.Count + " dump da analizzare.");
            string cdb = Debugger.FindCdb(cfg.CdbPath);
            if (cdb != null) Log("WinDbg trovato: analisi approfondita con " + cdb + " (può richiedere qualche minuto).");

            var dumps = new List<DumpInfo>();
            var errors = new List<string>();
            foreach (var f in files)
            {
                try
                {
                    Log("  analisi di " + Path.GetFileName(f) + "...");
                    var d = DumpParser.Parse(f);
                    if (cdb != null) d.Debugger = Debugger.Analyze(cdb, f);
                    dumps.Add(d);
                }
                catch (UnauthorizedAccessException)
                {
                    errors.Add(Path.GetFileName(f) + ": accesso negato (avviare come amministratore)");
                }
                catch (Exception ex)
                {
                    errors.Add(Path.GetFileName(f) + ": " + ex.Message);
                }
            }
            dumps = dumps.OrderByDescending(d => d.CrashTime).ToList();

            Log("Raccolta informazioni di sistema...");
            string sysInfo = SystemInfo.Collect();
            string whea;
            int wheaCount = 0;
            try { whea = SystemInfo.WheaErrors(out wheaCount); }
            catch (Exception ex) { whea = "  (registro eventi non leggibile: " + ex.Message + ")"; }
            var report = Report.Build(dumps, errors, sysInfo, whea, wheaCount, cdb != null);

            // Salvataggio del report
            string reportDir = Path.Combine(Config.DataDir, "report");
            Directory.CreateDirectory(reportDir);
            string reportPath = Path.Combine(reportDir, "report_" + Environment.MachineName + "_" + DateTime.Now.ToString("yyyyMMdd_HHmmss") + ".txt");
            File.WriteAllText(reportPath, report.Text, Encoding.UTF8);
            foreach (var d in dumps.Where(x => x.Debugger?.FullOutput != null))
                File.WriteAllText(Path.Combine(reportDir, Path.GetFileNameWithoutExtension(d.FileName) + "_windbg.txt"), d.Debugger.FullOutput, Encoding.UTF8);

            return new AnalysisResult
            {
                Report = report,
                ReportPath = reportPath,
                Subject = "[BSOD] " + Environment.MachineName + ": " + dumps.Count + " crash - " + report.Summary,
                Files = files,
                DumpsToAttach = dumps.Where(d => !d.FilePath.EndsWith("MEMORY.DMP", StringComparison.OrdinalIgnoreCase)).Select(d => d.FilePath).Take(5).ToList(),
            };
        }

        static int Run(string[] rawArgs, HashSet<string> a, Config cfg)
        {
            bool auto = a.Contains("--auto");
            bool noEmail = a.Contains("--no-email");
            bool smtp = cfg != null && cfg.SmtpReady;
            if (auto && !smtp) { Log("Modalità automatica: serve un server SMTP configurato (--setup)."); return 1; }

            var res = Analyze(rawArgs, cfg ?? new Config(), auto);
            if (res == null) return 0;

            if (interactive)
            {
                Console.WriteLine();
                Console.WriteLine(res.Report.Text);
                Console.WriteLine("Report salvato in: " + res.ReportPath);
            }
            if (noEmail) return 0;

            if (!smtp)
            {
                // già amministratori (es. "Esegui come amministratore"): si prova comunque ad aprire l'email
                string dir = NewOutboxDir();
                WriteOutbox(dir, res);
                return ComposeFromDir(dir);
            }

            Log("Invio email a " + cfg.To + "...");
            try
            {
                Mailer.Send(cfg, res.Subject, res.Report.Text, res.ReportPath, res.DumpsToAttach, auto ? 5 : 1);
                SentState.MarkSent(res.Files);
                Log("Email inviata.");
            }
            catch (Exception ex)
            {
                Log("Invio email non riuscito: " + Mailer.Describe(ex));
                return 1;
            }

            if (cfg.Embedded)
            {
                if (cfg.AutoInstallTask && !TaskExists()) InstallTask();
                if (interactive) Console.WriteLine("\nFatto! Il report è stato inviato. Puoi chiudere questa finestra.");
            }
            else if (interactive && !TaskExists())
            {
                Console.WriteLine();
                if (Ask("Vuoi che il programma controlli automaticamente a ogni avvio di Windows e ti mandi un'email quando c'è un nuovo crash? (s/n)", "s"))
                    InstallTask();
            }
            return 0;
        }

        static bool Prepare()
        {
            Console.WriteLine("=== Preparazione del programma da inviare ===");
            Console.WriteLine("Inserisci l'account email che invierà i report e l'indirizzo a cui riceverli.");
            Console.WriteLine("Consiglio: usa un account Gmail creato apposta, perché le credenziali saranno dentro l'exe.");
            var cfg = new Config();
            Setup(cfg, false);
            cfg.AutoInstallTask = Ask("Sul PC di destinazione, inviare automaticamente un report a ogni nuovo crash (controllo all'avvio di Windows)? (s/n)", "s");
            string dir = Path.GetDirectoryName(EmbeddedConfig.ExePath);
            string output = Path.Combine(dir, "AnalizzaCrash.exe");
            output = Prompt("File da creare", output);
            EmbeddedConfig.Write(cfg, output);
            Console.WriteLine();
            Console.WriteLine("Creato: " + output);
            Console.WriteLine("Invia questo file alla persona con il problema: basta un doppio clic (e \"Sì\" alla richiesta di");
            Console.WriteLine("amministratore). Analizza i crash e ti manda il report a " + cfg.To + " senza fare domande.");
            Console.WriteLine("Suggerimento: comprimilo in .zip prima di inviarlo, Gmail e Outlook bloccano gli allegati .exe.");
            return true;
        }

        static void Setup(Config cfg, bool save)
        {
            Console.WriteLine();
            Console.WriteLine("=== Configurazione email ===");
            Console.WriteLine("Provider: 1) Gmail   2) Outlook/Hotmail   3) Altro (SMTP manuale)");
            string p = Prompt("Scelta", "1");
            if (p == "1") { cfg.SmtpServer = "smtp.gmail.com"; cfg.SmtpPort = 587; cfg.UseSsl = true; }
            else if (p == "2") { cfg.SmtpServer = "smtp-mail.outlook.com"; cfg.SmtpPort = 587; cfg.UseSsl = true; }
            else
            {
                cfg.SmtpServer = Prompt("Server SMTP", cfg.SmtpServer);
                int.TryParse(Prompt("Porta (587 consigliata)", cfg.SmtpPort.ToString()), out cfg.SmtpPort);
                cfg.UseSsl = Ask("Usare SSL/STARTTLS? (s/n)", cfg.UseSsl ? "s" : "n");
            }
            cfg.Username = Prompt("Indirizzo email del mittente (account SMTP)", cfg.Username);
            cfg.From = cfg.Username;
            if (p == "1")
                Console.WriteLine("  Per Gmail serve una \"password per le app\": https://myaccount.google.com/apppasswords\n  (richiede la verifica in due passaggi attiva).");
            string pwd = ReadPassword("Password" + (string.IsNullOrEmpty(cfg.Password) ? "" : " (INVIO = lascia invariata)") + ": ");
            if (pwd.Length > 0) cfg.Password = pwd.Replace(" ", p == "1" ? "" : " ");
            cfg.To = Prompt("Indirizzo a cui inviare i risultati", string.IsNullOrEmpty(cfg.To) ? cfg.Username : cfg.To);
            cfg.AttachDumps = Ask("Allegare anche i file .dmp (compressi)? (s/n)", cfg.AttachDumps ? "s" : "n");
            if (save)
            {
                cfg.Save();
                Console.WriteLine("Configurazione salvata in " + Config.FilePath);
            }

            if (Ask("Inviare un'email di prova adesso? (s/n)", "s"))
            {
                try
                {
                    Mailer.Send(cfg, "[BSOD] Test Minidump Analyzer da " + Environment.MachineName,
                        "Se leggi questa email la configurazione funziona.", null, null);
                    Console.WriteLine("Email di prova inviata.");
                }
                catch (Exception ex)
                {
                    Console.WriteLine("Invio non riuscito: " + Mailer.Describe(ex));
                    if (Ask("Ripetere la configurazione? (s/n)", "s")) Setup(cfg, save);
                }
            }
            Console.WriteLine();
        }

        static bool InstallTask()
        {
            string exe = EmbeddedConfig.ExePath;
            // Copia l'exe in ProgramData, così l'attività funziona anche se il file originale viene spostato
            string target = Path.Combine(Config.DataDir, "MinidumpAnalyzer.exe");
            try { if (!string.Equals(exe, target, StringComparison.OrdinalIgnoreCase)) File.Copy(exe, target, true); exe = target; }
            catch (Exception ex) { Log("Copia in ProgramData non riuscita (" + ex.Message + "), uso il percorso attuale."); }

            int rc = Schtasks("/Create /TN \"" + TaskName + "\" /TR \"\\\"" + exe + "\\\" --auto\" /SC ONSTART /DELAY 0002:00 /RU SYSTEM /RL HIGHEST /F");
            if (rc == 0) Log("Attività pianificata creata: a ogni avvio verranno cercati nuovi crash e inviati via email.");
            else Log("Creazione attività non riuscita (codice " + rc + ").");
            return rc == 0;
        }

        static bool TaskExists() => Schtasks("/Query /TN \"" + TaskName + "\"", quiet: true) == 0;

        static int Schtasks(string args, bool quiet = false)
        {
            var psi = new ProcessStartInfo("schtasks.exe", args) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = quiet, RedirectStandardError = quiet };
            using (var p = Process.Start(psi))
            {
                if (quiet) { p.StandardOutput.ReadToEnd(); p.StandardError.ReadToEnd(); }
                p.WaitForExit();
                return p.ExitCode;
            }
        }

        static void Log(string msg)
        {
            string line = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  " + msg;
            if (interactive) Console.WriteLine(msg);
            try { File.AppendAllText(Path.Combine(Config.DataDir, "log.txt"), line + Environment.NewLine); } catch { }
        }

        static string Prompt(string label, string def)
        {
            Console.Write(label + (string.IsNullOrEmpty(def) ? "" : " [" + def + "]") + ": ");
            string v = (Console.ReadLine() ?? "").Trim();
            return v.Length == 0 ? def : v;
        }

        static bool Ask(string question, string def)
        {
            string v = Prompt(question, def).ToLowerInvariant();
            return v.StartsWith("s") || v.StartsWith("y");
        }

        static string ReadPassword(string label)
        {
            Console.Write(label);
            if (Console.IsInputRedirected) return (Console.ReadLine() ?? "").Trim();
            var sb = new StringBuilder();
            while (true)
            {
                var k = Console.ReadKey(true);
                if (k.Key == ConsoleKey.Enter) break;
                if (k.Key == ConsoleKey.Backspace) { if (sb.Length > 0) { sb.Length--; Console.Write("\b \b"); } }
                else if (!char.IsControl(k.KeyChar)) { sb.Append(k.KeyChar); Console.Write("*"); }
            }
            Console.WriteLine();
            return sb.ToString();
        }
    }
}
