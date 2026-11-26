using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.IO.Compression;
using System.Net;
using System.Net.Mail;
using System.Text;
using System.Threading;

namespace MinidumpAnalyzer
{
    static class Mailer
    {
        const long MaxAttachmentBytes = 15L * 1024 * 1024;

        public static void Send(Config cfg, string subject, string body, string reportPath, IEnumerable<string> dumpFiles, int retries = 1)
        {
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            string zipPath = null;
            try
            {
                if (cfg.AttachDumps && dumpFiles != null) zipPath = ZipDumps(dumpFiles);

                for (int attempt = 1; ; attempt++)
                {
                    try
                    {
                        using (var msg = new MailMessage())
                        using (var smtp = new SmtpClient(cfg.SmtpServer, cfg.SmtpPort))
                        {
                            msg.From = new MailAddress(string.IsNullOrWhiteSpace(cfg.From) ? cfg.Username : cfg.From, "Minidump Analyzer");
                            foreach (var to in cfg.To.Split(new[] { ';', ',' }, StringSplitOptions.RemoveEmptyEntries))
                                msg.To.Add(to.Trim());
                            msg.Subject = subject;
                            msg.Body = body;
                            msg.BodyEncoding = Encoding.UTF8;
                            msg.SubjectEncoding = Encoding.UTF8;
                            if (reportPath != null) msg.Attachments.Add(new Attachment(reportPath));
                            if (zipPath != null) msg.Attachments.Add(new Attachment(zipPath));

                            smtp.EnableSsl = cfg.UseSsl;
                            smtp.Timeout = 100000;
                            smtp.DeliveryMethod = SmtpDeliveryMethod.Network;
                            if (!string.IsNullOrEmpty(cfg.Username))
                            {
                                smtp.UseDefaultCredentials = false;
                                smtp.Credentials = new NetworkCredential(cfg.Username, cfg.Password);
                            }
                            smtp.Send(msg);
                        }
                        return;
                    }
                    catch (Exception) when (attempt < retries)
                    {
                        Thread.Sleep(TimeSpan.FromMinutes(1)); // es. rete non ancora pronta dopo il riavvio
                    }
                }
            }
            finally
            {
                if (zipPath != null) try { File.Delete(zipPath); } catch { }
            }
        }

        static string ZipDumps(IEnumerable<string> files)
        {
            string zip = Path.Combine(Path.GetTempPath(), "minidump_" + Environment.MachineName + "_" + DateTime.Now.ToString("yyyyMMdd_HHmmss") + ".zip");
            long total = 0;
            int added = 0;
            using (var archive = ZipFile.Open(zip, ZipArchiveMode.Create))
            {
                foreach (var f in files)
                {
                    var fi = new FileInfo(f);
                    if (!fi.Exists || total + fi.Length > MaxAttachmentBytes * 3) continue; // i dump si comprimono molto
                    archive.CreateEntryFromFile(f, fi.Name, CompressionLevel.Optimal);
                    total += fi.Length;
                    added++;
                }
            }
            if (added == 0 || new FileInfo(zip).Length > MaxAttachmentBytes)
            {
                File.Delete(zip);
                return null;
            }
            return zip;
        }

        // Zip con report e minidump, da allegare manualmente/tramite Outlook
        public static void CreateZip(string zipPath, string reportPath, IEnumerable<string> dumps)
        {
            if (File.Exists(zipPath)) File.Delete(zipPath);
            long total = 0;
            using (var archive = ZipFile.Open(zipPath, ZipArchiveMode.Create))
            {
                if (reportPath != null) archive.CreateEntryFromFile(reportPath, Path.GetFileName(reportPath), CompressionLevel.Optimal);
                foreach (var f in dumps ?? Enumerable.Empty<string>())
                {
                    var fi = new FileInfo(f);
                    if (!fi.Exists || total + fi.Length > MaxAttachmentBytes * 3) continue;
                    archive.CreateEntryFromFile(f, "minidump/" + fi.Name, CompressionLevel.Optimal);
                    total += fi.Length;
                }
            }
        }

        public static string Describe(Exception ex)
        {
            string msg = ex.Message;
            for (var inner = ex.InnerException; inner != null; inner = inner.InnerException) msg += " -> " + inner.Message;
            if (msg.Contains("5.7.0") || msg.Contains("5.7.8") || msg.Contains("5.7.9") || msg.IndexOf("authentication", StringComparison.OrdinalIgnoreCase) >= 0)
                msg += "\n   Suggerimento: con Gmail serve una \"password per le app\" (myaccount.google.com/apppasswords), non la password normale.";
            if (msg.IndexOf("timed out", StringComparison.OrdinalIgnoreCase) >= 0 || msg.Contains("scadut"))
                msg += "\n   Suggerimento: controllare server/porta. Usare la porta 587 (STARTTLS); la porta 465 non è supportata.";
            return msg;
        }
    }
}
