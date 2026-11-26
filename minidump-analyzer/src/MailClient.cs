using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;

namespace MinidumpAnalyzer
{
    // Prepara l'email nel programma di posta del cliente: deve solo premere "Invia".
    // Ordine: Outlook classico (COM) -> client predefinito via Simple MAPI -> mailto: + cartella con l'allegato.
    static class MailClient
    {
        public static string Compose(string to, string subject, string body, string attachment)
        {
            try { if (TryOutlook(to, subject, body, attachment)) return "Outlook"; }
            catch (Exception ex) { Debug.WriteLine("Outlook: " + ex.Message); }

            try { if (TryMapi(to, subject, body, attachment)) return "MAPI"; }
            catch (Exception ex) { Debug.WriteLine("MAPI: " + ex.Message); }

            MailtoFallback(to, subject, attachment);
            return null;
        }

        static bool TryOutlook(string to, string subject, string body, string attachment)
        {
            var type = Type.GetTypeFromProgID("Outlook.Application");
            if (type == null) return false;
            dynamic app = Activator.CreateInstance(type);
            dynamic mail = app.CreateItem(0); // olMailItem
            mail.To = to;
            mail.Subject = subject;
            mail.Body = body;
            if (attachment != null) mail.Attachments.Add(attachment);
            mail.Display(false);
            try
            {
                // porta la finestra in primo piano
                dynamic insp = mail.GetInspector;
                insp.Activate();
            }
            catch { }
            return true;
        }

        #region Simple MAPI

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Ansi)]
        class MapiMessage
        {
            public int reserved;
            public string subject;
            public string noteText;
            public string messageType;
            public string dateReceived;
            public string conversationID;
            public int flags;
            public IntPtr originator;
            public int recipCount;
            public IntPtr recips;
            public int fileCount;
            public IntPtr files;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Ansi)]
        class MapiRecipDesc
        {
            public int reserved;
            public int recipClass;
            public string name;
            public string address;
            public int eIDSize;
            public IntPtr entryID;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Ansi)]
        class MapiFileDesc
        {
            public int reserved;
            public int flags;
            public int position;
            public string path;
            public string name;
            public IntPtr type;
        }

        [DllImport("MAPI32.DLL", CharSet = CharSet.Ansi)]
        static extern int MAPISendMail(IntPtr session, IntPtr hwnd, MapiMessage message, int flags, int reserved);

        const int MAPI_TO = 1;
        const int MAPI_LOGON_UI = 0x1;
        const int MAPI_DIALOG = 0x8;
        const int MAPI_USER_ABORT = 1;

        static bool TryMapi(string to, string subject, string body, string attachment)
        {
            var recip = new MapiRecipDesc { recipClass = MAPI_TO, name = to, address = "SMTP:" + to };
            IntPtr recipPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(MapiRecipDesc)));
            IntPtr filePtr = IntPtr.Zero;
            try
            {
                Marshal.StructureToPtr(recip, recipPtr, false);
                var msg = new MapiMessage { subject = subject, noteText = body, recipCount = 1, recips = recipPtr };
                if (attachment != null)
                {
                    var file = new MapiFileDesc { position = -1, path = attachment, name = Path.GetFileName(attachment) };
                    filePtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(MapiFileDesc)));
                    Marshal.StructureToPtr(file, filePtr, false);
                    msg.fileCount = 1;
                    msg.files = filePtr;
                }
                // MAPI_DIALOG: apre la finestra di composizione, non invia da solo
                int rc = MAPISendMail(IntPtr.Zero, IntPtr.Zero, msg, MAPI_DIALOG | MAPI_LOGON_UI, 0);
                return rc == 0 || rc == MAPI_USER_ABORT;
            }
            finally
            {
                Marshal.DestroyStructure(recipPtr, typeof(MapiRecipDesc));
                Marshal.FreeHGlobal(recipPtr);
                if (filePtr != IntPtr.Zero)
                {
                    Marshal.DestroyStructure(filePtr, typeof(MapiFileDesc));
                    Marshal.FreeHGlobal(filePtr);
                }
            }
        }

        #endregion

        // Ultima risorsa (es. nuovo Outlook o webmail): apre l'email senza allegato e mostra il file da trascinare
        static void MailtoFallback(string to, string subject, string attachment)
        {
            string body = "Ciao, ti invio il report dei crash del mio PC (file allegato: " + Path.GetFileName(attachment) + ").";
            string url = "mailto:" + to + "?subject=" + Uri.EscapeDataString(subject) + "&body=" + Uri.EscapeDataString(body);
            try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); } catch { }
            if (attachment != null)
                try { Process.Start("explorer.exe", "/select,\"" + attachment + "\""); } catch { }
        }
    }
}
