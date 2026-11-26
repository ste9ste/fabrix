using System;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;

namespace MinidumpAnalyzer
{
    // Configurazione incorporata in coda all'exe, così chi riceve il programma non deve configurare nulla.
    // Formato: [exe originale][dati cifrati][lunghezza int32]["MDACFG01"]
    // NB: la chiave è dentro il programma, quindi è un offuscamento e non una protezione forte:
    // usare un account email dedicato solo all'invio dei report.
    static class EmbeddedConfig
    {
        static readonly byte[] Marker = Encoding.ASCII.GetBytes("MDACFG01");
        static readonly byte[] Key = SHA256.Create().ComputeHash(Encoding.UTF8.GetBytes("MinidumpAnalyzer/embedded-config/v1"));

        public static string ExePath => Assembly.GetEntryAssembly().Location;

        public static Config Read()
        {
            try
            {
                byte[] exe = File.ReadAllBytes(ExePath);
                int payloadLen = PayloadLength(exe);
                if (payloadLen <= 0) return null;
                var blob = new byte[payloadLen];
                Buffer.BlockCopy(exe, exe.Length - 12 - payloadLen, blob, 0, payloadLen);
                string text = Encoding.UTF8.GetString(Decrypt(blob));
                var c = Config.Parse(text.Split('\n'), false);
                c.Embedded = true;
                return c;
            }
            catch { return null; }
        }

        // Crea una copia dell'exe con la configurazione incorporata
        public static void Write(Config cfg, string outputPath)
        {
            byte[] exe = File.ReadAllBytes(ExePath);
            int old = PayloadLength(exe);
            int baseLen = old > 0 ? exe.Length - 12 - old : exe.Length;
            byte[] blob = Encrypt(Encoding.UTF8.GetBytes(cfg.Serialize(false)));
            using (var fs = new FileStream(outputPath, FileMode.Create, FileAccess.Write))
            {
                fs.Write(exe, 0, baseLen);
                fs.Write(blob, 0, blob.Length);
                fs.Write(BitConverter.GetBytes(blob.Length), 0, 4);
                fs.Write(Marker, 0, Marker.Length);
            }
        }

        static int PayloadLength(byte[] exe)
        {
            if (exe.Length < 12) return 0;
            for (int i = 0; i < Marker.Length; i++)
                if (exe[exe.Length - Marker.Length + i] != Marker[i]) return 0;
            int len = BitConverter.ToInt32(exe, exe.Length - 12);
            return len > 0 && len < exe.Length - 12 ? len : 0;
        }

        static byte[] Encrypt(byte[] plain)
        {
            using (var aes = Aes.Create())
            {
                aes.Key = Key;
                aes.GenerateIV();
                using (var enc = aes.CreateEncryptor())
                {
                    byte[] c = enc.TransformFinalBlock(plain, 0, plain.Length);
                    byte[] r = new byte[16 + c.Length];
                    Buffer.BlockCopy(aes.IV, 0, r, 0, 16);
                    Buffer.BlockCopy(c, 0, r, 16, c.Length);
                    return r;
                }
            }
        }

        static byte[] Decrypt(byte[] blob)
        {
            using (var aes = Aes.Create())
            {
                aes.Key = Key;
                byte[] iv = new byte[16];
                Buffer.BlockCopy(blob, 0, iv, 0, 16);
                aes.IV = iv;
                using (var dec = aes.CreateDecryptor())
                    return dec.TransformFinalBlock(blob, 16, blob.Length - 16);
            }
        }
    }
}
