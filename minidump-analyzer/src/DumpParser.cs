using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

namespace MinidumpAnalyzer
{
    class DriverEntry
    {
        public string Name;
        public ulong Base;
        public uint Size;
        public bool Contains(ulong addr) => addr >= Base && addr < Base + Size;
    }

    class DumpInfo
    {
        public string FilePath;
        public long FileSize;
        public DateTime CrashTime;
        public bool Is64Bit;
        public uint BugCheckCode;
        public ulong[] Parameters = new ulong[4];
        public uint WindowsBuild;
        public uint Processors;
        public uint DumpType;
        public ulong ContextIp;
        public ulong ExceptionAddress;
        public List<DriverEntry> Drivers = new List<DriverEntry>();
        public string IpModule;
        public string ExceptionModule;
        public List<string> ParameterModules = new List<string>();
        // moduli trovati sullo stack, nell'ordine in cui compaiono (dal top dello stack)
        public List<KeyValuePair<string, int>> StackModules = new List<KeyValuePair<string, int>>();
        public string ParseWarning;
        public DebuggerResult Debugger;

        public string FileName => Path.GetFileName(FilePath);
    }

    static class DumpParser
    {
        const string Sig64 = "PAGEDU64";
        const string Sig32 = "PAGEDUMP";

        public static DumpInfo Parse(string path, bool headerOnly = false)
        {
            var info = new DumpInfo { FilePath = path };
            var fi = new FileInfo(path);
            info.FileSize = fi.Length;
            info.CrashTime = fi.LastWriteTime;

            byte[] data;
            if (headerOnly || fi.Length > 64L * 1024 * 1024)
            {
                // dump completo (MEMORY.DMP): basta l'header
                data = new byte[Math.Min(0x2000, fi.Length)];
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                    fs.Read(data, 0, data.Length);
                headerOnly = true;
            }
            else
            {
                data = File.ReadAllBytes(path);
            }

            if (data.Length < 0x1000)
                throw new InvalidDataException("File troppo piccolo per essere un dump di Windows");

            string sig = Encoding.ASCII.GetString(data, 0, 8);
            if (sig == Sig64)
            {
                info.Is64Bit = true;
                ParseHeader64(data, info);
                if (!headerOnly)
                {
                    try { ParseTriage64(data, info); }
                    catch (Exception ex) { info.ParseWarning = "Elenco driver non leggibile: " + ex.Message; }
                }
            }
            else if (sig == Sig32)
            {
                info.Is64Bit = false;
                info.BugCheckCode = U32(data, 0x20);
                for (int i = 0; i < 4; i++) info.Parameters[i] = U32(data, 0x24 + i * 4);
                info.WindowsBuild = U32(data, 0x0C);
                info.ParseWarning = "Dump a 32 bit: analisi limitata al codice di arresto";
            }
            else if (sig.StartsWith("MDMP"))
            {
                throw new InvalidDataException("È un minidump di un'applicazione (MDMP), non un crash di sistema");
            }
            else
            {
                throw new InvalidDataException("Formato non riconosciuto (firma '" + sig.Trim('\0') + "')");
            }

            ResolveModules(info);
            return info;
        }

        static void ParseHeader64(byte[] d, DumpInfo info)
        {
            info.WindowsBuild = U32(d, 0x0C);
            info.Processors = U32(d, 0x34);
            info.BugCheckCode = U32(d, 0x38);
            for (int i = 0; i < 4; i++) info.Parameters[i] = U64(d, 0x40 + i * 8);

            // CONTEXT (x64) a 0x348, Rip a +0xF8
            info.ContextIp = U64(d, 0x348 + 0xF8);
            // EXCEPTION_RECORD64 a 0xF00, ExceptionAddress a +0x10
            info.ExceptionAddress = U64(d, 0xF00 + 0x10);
            info.DumpType = U32(d, 0xF98);

            long ft = (long)U64(d, 0xFA8);
            try
            {
                if (ft > 0)
                {
                    var t = DateTime.FromFileTimeUtc(ft).ToLocalTime();
                    if (t.Year >= 2005 && t < DateTime.Now.AddDays(2)) info.CrashTime = t;
                }
            }
            catch { /* timestamp non valido: resta la data del file */ }
        }

        static void ParseTriage64(byte[] d, DumpInfo info)
        {
            const int T = 0x2000; // TRIAGE_DUMP64 segue l'header da 8 KB
            if (d.Length < T + 0x60) throw new InvalidDataException("sezione triage assente");

            uint driverListOffset = U32(d, T + 0x30);
            uint driverCount = U32(d, T + 0x34);
            uint stringPoolOffset = U32(d, T + 0x38);
            uint stringPoolSize = U32(d, T + 0x3C);
            uint callStackOffset = U32(d, T + 0x28);
            uint sizeOfCallStack = U32(d, T + 0x2C);

            if (driverCount == 0 || driverCount > 4000 || driverListOffset == 0 || driverListOffset >= d.Length)
                throw new InvalidDataException("tabella driver non valida");

            long poolStart = stringPoolOffset;
            long poolEnd = stringPoolOffset + (long)stringPoolSize;
            if (poolEnd > d.Length || stringPoolSize == 0) poolEnd = d.Length;

            // La dimensione di DUMP_DRIVER_ENTRY64 dipende dalla versione di Windows:
            // si prova ogni dimensione plausibile e si sceglie quella in cui tutti i nomi sono validi.
            List<DriverEntry> best = null;
            for (int entrySize = 0x60; entrySize <= 0x200; entrySize += 8)
            {
                if (driverListOffset + (long)entrySize * driverCount > d.Length) break;
                var list = TryReadDrivers(d, driverListOffset, driverCount, entrySize, poolStart, poolEnd);
                if (list != null) { best = list; break; }
            }
            if (best == null) throw new InvalidDataException("struttura driver sconosciuta");
            info.Drivers = best;

            // Stack del thread che ha causato il crash
            if (callStackOffset > 0 && sizeOfCallStack > 0 && callStackOffset + (long)sizeOfCallStack <= d.Length)
            {
                var order = new List<string>();
                var hits = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
                for (long p = callStackOffset; p + 8 <= callStackOffset + sizeOfCallStack; p += 8)
                {
                    ulong v = U64(d, (int)p);
                    if (v < 0xFFFF800000000000UL) continue;
                    var drv = FindDriver(info.Drivers, v);
                    if (drv == null) continue;
                    if (!hits.ContainsKey(drv.Name)) { hits[drv.Name] = 0; order.Add(drv.Name); }
                    hits[drv.Name]++;
                }
                info.StackModules = order.Select(n => new KeyValuePair<string, int>(n, hits[n])).ToList();
            }
        }

        static List<DriverEntry> TryReadDrivers(byte[] d, uint listOffset, uint count, int entrySize, long poolStart, long poolEnd)
        {
            var list = new List<DriverEntry>((int)count);
            int kernelBases = 0;
            for (int i = 0; i < count; i++)
            {
                long e = listOffset + (long)i * entrySize;
                uint nameOff = U32(d, (int)e);
                if (nameOff < poolStart || nameOff + 4 > poolEnd) return null;
                uint len = U32(d, (int)nameOff);
                if (len == 0 || len > 260 || nameOff + 4 + len * 2 > poolEnd) return null;
                string name = Encoding.Unicode.GetString(d, (int)nameOff + 4, (int)len * 2);
                if (!IsPlausibleName(name)) return null;

                ulong b = U64(d, (int)e + 0x38);
                uint size = U32(d, (int)e + 0x48);
                if (b >= 0xFFFF800000000000UL && size > 0 && size < 0x40000000) kernelBases++;
                list.Add(new DriverEntry { Name = name, Base = b, Size = size });
            }
            // la maggior parte dei driver deve avere un indirizzo kernel valido
            if (kernelBases < count * 0.8) return null;
            return list;
        }

        static bool IsPlausibleName(string s)
        {
            foreach (char c in s)
                if (c < 0x20 || c > 0x7E && !char.IsLetterOrDigit(c)) return false;
            return s.Contains(".");
        }

        static DriverEntry FindDriver(List<DriverEntry> drivers, ulong addr)
        {
            if (addr == 0) return null;
            foreach (var drv in drivers)
                if (drv.Size > 0 && drv.Contains(addr)) return drv;
            return null;
        }

        static void ResolveModules(DumpInfo info)
        {
            if (info.Drivers.Count == 0) return;
            info.IpModule = FindDriver(info.Drivers, info.ContextIp)?.Name;
            info.ExceptionModule = FindDriver(info.Drivers, info.ExceptionAddress)?.Name;
            foreach (var p in info.Parameters)
            {
                var drv = FindDriver(info.Drivers, p);
                if (drv != null && !info.ParameterModules.Contains(drv.Name)) info.ParameterModules.Add(drv.Name);
            }
        }

        static uint U32(byte[] d, int off) => off + 4 <= d.Length ? BitConverter.ToUInt32(d, off) : 0;
        static ulong U64(byte[] d, int off) => off + 8 <= d.Length ? BitConverter.ToUInt64(d, off) : 0;
    }
}
