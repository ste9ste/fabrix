using System.Collections.Generic;

namespace MinidumpAnalyzer
{
    enum Cause { Unknown, Driver, Memory, Hardware, Storage, Software }

    class BugCheckDesc
    {
        public string Name;
        public string Meaning;
        public Cause Likely;
        public BugCheckDesc(string name, Cause likely, string meaning) { Name = name; Likely = likely; Meaning = meaning; }
    }

    static class BugCheckDb
    {
        static readonly Dictionary<uint, BugCheckDesc> Codes = new Dictionary<uint, BugCheckDesc>
        {
            [0x0A] = new BugCheckDesc("IRQL_NOT_LESS_OR_EQUAL", Cause.Driver, "Un driver ha acceduto a memoria non valida a un livello IRQL troppo alto. Quasi sempre un driver difettoso, a volte RAM instabile."),
            [0x0D1] = new BugCheckDesc("DRIVER_IRQL_NOT_LESS_OR_EQUAL", Cause.Driver, "Un driver ha usato un indirizzo non valido a IRQL elevato. Il colpevole è quasi sempre il driver indicato (rete, audio, video, antivirus)."),
            [0x1A] = new BugCheckDesc("MEMORY_MANAGEMENT", Cause.Memory, "Errore grave nella gestione della memoria. Cause tipiche: RAM difettosa o instabile (XMP/overclock), driver che corrompe la memoria, più raramente disco/file di paging."),
            [0x1E] = new BugCheckDesc("KMODE_EXCEPTION_NOT_HANDLED", Cause.Driver, "Un componente in modalità kernel ha generato un'eccezione non gestita. Di solito un driver."),
            [0x3B] = new BugCheckDesc("SYSTEM_SERVICE_EXCEPTION", Cause.Driver, "Eccezione durante una chiamata di sistema. Spesso driver grafici, antivirus o software di sistema; a volte RAM."),
            [0x3D] = new BugCheckDesc("INTERRUPT_EXCEPTION_NOT_HANDLED", Cause.Driver, "Eccezione non gestita in un interrupt: driver o hardware."),
            [0x4E] = new BugCheckDesc("PFN_LIST_CORRUPT", Cause.Memory, "Lista delle pagine di memoria corrotta. Molto spesso RAM difettosa, oppure un driver che corrompe la memoria."),
            [0x50] = new BugCheckDesc("PAGE_FAULT_IN_NONPAGED_AREA", Cause.Memory, "Accesso a memoria non valida. RAM difettosa, driver, antivirus o file di sistema danneggiati."),
            [0x7A] = new BugCheckDesc("KERNEL_DATA_INPAGE_ERROR", Cause.Storage, "Impossibile leggere dati dal file di paging. Disco/SSD, cavo SATA o RAM."),
            [0x7B] = new BugCheckDesc("INACCESSIBLE_BOOT_DEVICE", Cause.Storage, "Windows non riesce ad accedere al disco di avvio (driver storage, modalità SATA/RAID nel BIOS, disco)."),
            [0x7E] = new BugCheckDesc("SYSTEM_THREAD_EXCEPTION_NOT_HANDLED", Cause.Driver, "Un thread di sistema ha generato un'eccezione non gestita: quasi sempre il driver indicato."),
            [0x7F] = new BugCheckDesc("UNEXPECTED_KERNEL_MODE_TRAP", Cause.Hardware, "Trap imprevisto della CPU: hardware (RAM, CPU, overclock) o stack overflow nel kernel."),
            [0x9F] = new BugCheckDesc("DRIVER_POWER_STATE_FAILURE", Cause.Driver, "Un driver non ha gestito correttamente sospensione/risparmio energetico."),
            [0xC2] = new BugCheckDesc("BAD_POOL_CALLER", Cause.Driver, "Un driver ha fatto una richiesta di memoria non valida."),
            [0xC4] = new BugCheckDesc("DRIVER_VERIFIER_DETECTED_VIOLATION", Cause.Driver, "Driver Verifier ha individuato un driver difettoso (vedi modulo indicato)."),
            [0xC5] = new BugCheckDesc("DRIVER_CORRUPTED_EXPOOL", Cause.Driver, "Un driver ha corrotto il pool di memoria del sistema."),
            [0x19] = new BugCheckDesc("BAD_POOL_HEADER", Cause.Driver, "Pool di memoria corrotto: driver difettoso (spesso antivirus/rete) o RAM."),
            [0x24] = new BugCheckDesc("NTFS_FILE_SYSTEM", Cause.Storage, "Errore nel file system NTFS: disco danneggiato o RAM. Eseguire chkdsk."),
            [0xEF] = new BugCheckDesc("CRITICAL_PROCESS_DIED", Cause.Software, "Un processo critico di Windows è terminato: file di sistema danneggiati, disco o malware."),
            [0xF4] = new BugCheckDesc("CRITICAL_OBJECT_TERMINATION", Cause.Storage, "Un processo critico è terminato, spesso per problemi di disco/SSD."),
            [0xFC] = new BugCheckDesc("ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY", Cause.Driver, "Tentativo di eseguire codice in memoria non eseguibile: driver o RAM."),
            [0x101] = new BugCheckDesc("CLOCK_WATCHDOG_TIMEOUT", Cause.Hardware, "Un core della CPU ha smesso di rispondere: overclock/undervolt, CPU, BIOS da aggiornare."),
            [0x109] = new BugCheckDesc("CRITICAL_STRUCTURE_CORRUPTION", Cause.Memory, "Strutture del kernel modificate: driver (anti-cheat, vecchi tool) o RAM difettosa."),
            [0x116] = new BugCheckDesc("VIDEO_TDR_FAILURE", Cause.Driver, "La scheda video non risponde e non è stato possibile ripristinarla: driver video, overclock GPU, temperature, alimentatore."),
            [0x117] = new BugCheckDesc("VIDEO_TDR_TIMEOUT_DETECTED", Cause.Driver, "Timeout della scheda video: driver video o hardware GPU."),
            [0x119] = new BugCheckDesc("VIDEO_SCHEDULER_INTERNAL_ERROR", Cause.Driver, "Errore dello scheduler video: driver della scheda grafica."),
            [0x124] = new BugCheckDesc("WHEA_UNCORRECTABLE_ERROR", Cause.Hardware, "Errore hardware non correggibile (CPU, RAM, scheda madre, alimentatore). Togliere overclock/XMP, controllare temperature e aggiornare il BIOS."),
            [0x127] = new BugCheckDesc("PAGE_NOT_ZERO", Cause.Memory, "Una pagina di memoria che doveva essere azzerata non lo è: tipico di RAM difettosa."),
            [0x12B] = new BugCheckDesc("FAULTY_HARDWARE_CORRUPTED_PAGE", Cause.Memory, "Rilevata corruzione di un singolo bit in memoria: RAM difettosa."),
            [0x133] = new BugCheckDesc("DPC_WATCHDOG_VIOLATION", Cause.Driver, "Un driver ha impiegato troppo tempo (spesso driver SSD/SATA/storage, firmware SSD, driver video)."),
            [0x139] = new BugCheckDesc("KERNEL_SECURITY_CHECK_FAILURE", Cause.Driver, "Il kernel ha rilevato una struttura dati corrotta: driver o RAM."),
            [0x13A] = new BugCheckDesc("KERNEL_MODE_HEAP_CORRUPTION", Cause.Driver, "Heap del kernel corrotto: driver difettoso (spesso video/audio) o RAM."),
            [0x154] = new BugCheckDesc("UNEXPECTED_STORE_EXCEPTION", Cause.Storage, "Errore nella memoria compressa/file di paging: SSD/disco, driver storage o RAM."),
            [0x15F] = new BugCheckDesc("CONNECTED_STANDBY_WATCHDOG_TIMEOUT_LIVEDUMP", Cause.Driver, "Problema con lo standby moderno: driver."),
            [0x18B] = new BugCheckDesc("SECURE_KERNEL_ERROR", Cause.Software, "Errore del kernel sicuro (VBS)."),
            [0x3F] = new BugCheckDesc("NO_MORE_SYSTEM_PTES", Cause.Driver, "Esaurite le PTE di sistema: un driver non libera la memoria."),
            [0x1000007E] = new BugCheckDesc("SYSTEM_THREAD_EXCEPTION_NOT_HANDLED_M", Cause.Driver, "Un thread di sistema ha generato un'eccezione non gestita: quasi sempre il driver indicato."),
            [0x1000008E] = new BugCheckDesc("KERNEL_MODE_EXCEPTION_NOT_HANDLED_M", Cause.Driver, "Eccezione kernel non gestita: driver o RAM."),
            [0x10000050] = new BugCheckDesc("PAGE_FAULT_IN_NONPAGED_AREA_M", Cause.Memory, "Accesso a memoria non valida: RAM, driver o antivirus."),
            [0x100000D1] = new BugCheckDesc("DRIVER_IRQL_NOT_LESS_OR_EQUAL_M", Cause.Driver, "Un driver ha usato un indirizzo non valido a IRQL elevato."),
            [0x8E] = new BugCheckDesc("KERNEL_MODE_EXCEPTION_NOT_HANDLED", Cause.Driver, "Eccezione kernel non gestita: driver o RAM."),
            [0xBE] = new BugCheckDesc("ATTEMPTED_WRITE_TO_READONLY_MEMORY", Cause.Driver, "Un driver ha scritto su memoria in sola lettura."),
            [0xD5] = new BugCheckDesc("DRIVER_PAGE_FAULT_IN_FREED_SPECIAL_POOL", Cause.Driver, "Un driver ha usato memoria già liberata."),
            [0xDE] = new BugCheckDesc("POOL_CORRUPTION_IN_FILE_AREA", Cause.Driver, "Un driver ha corrotto il pool usato per i file."),
            [0x1C7] = new BugCheckDesc("STORE_DATA_STRUCTURE_CORRUPTION", Cause.Memory, "Struttura della memoria compressa corrotta: RAM o disco."),
        };

        // Sottotipi di MEMORY_MANAGEMENT (parametro 1)
        static readonly Dictionary<ulong, string> MemoryManagementSubtypes = new Dictionary<ulong, string>
        {
            [0x403] = "Le tabelle delle pagine e il database PFN non sono sincronizzati: tipico di RAM difettosa o instabile.",
            [0x411] = "Una voce della tabella delle pagine (PTE) è corrotta: RAM o driver.",
            [0x1233] = "Un driver ha tentato di mappare una pagina fisica non bloccata: driver difettoso.",
            [0x3470] = "Corruzione nelle strutture della cache: RAM o driver.",
            [0x5003] = "La lista libera del working set è corrotta: probabilmente RAM difettosa.",
            [0x5100] = "La lista di allocazione è corrotta: probabilmente RAM difettosa.",
            [0x8884] = "Pagine nella lista standby con attributi incoerenti: tipico di RAM difettosa.",
            [0x41201] = "Una PTE corrotta su una pagina in fase di modifica: RAM o driver.",
            [0x41284] = "L'indice del working set è corrotto: RAM o driver.",
            [0x41286] = "Rilasciata una pagina già libera: driver o RAM.",
            [0x41287] = "Accesso illegale a pagina durante la gestione del working set: RAM o driver.",
            [0x41790] = "Il conteggio dei riferimenti di una tabella delle pagine è corrotto: molto spesso RAM difettosa/instabile.",
            [0x41792] = "Trovata una PTE corrotta durante la cancellazione: RAM o driver.",
            [0x41793] = "Una tabella delle pagine risulta danneggiata: RAM o driver.",
            [0x61940] = "Una PDE è stata sbloccata in modo errato: driver o RAM.",
            [0x61941] = "La gerarchia delle tabelle delle pagine è corrotta: spesso RAM instabile (XMP/overclock), a volte un driver.",
            [0x61946] = "La pagina richiesta non è valida: driver o RAM.",
            [0x61948] = "Un driver ha liberato memoria già liberata.",
        };

        public static BugCheckDesc Get(uint code)
        {
            if (Codes.TryGetValue(code, out var d) && d != null) return d;
            return new BugCheckDesc("BUGCHECK_0x" + code.ToString("X"), Cause.Unknown,
                "Codice non presente nel database interno: cercare il nome su learn.microsoft.com (\"Bug check 0x" + code.ToString("X") + "\").");
        }

        public static string Subtype(uint code, ulong p1)
        {
            if (code == 0x1A && MemoryManagementSubtypes.TryGetValue(p1, out var s)) return s;
            return null;
        }

        public static string Hex(uint code) => "0x" + code.ToString("X8");
    }
}
