# Minidump Analyzer

Programma Windows (`.exe`) che legge i minidump dei crash (schermata blu) in `C:\Windows\Minidump`,
individua la causa probabile e prepara l'email con il report (o la invia da solo via SMTP).

Funziona su Windows 10/11 senza installare nulla (usa .NET Framework 4.8, già presente nel sistema).
Chiede i permessi di amministratore perché la cartella dei minidump è protetta.

## Uso normale (consigliato): il cliente deve solo premere "Invia"

1. Invia `MinidumpAnalyzer.exe` al cliente (meglio dentro un `.zip`, perché Gmail/Outlook bloccano gli .exe).
2. Il cliente fa doppio clic e risponde "Sì" alla richiesta di amministratore.
3. Il programma analizza i crash e apre **Outlook** con l'email per `ste29@me.com` già compilata:
   oggetto, report nel testo e `ReportCrash_<PC>_<data>.zip` (report + minidump) allegato.
   Il cliente preme **Invia**.

Non servono credenziali email. Se Outlook classico non c'è, il programma usa il programma di posta
predefinito (Simple MAPI, es. Thunderbird). Se non funziona neanche quello (es. nuovo Outlook o webmail),
apre un'email vuota per `ste29@me.com` e la cartella con lo .zip da trascinare nel messaggio.

Il destinatario è nella costante `DefaultRecipient` in `src/Program.cs`.

## In alternativa: invio automatico via SMTP

1. Sul **tuo** PC avvia `MinidumpAnalyzer.exe --prepara` da un prompt dei comandi.
   - Scegli il provider (Gmail consigliato) e inserisci l'account che invierà i report e
     l'indirizzo a cui riceverli. Con Gmail serve una **password per le app**
     (https://myaccount.google.com/apppasswords, con la verifica in due passaggi attiva).
   - Il programma invia un'email di prova e crea `AnalizzaCrash.exe` con la configurazione già dentro.
2. Comprimi `AnalizzaCrash.exe` in `.zip` e invialo.
3. Con un doppio clic il report arriva senza che il cliente debba fare altro. Se lo hai scelto,
   viene creata anche un'attività pianificata che a ogni avvio di Windows invia i nuovi crash.

> Le credenziali dentro `AnalizzaCrash.exe` sono cifrate, ma la chiave è nel programma: chi è
> esperto può estrarle. **Usa un account email creato apposta**, non la tua email personale.

## Cosa contiene il report

- **Diagnosi**: driver di terze parti ricorrente, RAM, hardware (WHEA) o disco, con i passi consigliati
- per ogni crash: codice di arresto (es. `MEMORY_MANAGEMENT 0x1A`), parametri, significato,
  sottotipo per 0x1A, modulo sospetto con produttore e versione del driver, moduli presenti sullo stack
- errori hardware WHEA degli ultimi 30 giorni dal registro eventi
- informazioni di sistema: Windows, scheda madre, BIOS, CPU, scheda video, moduli RAM, dischi
- in allegato: il report `.txt` e i minidump più recenti compressi in `.zip`

Se sono installati i *Debugging Tools for Windows* (Windows SDK), il programma usa anche
`cdb.exe` con `!analyze -v` per un'analisi più precisa (risultati `MODULE_NAME`, `IMAGE_NAME`, `FAILURE_BUCKET_ID`).

## Opzioni

| Comando | Cosa fa |
|---|---|
| *(doppio clic)* | analizza i minidump e apre Outlook con l'email pronta (o invia via SMTP se configurato) |
| `--prepara` | crea un exe già configurato da inviare a un'altra persona |
| `--setup` | configura l'email su questo PC (salvata in `C:\ProgramData\MinidumpAnalyzer\config.ini`) |
| `--no-email` | solo analisi, senza invio |
| `--file <percorso>` | analizza un singolo file `.dmp` |
| `--auto` | modalità silenziosa: invia solo i crash nuovi (solo SMTP) |
| `--install-task` / `--uninstall-task` | attiva/disattiva il controllo automatico a ogni avvio |

Report e log vengono salvati in `C:\ProgramData\MinidumpAnalyzer\`.

## Compilazione

```
cd src
dotnet build -c Release -o ../build
```
(si compila anche da Linux/macOS con .NET SDK 8: usa i reference assemblies di .NET Framework 4.8)
