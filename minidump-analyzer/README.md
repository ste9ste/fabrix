# Minidump Analyzer

Programma Windows (`.exe`) che legge i minidump dei crash (schermata blu) in `C:\Windows\Minidump`,
individua la causa probabile e **invia automaticamente il report via email**.

Funziona su Windows 10/11 senza installare nulla (usa .NET Framework 4.8, già presente nel sistema).
Richiede i permessi di amministratore perché la cartella dei minidump è protetta.

## Come usarlo per analizzare il PC di un'altra persona

1. Sul **tuo** PC avvia `MinidumpAnalyzer.exe --prepara` da un prompt dei comandi.
   - Scegli il provider (Gmail consigliato) e inserisci l'account che invierà i report e
     l'indirizzo a cui riceverli. Con Gmail serve una **password per le app**
     (https://myaccount.google.com/apppasswords, con la verifica in due passaggi attiva).
   - Il programma invia un'email di prova e crea `AnalizzaCrash.exe` con la configurazione già dentro.
2. Comprimi `AnalizzaCrash.exe` in `.zip` (Gmail/Outlook bloccano gli allegati .exe) e invialo.
3. La persona fa doppio clic e risponde "Sì" alla richiesta di amministratore: niente domande,
   il report arriva alla tua casella. Se lo hai scelto durante la preparazione, viene creata anche
   un'attività pianificata che a ogni avvio di Windows controlla se ci sono nuovi crash e li invia.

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
| *(doppio clic)* | analizza tutti i minidump e invia il report |
| `--prepara` | crea un exe già configurato da inviare a un'altra persona |
| `--setup` | configura l'email su questo PC (salvata in `C:\ProgramData\MinidumpAnalyzer\config.ini`) |
| `--no-email` | solo analisi, senza invio |
| `--file <percorso>` | analizza un singolo file `.dmp` |
| `--auto` | modalità silenziosa: invia solo i crash nuovi |
| `--install-task` / `--uninstall-task` | attiva/disattiva il controllo automatico a ogni avvio |

Report e log vengono salvati in `C:\ProgramData\MinidumpAnalyzer\`.

## Compilazione

```
cd src
dotnet build -c Release -o ../build
```
(si compila anche da Linux/macOS con .NET SDK 8: usa i reference assemblies di .NET Framework 4.8)
