# SSHManager e MobaXterm — confronto e piano di implementazione

Confronto delle funzionalità di MobaXterm (edizione Home/Pro) con lo stato attuale di
SSHManager (branch `develop`, novembre 2026), valutazione di cosa vale la pena reimplementare
e piano di lavoro. I numeri tra parentesi rimandano ai punti di [ROADMAP.md](../ROADMAP.md);
i punti 20–27 sono nuovi e nascono da questo confronto.

Criterio di valutazione, lo stesso della roadmap: frequenza d'uso × dolore rimosso × rischio
coperto, rapportati allo sforzo. In più, qui conta un fattore specifico: **quanto la mancanza
impedisce a chi usa MobaXterm di passare a SSHManager**.

## 1. Confronto

Legenda: ✅ presente · 🟡 parziale · ❌ assente.

| Area | MobaXterm | SSHManager | Valutazione |
|---|---|---|---|
| Sessioni SSH | ✅ | ✅ OpenSSH di sistema, jump host ricorsivi | Pari; i jump host di SSHManager sono più flessibili |
| Archivio credenziali | ✅ master password | ✅ vault AES-256-GCM, chiavi private nel vault, blocco automatico, backup, controllo di password e chiavi | SSHManager è avanti |
| Importazione sessioni | ✅ da PuTTY | 🟡 `~/.ssh/config` e PuTTY (registro o `.reg`) | **In corso (20)**: manca MobaXterm |
| Opzioni SSH per sessione | ✅ compressione, X11, agent forwarding, keepalive | ✅ le stesse più opzioni `-o` libere controllate | Fatto (21) |
| X11 forwarding | ✅ con X server integrato | ✅ verso un X server esterno (VcXsrv, X410) | Fatto (21); X server integrato no |
| Agent SSH | ✅ MobAgent, carica le chiavi | 🟡 agent di sistema con forwarding | Forwarding fatto (21); caricamento delle chiavi del vault escluso |
| Autenticazione 2FA | ✅ "2-steps authentication" | ✅ prompt keyboard-interactive in finestra, TOTP dal vault | Fatto (2) |
| Browser SFTP | ✅ pannello laterale aperto con la sessione | ✅ dock "File" che segue la sessione attiva, più la finestra a due pannelli | Fatto (22, fase A) |
| "Segui la cartella del terminale" | ✅ | ✅ OSC 7, hook bash per connessione (anche in tmux 3.3+) | Fatto (22, fase B) |
| Modifica di file remoti | ✅ MobaTextEditor | ✅ editor locale associato, upload al salvataggio | Pari, nessun editor interno |
| MultiExec (input a più sessioni) | ✅ | ✅ trasmissione `Ctrl+Shift+B` | Pari |
| Esecuzione batch con esito per host | ❌ | ✅ | SSHManager è avanti |
| Terminale diviso (2/4 riquadri) | ✅ | ✅ affiancato/sotto, combinabili (Alt+Shift+frecce) | Fatto (14) |
| Schede staccabili, schermo intero | ✅ | ✅ stacca/riaggancia (Ctrl+Shift+D), schermo intero (F11) | Fatto (14) |
| Tunnel grafici (MobaSSHTunnel) | ✅ con avvio automatico | ✅ `-L/-R/-D`, servizi con riavvio, tray e avvio all'apertura | Fatto (7) |
| Macro | ✅ registrazione dei tasti | 🟡 snippet con variabili (anche nella palette), comando all'avvio | Niente registrazione dei tasti |
| Registrazione delle sessioni | ✅ log automatico su file | ✅ log in testo con data e ora, regole per tag, conservazione, "Salva output" | Fatto (8); replay, cifratura e oscuramento nel punto 28 |
| Barra di monitoraggio remoto | ✅ CPU, RAM, rete, disco sotto il terminale | ✅ barra facoltativa (CPU, carico, RAM, disco, rete, utenti) e finestra "Stato dell'host" | Fatto (26) |
| Evidenziazione di parole chiave | ✅ error/warning/ok colorati | ✅ regole modificabili, predefinite per errori/avvisi/ok (patch 0005) | Fatto (27) |
| Shell locali | ✅ bash (Cygwin), WSL, PowerShell, cmd | ✅ cmd, PowerShell, pwsh, WSL, Git Bash | Fatto (24) |
| Telnet, Rlogin, Rsh | ✅ | ❌ | **Da fare (25)** solo Telnet |
| Console seriale | ✅ | ❌ | **Da fare (25)** |
| RDP, VNC, XDMCP | ✅ integrati | 🟡 via strumenti esterni | **Da fare (23)** come avvio di client esterni attraverso un tunnel; niente integrazione |
| FTP, S3, browser web | ✅ | 🟡 strumenti esterni | Non reimplementare |
| Mosh | ✅ | ❌ | Resta sconsigliato |
| Server di rete (TFTP, HTTP, FTP, NFS, iperf...) | ✅ | ❌ | Non reimplementare |
| Comandi Unix su Windows (Cygwin) | ✅ | ❌ | Non reimplementare: c'è WSL (24) |
| Port scanner, cattura di rete | ✅ | ❌ | Non reimplementare |
| Plugin | ✅ | ❌ | Resta sconsigliato |
| Chiavi host | 🟡 | ✅ gestore con fingerprint, date, mismatch guidato | SSHManager è avanti |
| Palette comandi, preferiti, tag | ❌ | ✅ | SSHManager è avanti |
| Stato dell'host, raggiungibilità | ❌ | ✅ | SSHManager è avanti |
| Import/export OpenSSH, `ssh-copy-id` | ❌ | ✅ | SSHManager è avanti |
| Linux | ❌ solo Windows | ✅ | SSHManager è avanti |
| Licenza | proprietaria, Pro a pagamento | GPL v3 | — |

**Sintesi.** SSHManager è già più forte di MobaXterm su sicurezza (vault, chiavi host),
organizzazione (palette, tag, import/export) e operatività su più host (batch, stato
dell'host). Le lacune che pesano davvero per chi viene da MobaXterm sono poche e concrete:

1. non si possono **importare le sessioni** esistenti;
2. mancano le **opzioni SSH per sessione** (X11, agent forwarding, compressione);
3. il **browser SFTP** non accompagna la sessione;
4. non c'è **log della sessione** né **terminale diviso**;
5. per i tecnici di rete mancano **seriale e Telnet**.

## 2. Cosa non reimplementare

| Funzione | Motivo |
|---|---|
| X server integrato, XDMCP | Progetto a sé (VcXsrv/X410/WSLg esistono già); basta il forwarding verso un X server esterno |
| RDP/VNC integrati nella finestra | Richiederebbero FreeRDP/libvncclient: dipendenze grandi e superficie di sicurezza; l'avvio di `mstsc`/viewer esterni copre il caso |
| Server di rete, port scanner, cattura pacchetti | Fuori dallo scopo di un gestore di sessioni SSH |
| Ambiente Cygwin e comandi Unix | WSL li fornisce meglio; li si raggiunge con i profili di shell (24) |
| Editor di testo interno | L'editor locale con upload al salvataggio è già migliore |
| Registrazione di macro da tastiera | Gli snippet con variabili sono più robusti; la registrazione cattura anche password |
| Rlogin, Rsh, FTP, S3, Mosh, plugin | Nicchia o insicuri; restano negli strumenti esterni o tra le idee sconsigliate |

## 3. Funzionalità da implementare

### 20. Importazione da MobaXterm e PuTTY — priorità alta, sforzo S/M

**Cosa.** Archivio > Importa > *Da MobaXterm…* e *Da PuTTY…*, con lo stesso dialogo di
selezione dell'import da `~/.ssh/config` (scelta di cosa importare, cartella di destinazione,
gestione dei duplicati).

**Sorgenti.**
- MobaXterm: `MobaXterm.ini` (cartella del profilo o accanto all'eseguibile portabile) e i file
  `.mxtsessions` esportati. Sezioni `[Bookmarks]`, `[Bookmarks_1]`…, con `SubRep=` per la
  cartella e una riga per sessione `nome=#<tipo>#<icona>%host%porta%utente%…`; tipo `109` = SSH.
  Si importano host, porta, utente, chiave privata, cartella, X11/compressione (verso 21),
  jump host (salto SSH di MobaXterm → connessione con "Usa come jump host"). Le password
  salvate in MobaXterm sono cifrate con la sua master password e **non** vengono importate.
- PuTTY: `HKCU\Software\SimonTatham\PuTTY\Sessions\<nome codificato URL>` con `HostName`,
  `PortNumber`, `UserName`, `Protocol`, `PublicKeyFile`, `PortForwardings`
  (`L8080=host:80,R…,D1080`) → tunnel; solo su Windows (`#ifdef _WIN32`).
- Le chiavi `.ppk` non sono lette da OpenSSH: avviso con l'indicazione di convertirle
  (PuTTYgen > Export OpenSSH key); valutare in seguito una conversione interna dei `.ppk` v2/v3
  non cifrati.
- Le sessioni di tipo non SSH (RDP, VNC, Telnet, seriale) vengono elencate come non importate
  finché non esistono 23 e 25, poi mappate.

**Dove.** Nuovo `src/foreignimport.{h,cpp}` (parser puri, testabili senza GUI) accanto a
`openssh.cpp`; riuso del dialogo di import selettivo di `archivetransfer.cpp`.

**Fatto quando.** Un `MobaXterm.ini` reale con cartelle annidate e un registro PuTTY con
tunnel vengono importati senza perdite sui campi supportati; i campi scartati sono elencati
nel riepilogo.

### 21. Opzioni SSH avanzate per connessione — priorità alta, sforzo S

**Cosa.** Scheda "Avanzate" nel dialogo connessione:
- compressione (`-C`), agent forwarding (`ForwardAgent`), X11 forwarding (`-X` / `-Y`
  attendibile), intervallo keepalive (oggi fisso a 30 s);
- opzioni libere `-o Chiave=valore`, una per riga, validate.

**X11 su Windows.** Il port oggi rimuove `DISPLAY`. Con X11 attivo si imposta
`DISPLAY=localhost:0.0` (configurabile nelle impostazioni) e si avvisa se nessun X server
ascolta sulla porta 6000 (VcXsrv, X410, Xming). Su Linux si eredita `DISPLAY`.

**Sicurezza.** Le opzioni libere arrivano anche da archivi importati e da file di colleghi:
vanno rifiutate quelle che eseguono comandi locali o cambiano le difese
(`ProxyCommand`, `LocalCommand`, `PermitLocalCommand`, `KnownHostsCommand`, `Match`,
`StrictHostKeyChecking`, `UserKnownHostsFile`, `Include`). Agent forwarding e X11
attendibile mostrano un avviso sul rischio verso server compromessi.

**Agent.** Il caricamento delle chiavi del vault in `ssh-agent` resta escluso per ora:
l'agent di Windows salva le chiavi aggiunte nel registro in modo persistente, cosa che
contraddice il blocco del vault. Da riconsiderare con un agent proprio (vedi 13).

**Dove.** `model.h` (`struct SshOptions` dentro `Connection`), `model.cpp` (formato vault
versione 4, campi assenti = valori predefiniti), `sshcommand.cpp` (`commonOptions()` diventa
dipendente dalla connessione; valgono anche per salti, tunnel, batch e SFTP dove ha senso),
`connectiondialog.cpp`, `openssh.cpp` (import/export di `Compression`, `ForwardAgent`,
`ForwardX11`, `ServerAliveInterval`).

### 22. Pannello file agganciato alla sessione — priorità alta, sforzo M/L

**Fase A.** Pannello "File" agganciabile che mostra la parte remota della connessione della
sessione attiva e segue il cambio di sessione; doppio clic apre/scarica, trascinamento da e
verso Esplora file, menu contestuale con le stesse operazioni della finestra. La finestra di
trasferimento resta per il lavoro a due pannelli.

Richiede di estrarre il pannello remoto e la coda da `filetransferdialog.cpp` (63 KB) in un
widget riusabile (`RemotePane`) con il proprio `SftpClient`, condividendo la coda dei
trasferimenti. Una connessione SFTP per sessione, aperta solo quando il pannello è visibile
e chiusa dopo un periodo di inattività.

**Fase B — segui la cartella del terminale.** Nuova patch qtermwidget `0004` che interpreta
OSC 7 (`ESC ] 7 ; file://host/percorso BEL`) ed emette `currentDirectoryChanged()`, rilevata
da CMake come le patch 0002/0003. Opzione per connessione "Segui la cartella del terminale"
che, all'avvio della shell, installa un hook di prompt che emette OSC 7 (bash
`PROMPT_COMMAND`, zsh `precmd`) tramite lo stesso meccanismo del comando all'avvio.

*Realizzazione:* qtermwidget interpretava già OSC 7, ma per un host remoto riportava la
cartella locale; la patch 0004 si è ridotta a `reportedWorkingUrl()`, che dà l'URL ricevuto.
L'hook vale per bash (`--rcfile` temporaneo) e zsh (`ZDOTDIR` temporaneo, `precmd`), installato
dopo i file di avvio dell'utente così che un `.bashrc` che riassegna `PROMPT_COMMAND` non lo
annulli; le altre shell sono seguite solo se emettono OSC 7 da sé.

### 8. Registrazione delle sessioni — priorità alzata ad alta, sforzo M

In MobaXterm il log automatico è tra le funzioni più usate per diagnosi e consegne.

- **Fase 1 (S):** "Salva output…" dal menu della sessione (scrollback in testo) e log
  automatico per connessione in testo con timestamp per riga, cartella configurabile; i file
  si chiamano `<nome>_<data>.log`.
- **Fase 2 (M):** formato asciicast v2 con riproduzione, log cifrati nel vault, redazione di
  pattern sensibili, come da roadmap.

Il flusso si intercetta da `QTermWidget::receivedData`; le password non vengono mostrate
dal terminale e quindi non finiscono nel log, ma vanno avvisati gli utenti che un `cat` di un
segreto sì.

### 14. Terminale diviso, finestre staccabili e multi-monitor — priorità media, sforzo M

Ampliato con la divisione in riquadri.

- **Divisione:** nella stessa scheda, affiancare o sovrapporre più `SessionView` (orizzontale,
  verticale, griglia 2×2) con `QSplitter`; "Dividi con nuova sessione" (stessa connessione o
  un'altra scelta dalla palette); la trasmissione si può limitare ai riquadri della scheda.
- **Stacca:** sposta la sessione in una finestra di primo livello e la riaggancia, ricordando
  geometria e schermo.
- **Schermo intero** per la sessione attiva (`F11`).

`mainwindow.cpp` oggi assume una `SessionView` per `QMdiSubWindow`: serve un contenitore
intermedio (`SessionPane`) e un indice sessione → contenitore usato da trasmissione,
indicatori di attività, chiusura e riconnessione.

### 24. Profili di shell locale — priorità media, sforzo S

Terminale locale con scelta della shell: `cmd`, Windows PowerShell, PowerShell 7 (`pwsh`),
una voce per ogni distribuzione WSL (`wsl -l -q`), Git Bash se installato; su Linux le shell
di `/etc/shells`. Shell predefinita nelle impostazioni; ogni profilo anche nella palette.
Tocca `mainwindow.cpp` (oggi `COMSPEC`) e `terminaldialog.cpp`.

### 25. Console seriale e Telnet — priorità media, sforzo M

Per chi gestisce apparati di rete. Nuovo campo `protocol` su `Connection` (SSH, Telnet,
Seriale); per i tipi non SSH tunnel, SFTP, batch, stato dell'host e jump host vengono
disattivati.

Il terminale lavora su un programma in una PTY (ConPTY su Windows), quindi la soluzione
portabile è lo stesso schema dell'helper askpass: l'eseguibile avviato in modalità helper fa
da ponte tra stdin/stdout e la risorsa.
- `sshmanager --serial COM3 --baud 115200 --format 8N1 --flow none` con Qt SerialPort
  (nuova dipendenza, modulo opzionale in CMake);
- `sshmanager --telnet host porta`, client minimo RFC 854 su `QTcpSocket` (ECHO, SGA, NAWS
  per la dimensione della finestra, TTYPE).
Escape locale per inviare BREAK sulla seriale; avviso che Telnet trasmette in chiaro.

### 23. Desktop remoto e VNC attraverso un tunnel — priorità bassa, sforzo S/M

Tipo di connessione "Desktop remoto (RDP)" e "VNC": SSHManager apre un tunnel `-L` su una
porta locale libera attraverso una connessione SSH scelta (o diretta) e avvia `mstsc /v:` o il
viewer VNC configurato; il tunnel si chiude con il client. Niente integrazione nella finestra.

### 26. Barra di monitoraggio sotto la sessione — priorità bassa, sforzo M

Barra facoltativa (spenta per default) con carico, CPU, RAM, disco della root, rete e
utenti collegati. Windows OpenSSH non supporta ControlMaster, quindi non si possono fare
interrogazioni periodiche senza riautenticarsi: si apre **una** connessione `ssh -T` per
tutta la durata della sessione che esegue un ciclo POSIX e stampa una riga ogni 5 s, letta
con il parser di `hosthealth.cpp`. Avviso che compare nei log del server come accesso.

### 27. Evidenziazione di parole chiave — priorità bassa, sforzo M

Regole per connessione o globali (espressione regolare → colore), predefinite per
error/fail/warning/ok. Richiede una patch qtermwidget `0005` che colori le corrispondenze in
fase di disegno (oggi i filtri di QTermWidget creano solo hotspot per i link), rilevata da
CMake come le altre.

### Punti esistenti da chiudere

- **(7) Avvio automatico dei servizi tunnel** all'apertura dell'app, come MobaSSHTunnel
  (flag per tunnel, avvio dopo lo sblocco del vault).
- **(5) Snippet nella palette `Ctrl+K`**, che sostituiscono le macro.
- **(2) 2FA/keyboard-interactive** resta la priorità di compatibilità più alta.

## 4. Piano di implementazione

Tutto il lavoro parte da `develop`: un branch `feature/<nome>` per ogni punto, merge in
`develop` a punto completato e verificato, `develop` → `main` alla fine di ogni milestone.

Regole che valgono per ogni punto, già seguite nel progetto:
- modifiche specifiche di Windows dentro `#ifdef _WIN32` / `if(WIN32)`;
- stringhe visibili tradotte in `translations/sshmanager_{it,en}.ts`;
- un solo aumento di versione del formato del vault per milestone, con lettura dei formati
  precedenti (campi mancanti = valori predefiniti) e una prova di apertura di un vault
  vecchio;
- patch qtermwidget nuove in `patches/qtermwidget`, rilevate da CMake e facoltative, così che
  il pacchetto `qtermwidget6` delle distribuzioni continui a funzionare;
- ROADMAP, README e CHANGELOG aggiornati nello stesso commit della funzionalità.

| Milestone | Contenuto | Sforzo | Esito |
|---|---|---|---|
| **M1 — Migrazione** | 20 import MobaXterm/PuTTY · 24 profili di shell · snippet nella palette (5) · avvio automatico dei tunnel (7) | ~2 settimane | Chi usa MobaXterm porta sessioni e abitudini in pochi minuti |
| **M2 — Compatibilità SSH** | 21 opzioni avanzate e X11 · 2 2FA/keyboard-interactive (vault v4) | ~2–3 settimane | Raggiungibili host con 2FA e X11; opzioni come in `ssh_config` |
| **M3 — Lavoro quotidiano** | 22A pannello file · 8 fase 1 log · 22B segui cartella (patch 0004) | ~3–4 settimane | Il terminale e i file viaggiano insieme; sessioni documentabili |
| **M4 — Layout** | 14 divisione, stacca, schermo intero | ~2–3 settimane | Uso efficace su più monitor e con più host affiancati |
| **M5 — Protocolli** | 25 seriale e Telnet · 23 RDP/VNC via tunnel | ~3 settimane | Copertura dei casi da tecnico di rete/sistemista |
| **M6 — Rifiniture** | 26 barra di monitoraggio · 27 evidenziazione (patch 0005) · 8 fase 2 | ~3 settimane | Pareggio sulle funzioni "di comfort" |

Le milestone M1–M3 coprono le cinque lacune che pesano di più. I punti 1 (sessioni
persistenti: tmux, riconnessione automatica e riapertura all'avvio) e 18 (backup) sono stati
inseriti fra M2 e M3 e sono fatti, compreso l'audit delle credenziali del 18.

### Ordine dei lavori dentro M1

1. `foreignimport` con i parser MobaXterm e PuTTY e piccoli file di esempio anonimi in
   `tests/data/` (primo passo anche verso i test automatici del punto 16).
2. Collegamento al dialogo di import selettivo e voci di menu/palette.
3. Profili di shell locale (rilevamento all'avvio, impostazione predefinita, palette).
4. Snippet nella palette.
5. Flag "avvia all'apertura" sui tunnel di servizio, avvio dopo lo sblocco.

### Rischi

| Rischio | Mitigazione |
|---|---|
| Formato di `MobaXterm.ini` non documentato e variabile tra versioni | Parser tollerante, campi sconosciuti ignorati e riportati nel riepilogo; prove su file di più versioni |
| `mainwindow.cpp` (190 KB) è il punto di contatto di quasi tutto | Estrarre `SessionPane` (M4) e `RemotePane` (M3) come primo passo dei rispettivi punti, senza cambi di comportamento |
| Opzioni libere usabili per eseguire comandi da archivi importati | Lista di opzioni vietate (21) applicata in lettura, non solo nel dialogo |
| ConPTY e helper per seriale/Telnet: latenza e gestione di BREAK/resize | Prototipo del ponte seriale prima di modificare il modello |
| Win32-OpenSSH senza ControlMaster | Già considerato in 26; da tenere presente per ogni funzione che apre connessioni aggiuntive |
