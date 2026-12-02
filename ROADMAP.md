# SSHManager — Roadmap

Idee ordinate per valore percepito: frequenza d'uso × dolore rimosso × rischio coperto,
rapportati allo sforzo. Lo stato indica cosa è già stato iniziato.

I punti 20–27 vengono dal confronto con MobaXterm: dettagli, motivazioni e piano di
implementazione in [docs/confronto-mobaxterm.md](docs/confronto-mobaxterm.md).

## Stato (2 dicembre 2026, versione 1.2.1)

| | Punti |
|---|---|
| **Fatti** (21) | 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 17, 18, 19, 21, 22, 24, 26, 27 |
| **In corso** | 15 (accessibilità), 16 (pacchetti Linux, CI), 20 (manca l'import da MobaXterm) |
| **Da fare** | 25 seriale e Telnet, 23 RDP/VNC via tunnel (milestone M5); 13 sicurezza locale; 28 solo su richiesta |

Milestone M1–M4 e M6 chiuse (M1 tranne MobaXterm). Ultimo rilascio: **1.2.1**, pacchetto Windows
portabile `SSHManager-1.2.1-win64.zip`, correzioni alla 1.2.0: il pannello File segue la cartella
anche con un `.bashrc` che riassegna `PROMPT_COMMAND` e con zsh; nessuna scheda evidenziata con la
ribbon compressa. La 1.2.0 ha portato la barra del titolo integrata, la ribbon riorganizzata con la
finestra Impostazioni e i caratteri AltGr nel terminale. Il [README](README.md) mostra le funzioni
con schermate dell'app vera.

## Priorità alta

### 1. Sessioni persistenti e riconnessione (tmux/screen) — FATTO
Opzione per host “usa tmux”; all'apertura `tmux new -A -s sshmanager-<nome>`, pulsante
“Riconnetti” che riapre la stessa sottofinestra, ripristino della disposizione dopo un crash
o un riavvio.

**Perché:** se cade la VPN, il laptop va in sospensione o scatta il blocco automatico, la
sessione termina e il lavoro in corso si perde. Con tmux il processo remoto sopravvive e
l'app diventa il posto da cui riprendere il lavoro, non solo da cui aprirlo.

**Sforzo:** M/L. Nessuna dipendenza nuova lato client; tmux va previsto sul server.

Stato: FATTO, in tre passi. 1) tmux, fatto: opzione per connessione "Usa tmux sul server"
(scheda Terminale); la sessione si apre con `tmux new-session -A -s sshm-<nome>` (`-2`, `-3`… per
una seconda finestra della stessa connessione), passando da `sh -c` così la shell di login non
conta; il comando all'avvio gira solo alla creazione; senza tmux sul server un avviso e una
shell normale. Chiudere la finestra stacca; Riconnetti si riattacca alla stessa sessione; "Termina
la sessione tmux sul server…" nel menu del terminale la chiude con `tmux kill-session`. Nome tmux
nella barra della sessione. Limiti noti: dentro tmux la cronologia si scorre con Ctrl+B [ e il log
su file non riporta l'output (tmux usa lo schermo alternativo). Provato contro un container
OpenSSH con tmux (riattacco, comando all'avvio una sola volta, chiusura). 2) Riconnessione
automatica, fatta: "Riconnessione automatica" (Sessioni › Terminale, attiva per default); solo
dopo una caduta di rete riconosciuta dai messaggi di ssh (server che non risponde, connessione
interrotta, rifiutata o chiusa dal server, nome non risolto), mai dopo logout, distacco da tmux,
errori di autenticazione o di chiave host. Conto alla rovescia nella barra di fine sessione con
Riconnetti ora e Annulla, attese 5, 10, 20, 40 e 60 s fino a 10 tentativi; una sessione rimasta
su per un minuto riparte da zero. Con tmux riprende la stessa sessione. Provato contro un
container: server congelato e server fermato. La seconda prova ha trovato un errore anche nella
barra di fine sessione: OpenSSH per Windows esce con -1 quando il server chiude e il backend
ConPTY lo contava come crash ("Il client ssh è stato interrotto"); ora il motivo è quello vero.
3) Riapertura delle sessioni, fatta: l'elenco delle sessioni SSH aperte (vive o in attesa di
riconnessione) è tenuto aggiornato nelle impostazioni mentre l'app gira, quindi sopravvive
anche a un crash; uscita e blocco lo lasciano intatto. Allo sblocco successivo un dialogo
propone di riaprirle (tutte spuntate, si può deselezionare), riattaccandosi alla stessa sessione
tmux; "Non ora" svuota l'elenco. Interruttore "Riapri le sessioni all'avvio" in Sessioni ›
Terminale, attivo per default. Si salvano solo id della connessione e nome tmux, mai host,
utenti o credenziali; connessioni cancellate nel frattempo vengono saltate. Test sul formato e
sulle impostazioni; il giro completo (chiusura, sblocco, dialogo) non è automatizzato perché
richiede un archivio reale.

### 2. Autenticazione a più fattori e keyboard-interactive — COMPLETATO
Supporto a OTP/TOTP, Duo, prompt multipli e `keyboard-interactive`; campo “serve OTP” per
host; gestione di più risposte askpass nella stessa connessione.

**Perché:** oggi per chiave e agent viene forzato `PreferredAuthentications=publickey` e
`NumberOfPasswordPrompts=1`, con un solo segreto passato all'askpass. Gli host con 2FA non
sono raggiungibili o falliscono in modo opaco. È un blocco di compatibilità, non un
abbellimento.

**Sforzo:** S/M, ma richiede di rivedere il protocollo askpass e il modello credenziali.

Stato: campo "Secondo fattore" per connessione (nessuno / chiedi il codice / TOTP generato
dall'app), con segreto TOTP nel vault (formato versione 4), inserito come chiave Base32 o URI
`otpauth://` del QR code, 6–8 cifre, periodo e SHA1/256/512, e anteprima del codice corrente nel
dialogo. Con chiave o agent e secondo fattore attivo si usano anche `keyboard-interactive` e
`password` dopo la chiave. L'helper askpass (`askpass.cpp`) classifica ogni richiesta
(passphrase, password, codice, altro), sceglie l'host della catena dal percorso della chiave,
da `utente@host` o dal nome host più lungo, e usa un segreto salvato una sola volta per processo
ssh: i tentativi successivi, i codici senza TOTP e le richieste sconosciute (Duo, cambio
password, PIN) aprono una finestra con il testo del server; Annulla interrompe la connessione
senza altre finestre. `NumberOfPasswordPrompts=3`. Test automatici (`tests/test_core.cpp`,
ctest) con i vettori RFC 6238 e l'helper reale. Limiti: con OpenSSH senza prefisso
`(utente@host)` nei prompt keyboard-interactive il codice di un jump host viene attribuito alla
destinazione; i server che rifiutano il riuso dello stesso codice TOTP possono respingere
connessioni parallele (esecuzione su più host) nello stesso intervallo. Provato con ssh.exe di
Windows contro un container OpenSSH 9.6 con `pam_google_authenticator`: password + TOTP e
chiave con passphrase + TOTP (`AuthenticationMethods publickey,keyboard-interactive`)
accedono; con la sola `publickey` di prima la chiave + OTP veniva rifiutata; una password
salvata errata arriva al server una sola volta, poi si apre la finestra; in modalità "chiedi
il codice" la finestra del codice compare dopo la password.

### 3. Connessione rapida, palette comandi e recenti — COMPLETATO
`Ctrl+K` con ricerca fuzzy su connessioni, azioni e host recenti; barra `utente@host:porta`
per connessioni usa-e-getta; preferiti e tag.

**Perché:** l'app ha oltre 30 azioni e un albero che diventa profondo. La palette elimina la
navigazione ripetitiva e rende utilizzabili anche host non salvati.

**Sforzo:** S/M.

Stato: palette con connessioni, azioni e recenti; connessione rapida
`utente@host[:porta]` con prompt nel terminale; recenti persistiti in `sshmanager.conf`;
preferiti e tag salvati nel vault, visibili nel tooltip, filtrabili dal pulsante Filtri e
cercabili nella palette.
Resta opzionale una sezione “Recenti” dedicata nell'albero: oggi i recenti sono nella
palette. Aggiornamento: la palette elenca tutti i comandi (`MainWindow::allCommands()`, la stessa
lista che dà le scorciatoie alle finestre staccate), compresi tema, lingua, pannelli, ordinamento
dell'albero e blocco automatico, con lo stato attivo/non attivo; quelli che al momento non si
possono usare (dividere senza sessioni, disporre le finestre nella vista a schede...) restano
nell'elenco, in grigio e in fondo, con il motivo, e non si possono scegliere. Scorciatoie: nel terminale
Ctrl+lettera va alla shell (Ctrl+W, Ctrl+L, Ctrl+S, Ctrl+Q), tranne Ctrl+K; chiudi, blocca, esci
e palette hanno anche Ctrl+Shift+W/L/Q/K, validi ovunque; il trasferimento file passa a
Ctrl+Shift+U (Ctrl+Shift+F è la ricerca del terminale); Canc elimina connessioni solo dall'albero.
`test_session` verifica tasto per tasto chi riceve ogni scorciatoia con il focus nel terminale.

### 4. Gestore di known_hosts e verifica delle chiavi host — COMPLETATO
Finestra con host, fingerprint SHA-256, data di primo contatto; rimozione o aggiornamento di
una chiave; verifica esplicita al primo collegamento; messaggio leggibile quando la chiave
cambia.

**Perché:** oggi si usa `StrictHostKeyChecking=accept-new` e non c'è modo di ispezionare o
correggere ciò che è stato accettato. In caso di mismatch l'utente vede solo l'errore di
`ssh`. È un buco di sicurezza e un problema di assistenza molto comune.

**Sforzo:** S/M.

Stato: `StrictHostKeyChecking=ask`; l'helper askpass riconosce la richiesta di conferma e mostra
host, tipo e fingerprint SHA-256 (Annulla come scelta predefinita), anche per jump host, tunnel
in background e trasferimenti. Gestore "Chiavi host" con fingerprint, data di primo contatto
(registrata in `known_hosts.meta.json`), connessioni che usano la chiave, filtro, rimozione,
voci con nome cifrato (HashKnownHosts) e importazione da `~/.ssh/known_hosts`. Su chiave
cambiata, sessioni e tunnel mostrano un avviso con il nuovo fingerprint e "Rimuovi la chiave
salvata e riconnetti". Le chiavi accettate prima di questa versione non hanno data.

### 5. Snippet e cronologia comandi per host — COMPLETATO
Libreria di comandi con variabili (`${host}`, `${user}`, `${path}`), invio alla sessione
attiva o a tutte quelle selezionate; cronologia dei comandi digitati per host con “riesegui”;
comando di avvio automatico per connessione.

**Perché:** si integra con il broadcast esistente e trasforma un gestore di sessioni in uno
strumento operativo. Riduce errori su comandi ripetuti.

**Sforzo:** S/M.

Stato: pannello Snippet (nel vault) con `${host}`, `${user}`, `${port}`, `${name}` e variabili
libere chieste all'invio; invio alla sessione attiva o alle sessioni incluse nella
trasmissione, con o senza Invio. Pannello Cronologia per connessione (ultimi 200 comandi, nel
vault): la riga viene letta dallo schermo all'Invio, quindi le password non mostrate non
vengono mai registrate; esclusi i programmi a schermo intero, le righe senza prompt e i
comandi preceduti da uno spazio. Comando all'avvio per connessione (`ssh -t host 'cmd; exec
$SHELL -l'`). Snippet anche nella palette Ctrl+K (inviati alla sessione attiva).

### 6. Trasferimento file completo, non solo copia — COMPLETATO
Crea cartella, rinomina, elimina, permessi; drag & drop tra i due pannelli; ripresa/retry
dopo interruzione; coda con trasferimenti paralleli; modifica di un file remoto con editor
locale e upload al salvataggio; segnalibri.

**Perché:** la finestra attuale sa navigare e copiare, ma per gestire file remoti serve ancora
il terminale. Le operazioni CRUD e il drag & drop sono ciò che la rende uno strumento
quotidiano.

**Sforzo:** M/L.

Stato: finestra non modale con una connessione per la navigazione e una per ogni trasferimento
parallelo (1–4); coda con avanzamento per elemento, annulla/riprova/rimuovi; lettura e scrittura
in pipeline (16 richieste da 64 KB in volo); download su `.part` e ripresa da dove si erano
fermati, riprova automatica (3 tentativi) sulle cadute di connessione. Nuova cartella, rinomina,
elimina (ricorsivo, senza seguire i link; in locale nel cestino) e permessi con dialogo
rwx/ottale; drag & drop tra i pannelli e da Esplora file; modifica remota con il programma
associato e invio a ogni salvataggio; segnalibri locali e remoti (questi nel vault).
Resta: conferma di sovrascrittura dei file già esistenti.

### 20. Importazione da MobaXterm e PuTTY — IN CORSO
Import delle sessioni SSH da `MobaXterm.ini`/`.mxtsessions` (cartelle, chiavi, jump host,
X11) e dal registro di PuTTY (tunnel compresi), con il dialogo dell'import selettivo; avviso
per le chiavi `.ppk` e per i tipi di sessione non ancora supportati.

**Perché:** senza import chi viene da MobaXterm deve ricopiare decine di sessioni a mano; è
la barriera d'ingresso più alta per gli utenti Windows.

**Sforzo:** S/M.

Stato: PuTTY fatto (Archivio › Altri client › Importa da PuTTY), dal registro di questo
computer o da un file `.reg` esportato con regedit (UTF-16 o ANSI, anche su Linux). Host,
`utente@host`, porta, chiave, comando remoto, port forwarding `L`/`R`/`D` con indirizzo di
ascolto, proxy SSH (anche tramite il nome di un'altra sessione) come jump host; host già presenti
aggiornati, saltati o copiati con il dialogo dell'import selettivo, che ora è comune a tutte le
sorgenti. Avvisi raggruppati per protocolli non SSH, sessioni senza host o utente, chiavi
`.ppk`, altri proxy, forwarding non riconosciuti; X11, agent, compressione e keepalive
importati nelle opzioni SSH (punto 21). Senza chiave
l'autenticazione è a password, chiesta alla prima connessione. Test con un `.reg` di esempio e
lettura del registro reale. Resta MobaXterm: il formato delle sessioni non è documentato e serve
un file di esempio per non scrivere il parser a memoria.

### 21. Opzioni SSH avanzate per connessione — COMPLETATO
Compressione, agent forwarding, X11 forwarding (`-X`/`-Y`, `DISPLAY` verso un X server
esterno su Windows), keepalive e opzioni `-o` libere con una lista di opzioni vietate
(`ProxyCommand`, `LocalCommand`, `KnownHostsCommand`…).

**Perché:** oggi le opzioni sono fisse; X11 e agent forwarding sono d'uso comune in
MobaXterm e mancano del tutto.

**Sforzo:** S. Formato del vault versione 4.

Stato: gruppo "Opzioni SSH" nella scheda Rete. Compressione ovunque (terminale, tunnel,
comandi, trasferimento file); agent forwarding nel terminale e nei comandi, con avviso sul
rischio; X11 solo nel terminale, con `DISPLAY=localhost:0.0` su Windows (impostazione
`ssh/x11Display`) e avviso nella barra di stato se nessun X server è in ascolto; keepalive
0–3600 s (0 = disattivato), valido anche per i jump host. Opzioni libere una per riga,
normalizzate in `Chiave=valore`; rifiutate quelle che eseguono programmi o caricano librerie
(`ProxyCommand`, `LocalCommand`, `PermitLocalCommand`, `KnownHostsCommand`, `PKCS11Provider`,
`SecurityKeyProvider`, `Match`, `Include`) e quelle gestite dall'app (host, utente, porta,
`ProxyJump`, verifica delle chiavi host, `RemoteCommand`), sia nel dialogo sia alla costruzione
del comando, così un archivio importato non le può usare. Import ed export di `~/.ssh/config`
(`Compression`, `ForwardAgent`, `ForwardX11`, `ForwardX11Trusted`, `ServerAliveInterval` e le
opzioni libere) e import da PuTTY (X11, agent, compressione, keepalive). Test degli argomenti
per modalità e prova con ssh.exe di Windows contro un container OpenSSH: X11 accettato dal server
e opzione libera recapitata. Il caricamento delle chiavi del vault in ssh-agent resta escluso
(l'agent di Windows le salva in modo persistente).

### 22. Pannello file agganciato alla sessione — FATTO
Pannello "File" che mostra il lato remoto della sessione attiva e la segue; in seconda fase
"segui la cartella del terminale" tramite OSC 7 (patch qtermwidget 0004).

**Perché:** è il modo in cui chi usa MobaXterm lavora con i file: terminale e file insieme,
senza aprire una finestra separata.

**Sforzo:** M/L.

Stato: FATTO. Fase A: invece di estrarre il pannello remoto, `FileTransferDialog` ha una
modalità pannello (stessa coda parallela, ripresa, operazioni sui file, modifica remota e
segnalibri, con il solo lato remoto) ospitata nel dock "File" (Visualizza › Pannelli). Segue la sessione attiva con un pannello per connessione; le connessioni
SFTP si aprono solo con il dock visibile e si chiudono con l'ultima sessione della connessione o
al blocco. Riga "Ricevi in" (predefinita: Download, ricordata), doppio clic per ricevere,
trascinamento da Esplora file e "Invia file qui…" (anche nella finestra classica) per inviare.
Prova facoltativa in `test_session` contro un container OpenSSH: elenco della home e ricezione
di un file. Fase B fatta: qtermwidget interpretava già OSC 7 ma, per un host diverso dal PC,
riportava la cartella locale; la patch 0004 (`reportedWorkingUrl()`, rilevata da CMake come le
altre) dà l'URL ricevuto. Opzione per connessione "Il pannello File segue la cartella del
terminale" (scheda Terminale, gruppo Comando all'avvio): il comando remoto esporta un
`PROMPT_COMMAND` che emette OSC 7 (con `%`, `#` e `?` codificati) e poi apre la shell di login,
quindi nulla viene digitato a vista. Per bash e zsh l'hook è installato dopo i file di avvio
dell'utente (bash con un `--rcfile` temporaneo che carica gli stessi file di una shell di login,
zsh con uno `ZDOTDIR` temporaneo e un hook `precmd`; entrambi si cancellano all'avvio), così un
`.bashrc` che riassegna `PROMPT_COMMAND` non lo perde; le altre shell hanno solo il
`PROMPT_COMMAND` esportato, e anche le shell che emettono OSC 7 da sé sono seguite. Pulsante "Segui" nel pannello (attivo per default): il lato remoto va nella cartella
della shell, anche all'apertura del pannello e passando da una finestra all'altra della stessa
connessione; le cartelle che SFTP non riesce a leggere compaiono solo nella riga di stato. Il primo
host che comunica la cartella è quello della sessione: un ssh annidato verso un altro host non
sposta il pannello. Dentro tmux (3.3 o successivo) l'hook passa dal passthrough di tmux e lo
attiva solo per il proprio riquadro; l'opzione di sessione `default-command` fa partire anche le
finestre aperte dopo dallo stesso script.
Se la sessione in primo piano non comunica la cartella ed è stata aperta senza l'opzione, il
pannello spiega cosa fare. Prova in `test_session` contro un container con bash: cartella con
spazio, `#` e `?`, cartella non leggibile senza finestre di errore, "Segui" spento, tmux con
una seconda finestra.

## Priorità media

### 7. Tunnel completi e gestiti come servizi — COMPLETATO
`-R` remoto e `-D` SOCKS dinamico; stato per tunnel (attivo/errore), riavvio automatico,
avvio senza aprire un terminale, indicatore nella tray.

**Perché:** oggi esistono solo tunnel locali `-L` creati all'avvio della sessione. Chi
sviluppa usa continuamente SOCKS e reverse tunnel.

**Sforzo:** M.

Stato: tipi `-L`/`-R`/`-D` per tunnel (archivi esistenti letti come `-L`); pannello Tunnel con
i tunnel delle sessioni e dei servizi; "Avvia tunnel" esegue `ssh -N -o ExitOnForwardFailure=yes`
senza terminale, con stato in avvio/attivo/riconnessione/errore ricavato dall'output di `ssh -v`
e dalla tabella dei socket, riavvio automatico con attesa crescente (5–60 s) e stop sugli errori
di autenticazione o di chiave host. I servizi restano attivi con l'archivio bloccato.
Icona nella tray con lo stato complessivo (verde/arancio/rosso), menu con i tunnel
(riavvia/ferma), notifiche di interruzione, errore e ripristino; chiudendo la finestra con
tunnel attivi l'app resta nella tray (disattivabile), Esci la chiude davvero.
Avvio automatico: opzione per connessione "Avvia questi tunnel in background all'apertura
dell'app"; i servizi partono al primo sblocco dell'archivio di ogni esecuzione (non di nuovo
dopo un blocco, per non riavviare quelli fermati a mano), senza alzare il pannello Tunnel, con
gli errori nella barra di stato e in una notifica.

### 8. Registrazione e audit delle sessioni — COMPLETATO
Log in formato asciicast (o testo con timestamp), cifrati nel vault o su file con policy per
host; replay; redazione di pattern sensibili; esportazione.

**Perché:** serve per diagnosi, passaggio di consegne e compliance; si sposa con l'architettura
del vault. In MobaXterm il log automatico è tra le funzioni più usate.

**Sforzo:** M. In due fasi: prima "Salva output" e log automatico in testo per connessione
(S), poi asciicast, replay, cifratura e redazione.

Stato: fase 1 fatta. "Registra su file" (ribbon Sessioni › Registrazione e menu del terminale)
avvia o ferma il log della sessione attiva; opzione per connessione "Registra le sessioni su
file" e impostazione "Registra tutte le sessioni"; cartella configurabile (predefinita
Documenti/SSH Manager/logs, o `logs` accanto all'eseguibile in modalità portabile). Un file per
sessione, `<data>_<nome>.log`, leggibile solo dall'utente, con data e ora per riga, intestazione
e motivo della fine. Il filtro (`sessionlog.cpp`) toglie colori e sequenze di controllo anche
spezzate tra un pezzo di output e l'altro, applica `\r`, backspace e cancellazione di riga (le
barre di avanzamento restano solo nello stato finale) e non registra i programmi a schermo
intero. "Salva output…" scrive cronologia e schermo in un file di testo. Indicatore "REC" nella
barra della sessione. Verificato con `tests/test_session.cpp` su un terminale vero (ConPTY e
shell locale): log dell'intera sessione con chiusura, avvio e stop a sessione in corso, "Salva
output". Regole: "Registra sempre i tag" (per esempio *produzione*) e conservazione in giorni
(predefinita: per sempre, per non cancellare nulla senza una scelta esplicita); all'avvio e al
cambio dell'impostazione vengono eliminati solo i log di SSH Manager scaduti, riconosciuti dal
nome, mai altri file della cartella. La fase 2 (cifratura, asciicast, oscuramento) è il
punto 28, a priorità più bassa.

### 24. Profili di shell locale — COMPLETATO
Terminale locale con `cmd`, PowerShell, `pwsh`, le distribuzioni WSL e Git Bash su Windows;
le shell di `/etc/shells` su Linux; shell predefinita e voci nella palette.

**Perché:** oggi il terminale locale è solo `cmd.exe`; MobaXterm offre WSL e PowerShell.

**Sforzo:** S.

Stato: `localshells.cpp` rileva Prompt dei comandi, Windows PowerShell, PowerShell 7, una voce
per distribuzione WSL (`wsl --list --quiet`, senza quelle di Docker Desktop) e Git Bash; su
Linux la shell di login e quelle di `/etc/shells`. Rilevamento al primo uso, poi in cache
("Rileva di nuovo le shell"). La freccia del pulsante Terminale locale elenca le shell e la
shell predefinita (`Ctrl+Shift+T`, all'inizio il Prompt dei comandi come prima); ogni shell è
anche nella palette. Test: ogni shell rilevata viene avviata nel terminale vero
(`test_session`).

### 25. Console seriale e Telnet
Tipo di connessione SSH/Telnet/Seriale; l'eseguibile in modalità helper fa da ponte fra la
PTY del terminale e la porta seriale (Qt SerialPort) o un client Telnet minimo (RFC 854,
NAWS).

**Perché:** i tecnici di rete usano MobaXterm anche per le console degli apparati.

**Sforzo:** M.

### 9. Interoperabilità OpenSSH: import `~/.ssh/config`, chiavi, `ssh-copy-id` — COMPLETATO
Import di `Host`, `HostName`, `User`, `Port`, `ProxyJump`, `IdentityFile`; generazione chiavi
ed25519; pulsante “copia chiave pubblica sull'host”; export verso config OpenSSH.

**Perché:** oggi l'inserimento è manuale e chi ha già un `~/.ssh/config` deve ricopiare tutto.
L'import abbatte la barriera d'ingresso.

**Sforzo:** S/M.

Stato: Archivio > OpenSSH. Import di `~/.ssh/config` con la stessa risoluzione di ssh (primo
valore vince, `Host *` e jolly come valori predefiniti, `Include`), IdentityFile con `~`/`%d`/
`%h`/`%r`, ProxyJump (anche a più salti, i salti letterali diventano connessioni),
Local/Remote/DynamicForward come tunnel; scelta di cosa importare e dove con lo stesso dialogo
dell'import selettivo, e host già presenti (stessi host, utente, porta) aggiornati, saltati o
copiati; avvisi per ProxyCommand e catene non rappresentabili. Export in blocchi `Host` (con
ProxyJump e forward) da copiare o salvare. "Genera chiave SSH" (ed25519 o RSA 4096 con
ssh-keygen, passphrase facoltativa) che può impostarla sulla connessione e installarla
sull'host; "Copia la chiave pubblica sull'host" come ssh-copy-id: la chiave passa su stdin a uno
script `sh` che non la duplica in `authorized_keys`, poi propone di accedere con quella chiave.
`Match` non viene valutato.

### 10. Fine sessione e notifiche ben gestite — COMPLETATO
Exit code e motivo della disconnessione, pulsante “Riconnetti”, notifica desktop per sessioni
lunghe o tunnel caduti, indicatore di raggiungibilità host nell'albero.

**Perché:** oggi la sessione finita mostra solo “sessione terminata”. Sapere perché è finita e
poter ripartire con un clic evita di accorgersi tardi di un tunnel morto.

**Sforzo:** S/M.

Stato: barra di fine sessione con motivo leggibile (dai messaggi di ssh), riga originale, codice
di uscita e durata, pulsanti Riconnetti (stessa posizione, credenziali rilette dal vault) e
Chiudi; la finestra "exited unexpectedly" di qtermwidget è disattivata (patch 0003). Notifica
desktop quando una sessione cade e non è in primo piano; opzione per sessione "Avvisami quando
l'output si ferma" per i comandi lunghi; i tunnel caduti erano già notificati (punto 7).
Raggiungibilità: pallino verde/rosso nell'albero con latenza e versione del server, verifica
manuale per host e verifica periodica (5 min) disattivata per default perché finisce nei log del
server; gli host dietro jump host non vengono verificati.

### 11. Esecuzione batch su host selezionati — COMPLETATO
Selezione multipla nell'albero, comando da eseguire su tutti, output aggregato per host con
exit code, salvataggio del risultato.

**Perché:** il broadcast è interattivo e non permette di lanciare un comando su un sottoinsieme
raccogliendone l'esito.

**Sforzo:** M.

Stato: selezione multipla nell'albero (una cartella vale per tutti i suoi host); finestra con
elenco di host spuntabili, comando o snippet con variabili per host, parallelismo e timeout;
per ogni host stato, codice di uscita, durata, stdout e stderr; riesegui sui non riusciti,
salvataggio in testo o JSON. Esecuzione `ssh -T` con la stessa autenticazione delle sessioni.

### 12. Dashboard di salute dell'host — COMPLETATO
Pannello con load, memoria, disco, uptime, servizi systemd falliti e processi principali, letto
via una singola esecuzione SSH o riusando la sessione.

**Perché:** evita di aprire cinque terminali per capire cosa sta succedendo, senza agent remoti.

**Sforzo:** M.

Stato: "Stato dell'host" esegue uno script POSIX in sola lettura con `sh -s` (una sola
connessione) e mostra sistema, uptime, carico rispetto ai core, memoria e swap, dischi con uso
colorato, unità systemd fallite e processi più attivi; aggiornamento manuale o ogni 30 s. Le
sezioni il cui strumento manca sul server restano vuote senza errori.

## Priorità più bassa, ma con valore reale

### 13. Sicurezza locale più comoda
Sblocco tramite keyring di sistema/screen lock (DBus), secondo fattore con file chiave o FIDO2,
svuotamento automatico degli appunti, blocco alla sospensione, policy “blocca l'interfaccia ma
mantieni le sessioni”.

**Perché:** il vault è solido a riposo, ma se l'esperienza è scomoda l'utente sceglie password
deboli o disabilita il blocco.

**Sforzo:** M.

### 14. Terminale diviso, finestre staccabili e multi-monitor — FATTO
Più sessioni affiancate nella stessa scheda (orizzontale, verticale, 2×2); spostare una
sessione in una finestra di primo livello, ricordare geometria e schermo, layout persistente;
schermo intero.

**Perché:** l'MDI è ottimo su un monitor, limitante su due; la divisione in riquadri è una
funzione quotidiana di MobaXterm.

**Sforzo:** M. Serve un contenitore intermedio fra `QMdiSubWindow` e `SessionView`.

Stato: FATTO, in tre passi (schermo intero, stacca e riaggancia, terminale diviso). 1)
Schermo intero, fatto: F11 o Visualizza › Finestra attiva. Nasconde ribbon, pannelli, barra di
stato e schede e lascia la sessione attiva sull'intero schermo; nella vista a finestre la
sottofinestra perde la barra del titolo e anche quella raggiunta con Ctrl+PgUp/PgDn occupa tutta
l'area. All'uscita tornano pannelli, stato della finestra, posizione e stato di ogni sottofinestra.
Si esce solo con F11 (Esc resta al terminale per vim, less...); un avviso lo ricorda all'ingresso.
Esce da solo al blocco dell'archivio, alla chiusura dell'app (il layout salvato è quello normale)
e quando si chiude l'ultima sessione. Verificata con un programma di prova la parte MDI
(geometrie e stati ripristinati, cornice tolta e rimessa). 2) Stacca e riaggancia, fatto:
"Stacca in una finestra separata" (Visualizza › Finestra attiva, menu del terminale,
Ctrl+Shift+D) sposta la sessione in una finestra di primo livello (`DetachedWindow`, con voce
nella barra delle applicazioni) senza riavviare ssh; lo stesso comando la riaggancia come finestra
o scheda. Posizione, dimensione e schermo sono ricordati per connessione; F11 lì mette a schermo
intero quella finestra. Chiudere la finestra chiude la sessione, come una sottofinestra. La
sessione staccata è quella attiva quando la sua finestra lo è, e resta l'obiettivo della ribbon
(Riaggancia, Registra...) finché non si clicca una sessione dell'area principale o ci si passa con
Ctrl+PgUp/PgDn o dall'elenco; tutte le scorciatoie della finestra principale (tranne F11, che lì
mette a schermo intero la finestra staccata) funzionano anche da lì; resta "in vista" (niente indicatore di
attività) finché la finestra è visibile. Riconnetti la riporta nella stessa finestra; blocco e
uscita chiudono anche le finestre staccate. Le sessioni riaperte all'avvio tornano nell'area
principale. Test in `test_session`: stessa shell (stesso PID) che risponde da staccata e da
riagganciata, sessione chiusa con la finestra. 3) Terminale diviso, fatto: "Dividi affiancando"
(Alt+Shift+Destra) e "Dividi sotto" (Alt+Shift+Giù), in Visualizza › Dividi e nel menu del
terminale, aprono un'altra sessione della stessa connessione (credenziali nuove; con tmux una
nuova sessione tmux) accanto a quella attiva, nella stessa finestra o scheda: un albero di
`QSplitter` (`SplitHost`), usato solo quando serve. Il riquadro con il focus è la sessione attiva
(ribbon, pannello File, cronologia) ed è bordato col colore d'accento; il titolo della finestra è
il suo. Ctrl+Shift+W chiude solo il riquadro attivo e i divisori vuoti si ricompattano; con un solo
riquadro la sessione torna a essere la finestra. Chiudere la finestra chiude tutti i riquadri.
Riconnetti rimette la nuova sessione nello stesso riquadro; "Stacca" porta fuori solo quel
riquadro. La griglia 2×2 si ottiene dividendo due volte; la trasmissione resta com'era; le
divisioni non vengono ricordate alla riapertura. Test in `test_session` con shell vere: posizione
dei riquadri, risposta di tutte le shell, chiusura con ricompattamento, sostituzione, ritorno a
sessione singola con lo stesso processo, chiusura della finestra.

### 23. Desktop remoto e VNC attraverso un tunnel
Tipi di connessione RDP e VNC che aprono un tunnel `-L` su una porta libera e avviano
`mstsc` o il viewer configurato; il tunnel si chiude con il client.

**Perché:** copre l'uso di MobaXterm per RDP/VNC dietro un bastion senza integrare FreeRDP.

**Sforzo:** S/M.

### 26. Barra di monitoraggio sotto la sessione — FATTO
Barra facoltativa con carico, CPU, RAM, disco e rete, alimentata da una sola connessione
`ssh -T` aperta per tutta la sessione (Windows OpenSSH non ha ControlMaster).

**Perché:** equivalente della barra di MobaXterm, riusa il parser dello stato dell'host.

**Sforzo:** M.

Stato: FATTO. "Barra di monitoraggio" (Sessioni › Terminale, anche nella palette; spenta per
default) mostra sotto ogni sessione SSH CPU, carico, RAM, disco della root, rete e utenti, con
i colori di avviso. Un `ssh -T … sh -s` per sessione esegue un ciclo POSIX (`monitor.cpp`) che
ogni 5 s stampa un blocco; CPU e rete si calcolano dalle differenze fra due campioni, i valori
che il sistema non fornisce vengono omessi. Il piano è costruito con le stesse credenziali appena
risolte per la sessione (anche una password digitata nel dialogo) e parte 4 s dopo, a login
avvenuto; la connessione di monitoraggio non chiede mai la chiave host (`StrictHostKeyChecking=yes`:
se non è ancora accettata riprova dopo 15 s), dopo una caduta riprova ogni 30 s, dopo un accesso
negato si ferma, così nessuna richiesta di password si ripete. Non parte con il codice di verifica
chiesto a mano (anche su un jump host). Attivandola con sessioni già aperte la barra compare in
quelle con credenziali salvate. Si ferma con la sessione. Test: parsing, calcolo e testo in
`test_core`; in `test_session` contro un container la barra mostra i valori dopo due campioni e si
ferma all'uscita. Corretto insieme: "Chiudi" nella barra di fine sessione ora chiude solo quella
sessione anche in una finestra divisa e funziona nelle finestre staccate.

### 27. Evidenziazione di parole chiave nel terminale — FATTO
Regole espressione regolare → colore, con valori predefiniti per error/warning/ok; richiede
una patch qtermwidget 0005 facoltativa.

**Perché:** rende leggibili log e output lunghi; presente in MobaXterm.

**Sforzo:** M.

Stato: FATTO. Patch qtermwidget 0005 (`setHighlightRules()`, rilevata da CMake): un
`HighlightFilter` trova le corrispondenze sullo schermo e nella cronologia, e il loro colore
sostituisce quello del testo solo nel disegno, quindi copia, ricerca e log restano identici e i
link evidenziati restano cliccabili. "Evidenzia parole chiave" (Sessioni › Evidenziazione, attivo
per default, anche nella palette) vale per tutte le sessioni; "Regole di evidenziazione…" apre
l'editor: espressione, colore, maiuscole sì/no, attiva sì/no, ordine (vale la regola più in
basso), ritorno alle predefinite; le espressioni non valide o che corrispondono al testo vuoto
vengono segnalate e rifiutate. Predefinite, a parole intere: errori in rosso (error, failed,
refused, denied, fatal...), avvisi in ambra (warning, deprecated, timeout...), esiti positivi in
verde (ok, success, passed, done, "active (running)"). Regole nelle impostazioni
(`highlight/rules`). Test: regole, salvataggio e validazione in `test_core` (ha trovato che
"active (running)" non veniva riconosciuto per via di `\b` dopo la parentesi); in `test_session` il
terminale disegnato ha il colore della regola solo sulla parola, e lo perde togliendo le regole.
Non fatte: regole per singola connessione.

### 15. Internazionalizzazione e accessibilità dell'app principale — IN CORSO
Risorse IT/EN, navigazione completa da tastiera, nomi accessibili e contrasto adeguato.

**Perché:** intervento relativamente economico che allarga il pubblico e migliora la qualità
percepita.

**Sforzo:** S/M.

Stato: traduzioni IT/EN (`translations/*.ts`, compilate nelle risorse) e traduzioni di Qt per i
dialoghi standard; lingua scelta da Visualizza > Aspetto > Lingua (sistema/italiano/inglese),
applicata al riavvio. Tema chiaro/scuro con contrasto curato (vedi "Fatto fuori roadmap").
Resta: navigazione completa da tastiera, nomi accessibili, cambio lingua senza riavvio.

### 16. Packaging, CI e test automatici — IN PARTE
PKGBUILD per Arch/Manjaro, AppImage o Flatpak, GitHub Actions con build headless, test del
vault e del parser SFTP, ASan/UBSan.

**Perché:** il codice contiene crypto e un parser di protocollo scritto a mano: sono le parti
in cui una regressione silenziosa costa cara.

**Sforzo:** M.

Stato: packaging Windows con `packaging/windows/package.ps1` (build Release, `windeployqt`,
licenze, verifica delle DLL e dell'avvio dal pacchetto, zip portabile, installer Inno Setup
facoltativo) e icona/versione nell'eseguibile; rilasci 1.0.0, 1.1.0, 1.2.0 e 1.2.1 (solo zip). Test automatici
con QtTest e ctest, compilati quando Qt Test è disponibile: `test_core` (TOTP, helper askpass,
filtro dei log, backup del vault, comandi ssh, tmux e OSC 7, riapertura delle sessioni, barra di
monitoraggio, regole di evidenziazione, lettura delle chiavi per il controllo credenziali) e
`test_session` su terminali veri (log, stacca/riaggancia, terminale diviso, scorciatoie, palette,
evidenziazione disegnata, dialogo del controllo), con prove facoltative contro un container
OpenSSH (pannello File, tmux, cartella seguita, monitoraggio, caduta di rete). Restano i pacchetti
Linux, la CI e i test del parser SFTP.

### 17. Rifinitura del terminale — COMPLETATO
Ricerca nello scrollback (da verificare rispetto a quanto già offre QTermWidget), link/IP
cliccabili, copia alla selezione, indicatore di attività/bell per sessione, tema chiaro
coerente.

**Perché:** sono piccoli attriti quotidiani; insieme fanno sembrare l'app molto più curata.

**Sforzo:** S/M.

Stato: ricerca con la barra di QTermWidget (Ctrl+Shift+F o menu); link aperti con Ctrl+clic e
da "Apri link" (prima non succedeva nulla); un host o IP selezionato offre "Connessione rapida
a…"; copia alla selezione come opzione; pallino blu (nuovo output) o arancio (campanello) nel
pannello Sessioni e nel titolo di finestra/scheda per le sessioni in secondo piano, con
lampeggio nella barra delle applicazioni al campanello; tema Sistema/Chiaro/Scuro
(Visualizza > Aspetto) applicato dal vivo, e schema terminale "Automatico" (predefinito per le
nuove connessioni) che segue il tema.

### 18. Backup versionato, sincronizzazione e igiene del vault — FATTO
Backup cifrati automatici con rotazione, sincronizzazione opzionale via cartella/cloud
dell'utente, merge in importazione; audit di password/chiavi vecchie o duplicate, fingerprint
delle chiavi.

**Perché:** la perdita o la corruzione del vault significa perdere tutte le credenziali; oggi
l'export è manuale.

**Sforzo:** M.

Stato: backup automatici (`vaultbackup.cpp`), attivi per default: copia del file del vault,
già cifrato, al primo salvataggio di ogni giorno (la versione che sta per essere sostituita) e
sempre prima di importazioni e cambio della master password; saltata se identica all'ultima.
Rotazione sugli ultimi N (default 10), cartella predefinita `backups/` accanto al vault o una
cartella a scelta, anche sincronizzata (OneDrive, Nextcloud). Archivio › Dati › "Backup automatici
e ripristino…": impostazioni, elenco, "Backup ora" e ripristino, che verifica la password del
backup e il contenuto prima di toccare qualcosa, salva una copia dell'archivio attuale e lo
riapre. Il merge in importazione c'era già (punto 19). Test con un vault reale: backup solo
quando dovuti e cambiati, rotazione, ordine anche nello stesso secondo, ripristino apribile con
la sua password. Audit delle credenziali, fatto: Archivio › Sicurezza › "Controllo
credenziali…" (anche nella palette) elenca, dal più grave, password molto corte o deboli, riusate
su più connessioni, non cambiate da più di un anno o salvate ma non usate (accesso con chiave o
agent); file chiave mancanti o illeggibili, accesso a chiave senza chiave, chiavi DSA o RSA corte,
chiavi su disco senza passphrase, stessa chiave in più connessioni. La scheda "Chiavi" mostra tipo,
lunghezza, impronta SHA256 (come `ssh-keygen -l`), passphrase sì/no e connessioni che la usano;
doppio clic su un problema apre la connessione. Nessun segreto viene mostrato. Le chiavi si leggono
nell'app (`credaudit.cpp`): il formato OpenSSH tiene la chiave pubblica in chiaro anche con la
passphrase, il formato PEM dà tipo e protezione dall'intestazione, lunghezza con OpenSSL e impronta
dal `.pub`; niente viene chiesto e nessun programma avviato. La data della password
(`passwordChanged` nel vault) si registra da ora a ogni modifica; quelle senza data sono contate a
parte. Test: chiavi generate con il vero `ssh-keygen` (Ed25519 con e senza passphrase, RSA 1024,
RSA PEM con e senza passphrase) con impronte identiche a `ssh-keygen -l`; un archivio con ogni tipo
di problema; nessun segreto nel rapporto. Corretto insieme: modificando una connessione si perdevano
i segnalibri remoti.

### 28. Registrazione avanzata delle sessioni
Log cifrati con la chiave del vault e consultabili ad archivio sbloccato; formato asciicast con
riproduzione; oscuramento di schemi sensibili (token, `password=`); esportazione.

**Perché:** serve per audit e compliance. Senza un requisito esplicito il costo non si
giustifica: la cifratura toglie la possibilità di aprire e cercare i log con altri strumenti,
l'oscuramento è solo "best effort" e il testo con data e ora basta per la diagnosi.

**Sforzo:** M.

### 19. Esportazione e importazione selettiva delle connessioni — COMPLETATO
Scegliere quali connessioni/cartelle esportare in un file cifrato da passare a un collega, con o
senza credenziali; in importazione scegliere cosa aggiungere, dove, e come trattare le
connessioni già presenti, invece di sostituire l'intero archivio.

**Perché:** oggi export e import riguardano tutto l'archivio, credenziali comprese: per
condividere qualche host con un altro tecnico bisogna dargli tutto o ricopiare a mano.

**Sforzo:** S/M.

## Fatto fuori roadmap

- **Port Windows** (prima tra le idee sconsigliate): build MinGW, QTermWidget con ConPTY
  (patch in `patches/qtermwidget`), askpass e OpenSSH di Windows.
- **Ribbon riorganizzata** (dicembre 2026): quattro schede per oggetto (Connessioni, Sessioni,
  Visualizza, Archivio) larghe 380–750 px invece di 1080–1390, quindi niente scorrimento a
  1000 px. Preferenze in una finestra *Impostazioni* (Ctrl+,; `settingsdialog.cpp`, legata alle
  azioni esistenti): tema, lingua, barra del titolo, riapertura, riconnessione, monitoraggio,
  evidenziazione e regole, log, raggiungibilità, strumenti esterni, blocco automatico. Comandi
  rari in menu (Gestisci, Disponi, Pannelli, Tema, Importa, Esporta, Backup). Tolti doppioni e
  residui: Salva (l'archivio si salva da solo), Vai a… (campo "Cerca o connetti… Ctrl+K" nella
  riga delle schede), Navigazione, i pannelli ripetuti, la scheda Aiuto (pulsante "?" con
  Informazioni e l'elenco delle scorciatoie); Blocca e Sblocca sono un solo pulsante. Ribbon
  richiudibile (Ctrl+F1 o doppio clic su una scheda): resta la sola riga delle schede, 33 px
  con la barra integrata; un clic su una scheda ne apre i comandi sopra il contenuto, senza
  ridimensionare i terminali. Tutti i comandi restano nella palette.
- **Interfaccia:** ribbon a schede con gruppi compatti; vista a schede oltre a quella MDI;
  pannelli agganciabili con posizione/dimensione salvate e "Ripristina layout"; icona nella
  tray; tema Sistema/Chiaro/Scuro in stile Microsoft 365 (Fusion + QSS, cambio dal vivo); tema e
  lingua in menu a tendina. Su Windows barra del titolo integrata nella riga delle schede della
  ribbon (`windowchrome.cpp`, Visualizza › Aspetto, attiva per default): si toglie solo la
  didascalia in `WM_NCCALCSIZE`, come Windows Terminal, quindi bordi, ombra, angoli arrotondati,
  Snap, layout di Snap sul pulsante ingrandisci e menu di sistema restano nativi. Scartato
  `Qt::ExpandedClientAreaHint` di Qt 6.10 (ridimensiona dentro l'area client, riconosce la
  didascalia con un clic sintetico, margini sfasati di 2 px). Le finestre staccate tengono la
  barra di Windows. Su macOS (Qt 6.9+, `macwindowchrome.cpp`, non provata su un Mac) le schede
  stanno nella barra del titolo trasparente accanto ai pulsanti di macOS
  (`Qt::ExpandedClientAreaHint`), con spazio riservato a sinistra, spostamento della finestra
  dalle parti vuote e zoom con il doppio clic; la logica comune è in `titlerow.cpp` e il test
  gira anche su Windows. Su Linux non prevista: su KDE e simili la barra la disegna il gestore
  di finestre e una barra propria stonerebbe.
- **Albero connessioni:** indicatore filtri attivi; colonne ridimensionabili e colonne opzionali
  Destinazione/Preferito (★)/Tag; ordinamento manuale con trascinamento (anche tra cartelle) o
  alfabetico naturale, e riordino alfabetico permanente dell'archivio; nuova cartella al livello
  principale cliccando nell'area vuota.
- **Terminale:** copia/incolla da menu e scorciatoie, "Pulisci terminale" funzionante su Windows.
- **Modalità portabile:** un `vault.db` accanto all'eseguibile ha la priorità; archivio,
  `known_hosts` e impostazioni (file `.ini`) restano nella cartella dell'app, i file temporanei
  delle sessioni sul PC locale. Un `vault.db` vuoto avvia la creazione di un nuovo archivio.
- **Jump host:** flag "Usa come jump host" per connessione; "Passa per" elenca solo quelle,
  in ordine alfabetico.
- **Strumenti esterni:** programmi lanciati su una connessione (ping, tracert, test porta, ftp,
  browser...) con variabili `${host}`/`${port}`/`${user}`/`${name}`, in una scheda terminale, in
  una finestra propria o come URL; salvati nelle impostazioni, non nel vault; dal menu del tasto
  destro e dalla palette.

## Idee che sconsiglio di affrontare ora

- **Plugin/scripting API:** moltiplica superficie di sicurezza e manutenzione senza un bisogno
  chiaro.
- **Supporto Mosh:** utile in nicchia, ma aggiunge un secondo canale di trasporto da gestire.
- **Provider cloud/SSO dedicati:** meglio prima consolidare l'interoperabilità OpenSSH.
- **Funzioni di MobaXterm fuori scopo:** X server integrato e XDMCP, RDP/VNC dentro la
  finestra, server di rete (TFTP, HTTP, NFS…), port scanner e cattura pacchetti, ambiente
  Cygwin, editor interno, registrazione di macro da tastiera (motivi in
  [docs/confronto-mobaxterm.md](docs/confronto-mobaxterm.md)).

## Sequenza consigliata

Completati: 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 17, 18, 19, 21, 22, 24, 26, 27; PuTTY del 20. Prossimi
passi, per milestone:

1. **M1 — Migrazione:** fatta, tranne l'import da MobaXterm (20), in attesa di un file di
   esempio.
2. **M2 — Compatibilità SSH:** fatta.
3. **Backup automatici e audit delle credenziali (18):** fatti.
4. **M3 — Lavoro quotidiano:** fatta: pannello file che segue la cartella del terminale (22)
   e sessioni persistenti (1: tmux, riconnessione automatica, riapertura all'avvio).
5. **M4 — Layout:** fatta: schermo intero, finestre staccabili e terminale diviso (14).
6. **M6 — Rifiniture** (anticipata rispetto a M5): barra di monitoraggio (26) ed evidenziazione
   (27) fatte; registrazione avanzata (28) solo se serve per audit.
7. **Rilascio 1.1.0:** fatto (zip portabile per Windows), README con schermate.
8. **Rilascio 1.2.0:** fatto: barra del titolo integrata, ribbon riorganizzata, Impostazioni;
   1.2.1 con le correzioni (pannello File con bash/zsh personalizzati, schede della ribbon compressa).
9. **M5 — Protocolli** (prossimo passo): seriale e Telnet (25), RDP/VNC via tunnel (23).
