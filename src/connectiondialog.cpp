#include "connectiondialog.h"

#include "crypto.h"
#include "sshcommand.h"
#include "terminaldialog.h"

#include <QAbstractItemView>
#include <QCheckBox>
#include <QCollator>
#include <QComboBox>
#include <QDateTime>
#include <QDialogButtonBox>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFontDatabase>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QItemSelectionModel>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QSet>
#include <QSpinBox>
#include <QTabWidget>
#include <QTableWidget>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>
#include <functional>

ConnectionDialog::ConnectionDialog(const ConnectionStore &store, QWidget *parent)
    : QDialog(parent), store_(store)
{
    setWindowTitle(tr("Connessione SSH"));
    setMinimumWidth(660);
    resize(760, 600);

    auto *layout = new QVBoxLayout(this);
    auto *tabs = new QTabWidget(this);

    auto *serverPage = new QWidget(tabs);
    auto *serverPageLayout = new QVBoxLayout(serverPage);
    auto *networkPage = new QWidget(tabs);
    auto *networkPageLayout = new QVBoxLayout(networkPage);
    auto *terminalPage = new QWidget(tabs);
    auto *terminalPageLayout = new QVBoxLayout(terminalPage);

    tabs->addTab(serverPage, tr("Server"));
    tabs->addTab(networkPage, tr("Rete"));
    tabs->addTab(terminalPage, tr("Terminale"));
    layout->addWidget(tabs, 1);

    auto *serverGroup = new QGroupBox(tr("Server"), this);
    auto *serverForm = new QFormLayout(serverGroup);
    name_ = new QLineEdit(serverGroup);
    name_->setPlaceholderText(tr("Nome visualizzato (opzionale)"));
    folder_ = new QComboBox(serverGroup);
    host_ = new QLineEdit(serverGroup);
    host_->setPlaceholderText(tr("host o indirizzo IP"));
    port_ = new QSpinBox(serverGroup);
    port_->setRange(1, 65535);
    port_->setValue(22);
    user_ = new QLineEdit(serverGroup);
    user_->setText(qEnvironmentVariable("USER"));
    serverForm->addRow(tr("Nome"), name_);
    serverForm->addRow(tr("Cartella"), folder_);
    serverForm->addRow(tr("Host"), host_);
    serverForm->addRow(tr("Porta"), port_);
    serverForm->addRow(tr("Utente"), user_);
    favorite_ = new QCheckBox(tr("Segna come preferito"), serverGroup);
    tags_ = new QLineEdit(serverGroup);
    tags_->setPlaceholderText(tr("tag separati da virgola, es. produzione, web"));
    jumpHost_ = new QCheckBox(tr("Usa come jump host"), serverGroup);
    jumpHost_->setToolTip(tr("Proponi questa connessione nell'elenco \"Passa per\" delle altre "
                             "connessioni."));
    auto *flagsRow = new QHBoxLayout;
    flagsRow->addWidget(favorite_);
    flagsRow->addSpacing(16);
    flagsRow->addWidget(jumpHost_);
    flagsRow->addStretch(1);
    serverForm->addRow(flagsRow);
    serverForm->addRow(tr("Tag"), tags_);
    serverPageLayout->addWidget(serverGroup);

    auto *authGroup = new QGroupBox(tr("Autenticazione"), this);
    authForm_ = new QFormLayout(authGroup);
    auth_ = new QComboBox(authGroup);
    auth_->addItem(tr("Password"), static_cast<int>(AuthType::Password));
    auth_->addItem(tr("Chiave SSH"), static_cast<int>(AuthType::KeyFile));
    auth_->addItem(tr("Agent SSH"), static_cast<int>(AuthType::Agent));
    authForm_->addRow(tr("Metodo"), auth_);

    auto *passwordWidget = new QWidget(authGroup);
    auto *passwordLayout = new QHBoxLayout(passwordWidget);
    passwordLayout->setContentsMargins(0, 0, 0, 0);
    password_ = new QLineEdit(passwordWidget);
    password_->setEchoMode(QLineEdit::Password);
    showPassword_ = new QCheckBox(tr("Mostra"), passwordWidget);
    passwordLayout->addWidget(password_, 1);
    passwordLayout->addWidget(showPassword_);
    passwordRow_ = passwordWidget;
    authForm_->addRow(tr("Password"), passwordWidget);

    auto *keyWidget = new QWidget(authGroup);
    auto *keyLayout = new QHBoxLayout(keyWidget);
    keyLayout->setContentsMargins(0, 0, 0, 0);
    keyPath_ = new QLineEdit(keyWidget);
    keyPath_->setPlaceholderText(tr("~/.ssh/id_ed25519"));
    auto *browseButton = new QPushButton(tr("Sfoglia…"), keyWidget);
    keyLayout->addWidget(keyPath_, 1);
    keyLayout->addWidget(browseButton);
    keyRow_ = keyWidget;
    authForm_->addRow(tr("Chiave privata"), keyWidget);

    auto *keyStatusWidget = new QWidget(authGroup);
    auto *keyStatusLayout = new QHBoxLayout(keyStatusWidget);
    keyStatusLayout->setContentsMargins(0, 0, 0, 0);
    keyStatus_ = new QLabel(keyStatusWidget);
    keyStatus_->setWordWrap(true);
    removeKeyButton_ = new QPushButton(tr("Rimuovi"), keyStatusWidget);
    auto *importKeyButton = new QPushButton(tr("Importa nel database…"), keyStatusWidget);
    keyStatusLayout->addWidget(keyStatus_, 1);
    keyStatusLayout->addWidget(importKeyButton);
    keyStatusLayout->addWidget(removeKeyButton_);
    keyStatusRow_ = keyStatusWidget;
    authForm_->addRow(tr("Chiave archiviata"), keyStatusWidget);

    passphrase_ = new QLineEdit(authGroup);
    passphrase_->setEchoMode(QLineEdit::Password);
    passphrase_->setPlaceholderText(tr("Passphrase della chiave (se presente)"));
    authForm_->addRow(tr("Passphrase"), passphrase_);

    auto *agentLabel = new QLabel(
        tr("Usa le chiavi già caricate in ssh-agent: nessun segreto viene salvato."), authGroup);
    agentLabel->setWordWrap(true);
    agentRow_ = agentLabel;
    authForm_->addRow(agentLabel);

    otp_ = new QComboBox(authGroup);
    otp_->addItem(tr("Nessuno"), int(OtpMode::None));
    otp_->addItem(tr("Chiedi il codice all'accesso"), int(OtpMode::Prompt));
    otp_->addItem(tr("Genera il codice TOTP"), int(OtpMode::Totp));
    otp_->setToolTip(tr("Per i server con autenticazione a due fattori (OTP, Duo, Google "
                        "Authenticator). Con chiave o agent permette al server di chiedere il "
                        "codice o la password dopo la chiave. Le richieste non riconosciute "
                        "vengono comunque mostrate in una finestra."));
    authForm_->addRow(tr("Secondo fattore"), otp_);

    auto *totpSecretWidget = new QWidget(authGroup);
    auto *totpSecretLayout = new QHBoxLayout(totpSecretWidget);
    totpSecretLayout->setContentsMargins(0, 0, 0, 0);
    totpSecret_ = new QLineEdit(totpSecretWidget);
    totpSecret_->setEchoMode(QLineEdit::Password);
    totpSecret_->setPlaceholderText(tr("chiave Base32 o URI otpauth:// del QR code"));
    auto *showTotp = new QCheckBox(tr("Mostra"), totpSecretWidget);
    totpSecretLayout->addWidget(totpSecret_, 1);
    totpSecretLayout->addWidget(showTotp);
    totpSecretRow_ = totpSecretWidget;
    authForm_->addRow(tr("Segreto TOTP"), totpSecretWidget);

    auto *totpParamsWidget = new QWidget(authGroup);
    auto *totpParamsLayout = new QHBoxLayout(totpParamsWidget);
    totpParamsLayout->setContentsMargins(0, 0, 0, 0);
    totpDigits_ = new QSpinBox(totpParamsWidget);
    totpDigits_->setRange(6, 8);
    totpDigits_->setValue(6);
    totpDigits_->setSuffix(tr(" cifre"));
    totpPeriod_ = new QSpinBox(totpParamsWidget);
    totpPeriod_->setRange(10, 300);
    totpPeriod_->setValue(30);
    totpPeriod_->setSuffix(tr(" s"));
    totpAlgorithm_ = new QComboBox(totpParamsWidget);
    totpAlgorithm_->addItems({QStringLiteral("SHA1"), QStringLiteral("SHA256"),
                              QStringLiteral("SHA512")});
    totpPreview_ = new QLabel(totpParamsWidget);
    totpPreview_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    totpParamsLayout->addWidget(totpDigits_);
    totpParamsLayout->addWidget(totpPeriod_);
    totpParamsLayout->addWidget(totpAlgorithm_);
    totpParamsLayout->addSpacing(12);
    totpParamsLayout->addWidget(totpPreview_, 1);
    totpParamsRow_ = totpParamsWidget;
    authForm_->addRow(tr("Parametri"), totpParamsWidget);

    totpTimer_ = new QTimer(this);
    totpTimer_->setInterval(1000);
    connect(totpTimer_, &QTimer::timeout, this, &ConnectionDialog::updateTotpPreview);
    connect(otp_, &QComboBox::currentIndexChanged, this, &ConnectionDialog::updateAuthRows);
    connect(showTotp, &QCheckBox::toggled, this, [this](bool shown) {
        totpSecret_->setEchoMode(shown ? QLineEdit::Normal : QLineEdit::Password);
    });
    connect(totpSecret_, &QLineEdit::editingFinished, this, &ConnectionDialog::readOtpAuthUri);
    connect(totpSecret_, &QLineEdit::textChanged, this, &ConnectionDialog::updateTotpPreview);
    connect(totpDigits_, &QSpinBox::valueChanged, this, &ConnectionDialog::updateTotpPreview);
    connect(totpPeriod_, &QSpinBox::valueChanged, this, &ConnectionDialog::updateTotpPreview);
    connect(totpAlgorithm_, &QComboBox::currentIndexChanged, this,
            &ConnectionDialog::updateTotpPreview);

    serverPageLayout->addWidget(authGroup);
    serverPageLayout->addStretch(1);

    auto *jumpGroup = new QGroupBox(tr("Jump host"), this);
    auto *jumpForm = new QFormLayout(jumpGroup);
    jump_ = new QComboBox(jumpGroup);
    jumpForm->addRow(tr("Passa per"), jump_);
    auto *jumpHint = new QLabel(
        tr("Il jump host può a sua volta avere un jump host. I tunnel vengono creati attraverso "
           "tutta la catena."),
        jumpGroup);
    jumpHint->setWordWrap(true);
    jumpForm->addRow(jumpHint);
    networkPageLayout->addWidget(jumpGroup);

    auto *sshGroup = new QGroupBox(tr("Opzioni SSH"), this);
    auto *sshForm = new QFormLayout(sshGroup);
    compression_ = new QCheckBox(tr("Compressione (-C)"), sshGroup);
    compression_->setToolTip(tr("Utile su collegamenti lenti; sulle reti veloci rallenta"));
    forwardAgent_ = new QCheckBox(tr("Inoltra l'agent SSH (-A)"), sshGroup);
    forwardAgent_->setToolTip(tr("Le chiavi dell'agent locale diventano utilizzabili dal server per "
                                 "collegarsi altrove. Attivalo solo su server di cui ti fidi: chi "
                                 "controlla il server può usare le tue chiavi finché sei collegato."));
    auto *flags = new QHBoxLayout;
    flags->addWidget(compression_);
    flags->addSpacing(16);
    flags->addWidget(forwardAgent_);
    flags->addStretch(1);
    sshForm->addRow(flags);
    x11_ = new QComboBox(sshGroup);
    x11_->addItem(tr("Disattivato"), int(SshOptions::X11::Off));
    x11_->addItem(tr("Attivo (-X)"), int(SshOptions::X11::Untrusted));
    x11_->addItem(tr("Attivo, attendibile (-Y)"), int(SshOptions::X11::Trusted));
#ifdef _WIN32
    x11_->setToolTip(tr("Mostra qui le finestre dei programmi grafici del server. Serve un X server "
                        "avviato su questo computer (VcXsrv, X410, Xming) su %1. Con OpenSSH per "
                        "Windows usa la modalità attendibile: la -X richiede xauth.")
                         .arg(sshoptions::x11Display()));
#else
    x11_->setToolTip(tr("Mostra qui le finestre dei programmi grafici del server. La modalità "
                        "attendibile dà al server pieno accesso al display: usala solo se -X non "
                        "basta."));
#endif
    sshForm->addRow(tr("X11 forwarding"), x11_);
    keepAlive_ = new QSpinBox(sshGroup);
    keepAlive_->setRange(0, 3600);
    keepAlive_->setValue(30);
    keepAlive_->setSuffix(tr(" s"));
    keepAlive_->setSpecialValueText(tr("disattivato"));
    keepAlive_->setToolTip(tr("Ogni quanti secondi verificare che il server risponda; dopo tre "
                              "verifiche senza risposta la sessione viene chiusa"));
    sshForm->addRow(tr("Keepalive"), keepAlive_);
    extraOptions_ = new QPlainTextEdit(sshGroup);
    extraOptions_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    extraOptions_->setPlaceholderText(tr("una per riga, es.\nHostKeyAlgorithms=+ssh-rsa\n"
                                         "Ciphers=aes256-gcm@openssh.com"));
    extraOptions_->setMaximumHeight(72);
    extraOptions_->setToolTip(tr("Opzioni -o di OpenSSH (vedi man ssh_config). Non sono ammesse "
                                 "quelle che eseguono programmi su questo computer né quelle che "
                                 "SSH Manager imposta da solo."));
    sshForm->addRow(tr("Altre opzioni"), extraOptions_);
    networkPageLayout->addWidget(sshGroup);

    auto *terminalGroup = new QGroupBox(tr("Terminale"), this);
    auto *terminalLayout = new QHBoxLayout(terminalGroup);
    terminalSummary_ = new QLabel(terminalGroup);
    terminalSummary_->setWordWrap(true);
    auto *terminalButton = new QPushButton(tr("Personalizza terminale…"), terminalGroup);
    terminalLayout->addWidget(terminalSummary_, 1);
    terminalLayout->addWidget(terminalButton);
    terminalPageLayout->addWidget(terminalGroup);

    auto *tunnelGroup = new QGroupBox(tr("Tunnel (port forwarding)"), this);
    auto *tunnelLayout = new QVBoxLayout(tunnelGroup);
    tunnels_ = new QTableWidget(0, TunnelColumnCount, tunnelGroup);
    tunnels_->setSelectionBehavior(QAbstractItemView::SelectRows);
    tunnels_->setHorizontalHeaderLabels({tr("Attivo"), tr("Tipo"), tr("Indirizzo locale"),
                                         tr("Porta locale"), tr("Host remoto"),
                                         tr("Porta remota")});
    QHeaderView *tunnelHeader = tunnels_->horizontalHeader();
    tunnelHeader->setSectionResizeMode(TunnelEnabledColumn, QHeaderView::ResizeToContents);
    tunnelHeader->setSectionResizeMode(TunnelTypeColumn, QHeaderView::ResizeToContents);
    tunnelHeader->setSectionResizeMode(TunnelLocalAddressColumn, QHeaderView::Stretch);
    tunnelHeader->setSectionResizeMode(TunnelLocalPortColumn, QHeaderView::ResizeToContents);
    tunnelHeader->setSectionResizeMode(TunnelRemoteHostColumn, QHeaderView::Stretch);
    tunnelHeader->setSectionResizeMode(TunnelRemotePortColumn, QHeaderView::ResizeToContents);
    tunnels_->verticalHeader()->setVisible(false);
    tunnelLayout->addWidget(tunnels_);

    auto *tunnelHint = new QLabel(
        tr("<b>Locale (-L)</b>: apre la porta locale e la inoltra a host:porta remoti, "
           "raggiunti dal server. <b>Remoto (-R)</b>: apre la porta remota sul server "
           "(host remoto = indirizzo di ascolto, vuoto per il default) e la inoltra a "
           "indirizzo:porta locali. <b>Dinamico (-D)</b>: proxy SOCKS sulla porta locale."),
        tunnelGroup);
    tunnelHint->setWordWrap(true);
    tunnelHint->setEnabled(false);
    tunnelLayout->addWidget(tunnelHint);

    auto *tunnelButtons = new QHBoxLayout();
    auto *addButton = new QPushButton(tr("Aggiungi tunnel"), tunnelGroup);
    auto *removeButton = new QPushButton(tr("Rimuovi"), tunnelGroup);
    tunnelButtons->addWidget(addButton);
    tunnelButtons->addWidget(removeButton);
    tunnelButtons->addStretch(1);
    tunnelLayout->addLayout(tunnelButtons);
    autoStartTunnels_ = new QCheckBox(tr("Avvia questi tunnel in background all'apertura dell'app"),
                                      tunnelGroup);
    autoStartTunnels_->setToolTip(tr("Al primo sblocco dell'archivio i tunnel attivi partono senza "
                                     "aprire un terminale, con riconnessione automatica, come con "
                                     "\"Avvia tunnel\""));
    tunnelLayout->addWidget(autoStartTunnels_);
    networkPageLayout->addWidget(tunnelGroup);
    networkPageLayout->addStretch(1);

    auto *notesGroup = new QGroupBox(tr("Note"), this);
    auto *notesLayout = new QVBoxLayout(notesGroup);
    notes_ = new QPlainTextEdit(notesGroup);
    notes_->setMaximumHeight(70);
    notesLayout->addWidget(notes_);

    auto *startupGroup = new QGroupBox(tr("Comando all'avvio"), this);
    auto *startupLayout = new QVBoxLayout(startupGroup);
    startupCommand_ = new QLineEdit(startupGroup);
    startupCommand_->setPlaceholderText(tr("es. cd /var/www && git status"));
    startupCommand_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    startupLayout->addWidget(startupCommand_);
    auto *startupHint = new QLabel(
        tr("Eseguito sul server all'apertura della sessione, poi si apre la shell interattiva. "
           "Puoi usare ${host}, ${user}, ${port} e ${name}."),
        startupGroup);
    startupHint->setWordWrap(true);
    startupHint->setEnabled(false);
    startupLayout->addWidget(startupHint);
    terminalPageLayout->addWidget(startupGroup);

    auto *tmuxGroup = new QGroupBox(tr("Sessione persistente"), this);
    auto *tmuxLayout = new QVBoxLayout(tmuxGroup);
    useTmux_ = new QCheckBox(tr("Usa tmux sul server"), tmuxGroup);
    tmuxLayout->addWidget(useTmux_);
    auto *tmuxHint = new QLabel(
        tr("La sessione continua sul server anche se la connessione cade (VPN, sospensione, "
           "blocco): Riconnetti la riprende com'era. Chiudere la finestra la stacca soltanto; per "
           "chiuderla davvero usa \"Termina la sessione tmux\" dal menu del terminale o esci dalla "
           "shell. Serve tmux sul server, altrimenti si apre una shell normale. Dentro tmux la "
           "cronologia si scorre con Ctrl+B [ e la registrazione su file non riporta l'output."),
        tmuxGroup);
    tmuxHint->setWordWrap(true);
    tmuxHint->setEnabled(false);
    tmuxLayout->addWidget(tmuxHint);
    terminalPageLayout->addWidget(tmuxGroup);

#ifdef SSHMANAGER_QTW_WORKING_URL
    followDirectory_ = new QCheckBox(tr("Il pannello File segue la cartella del terminale"),
                                     startupGroup);
    followDirectory_->setToolTip(
        tr("All'apertura imposta nella shell bash del server un PROMPT_COMMAND che comunica la "
           "cartella corrente a ogni prompt (OSC 7). Non vale dentro tmux. Un .bashrc che "
           "riassegna PROMPT_COMMAND lo annulla; le shell che comunicano già la cartella da sé "
           "non hanno bisogno di questa opzione."));
    startupLayout->addWidget(followDirectory_);
    connect(useTmux_, &QCheckBox::toggled, followDirectory_,
            [this](bool tmux) { followDirectory_->setEnabled(!tmux); });
#endif

    auto *logGroup = new QGroupBox(tr("Registrazione"), this);
    auto *logLayout = new QVBoxLayout(logGroup);
    logSession_ = new QCheckBox(tr("Registra le sessioni su file"), logGroup);
    logSession_->setToolTip(tr("Salva l'output di ogni sessione in un file di testo con data e ora "
                               "per riga, nella cartella dei log"));
    logLayout->addWidget(logSession_);
    terminalPageLayout->addWidget(logGroup);
    terminalPageLayout->addWidget(notesGroup);
    terminalPageLayout->addStretch(1);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
    layout->addWidget(buttons);

    connect(buttons, &QDialogButtonBox::accepted, this, &ConnectionDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(auth_, &QComboBox::currentIndexChanged, this, &ConnectionDialog::updateAuthRows);
    connect(showPassword_, &QCheckBox::toggled, this, [this](bool shown) {
        password_->setEchoMode(shown ? QLineEdit::Normal : QLineEdit::Password);
    });
    connect(browseButton, &QPushButton::clicked, this, [this] {
        const QString file = QFileDialog::getOpenFileName(
            this, tr("Seleziona chiave privata"), QDir::homePath() + QStringLiteral("/.ssh"));
        if (!file.isEmpty())
            keyPath_->setText(file);
    });
    connect(importKeyButton, &QPushButton::clicked, this, [this] {
        const QString file = QFileDialog::getOpenFileName(
            this, tr("Importa chiave privata nel database"),
            QDir::homePath() + QStringLiteral("/.ssh"));
        if (file.isEmpty())
            return;

        QFile keyFile(file);
        if (!keyFile.open(QIODevice::ReadOnly) || keyFile.size() > 512 * 1024) {
            QMessageBox::warning(this, tr("Chiave non valida"),
                                 tr("Impossibile leggere il file della chiave (massimo 512 KB)."));
            return;
        }
        privateKey_ = keyFile.readAll();
        keyName_ = QFileInfo(file).fileName();
        keyPath_->clear();
        updateKeyStatus();
    });
    connect(removeKeyButton_, &QPushButton::clicked, this, [this] {
        crypto::cleanse(privateKey_);
        keyName_.clear();
        updateKeyStatus();
    });
    connect(terminalButton, &QPushButton::clicked, this, [this] {
        TerminalDialog dialog(terminal_, this);
        const QString title = name_->text().trimmed();
        if (!title.isEmpty())
            dialog.setWindowTitle(tr("Terminale — %1").arg(title));
        if (dialog.exec() == QDialog::Accepted) {
            terminal_ = dialog.profile();
            updateTerminalSummary();
        }
    });
    connect(addButton, &QPushButton::clicked, this, [this] {
        TunnelConfig tunnel;
        addTunnelRow(tunnel);
    });
    connect(removeButton, &QPushButton::clicked, this, [this] {
        // Collect every selected cell's row, not just column 0: with a single
        // cell selected, selectedRows() would be empty and nothing happened.
        QSet<int> selectedRows;
        if (const QItemSelectionModel *selection = tunnels_->selectionModel()) {
            for (const QModelIndex &index : selection->selectedIndexes())
                selectedRows.insert(index.row());
        }
        if (selectedRows.isEmpty() && tunnels_->currentRow() >= 0)
            selectedRows.insert(tunnels_->currentRow());

        QList<int> rows(selectedRows.begin(), selectedRows.end());
        std::sort(rows.begin(), rows.end(), std::greater<int>());
        for (int row : rows)
            tunnels_->removeRow(row);
    });

    populateFolders();
    populateJumpHosts(QString());
    updateAuthRows();
    updateKeyStatus();
    updateTerminalSummary();
}

void ConnectionDialog::updateTerminalSummary()
{
    const QString font = terminal_.fontFamily.isEmpty()
                             ? tr("font fisso di sistema")
                             : terminal_.fontFamily;
    terminalSummary_->setText(tr("Schema %1 · %2 · %3 pt · cronologia %4 righe")
                                  .arg(terminal_.colorScheme, font)
                                  .arg(terminal_.fontSize)
                                  .arg(terminal_.historySize));
}

ConnectionDialog::~ConnectionDialog()
{
    crypto::cleanse(privateKey_);
}

void ConnectionDialog::populateFolders()
{
    const QString current = folder_->currentData().toString();
    folder_->clear();
    folder_->addItem(tr("Livello principale"), store_.root.id);

    std::function<void(const Node &, const QString &)> walk = [&](const Node &node,
                                                                 const QString &prefix) {
        for (const Node &child : node.children) {
            if (child.kind != Node::Kind::Folder)
                continue;
            const QString label = prefix.isEmpty() ? child.name : prefix + QStringLiteral(" / ") + child.name;
            folder_->addItem(label, child.id);
            walk(child, label);
        }
    };
    walk(store_.root, QString());

    const int index = folder_->findData(current);
    if (index >= 0)
        folder_->setCurrentIndex(index);
}

void ConnectionDialog::populateJumpHosts(const QString &excludeId, const QString &keepId)
{
    const QString current = keepId.isEmpty() ? jump_->currentData().toString() : keepId;
    jump_->clear();
    jump_->addItem(tr("Nessuno (connessione diretta)"), QString());

    // Only connections marked as jump hosts, plus the one already in use so
    // that editing never drops it, in natural alphabetical order.
    QVector<const Connection *> connections;
    store_.collectConnections(connections);
    QVector<const Connection *> candidates;
    for (const Connection *candidate : connections) {
        if (!excludeId.isEmpty() && candidate->id == excludeId)
            continue;
        if (candidate->jumpHost || (!current.isEmpty() && candidate->id == current))
            candidates.append(candidate);
    }
    QCollator collator;
    collator.setNumericMode(true);
    collator.setCaseSensitivity(Qt::CaseInsensitive);
    std::stable_sort(candidates.begin(), candidates.end(),
                     [&collator](const Connection *a, const Connection *b) {
                         return collator.compare(a->displayName(), b->displayName()) < 0;
                     });
    for (const Connection *candidate : candidates) {
        jump_->addItem(QStringLiteral("%1 (%2)").arg(candidate->displayName(), candidate->target()),
                       candidate->id);
    }

    const int index = jump_->findData(current);
    if (index >= 0)
        jump_->setCurrentIndex(index);
}

void ConnectionDialog::updateAuthRows()
{
    const auto method = static_cast<AuthType>(auth_->currentData().toInt());
    const bool password = method == AuthType::Password;
    const bool key = method == AuthType::KeyFile;

    authForm_->setRowVisible(passwordRow_, password);
    authForm_->setRowVisible(keyRow_, key);
    authForm_->setRowVisible(keyStatusRow_, key);
    authForm_->setRowVisible(passphrase_, key);
    authForm_->setRowVisible(agentRow_, method == AuthType::Agent);

    const bool totp = static_cast<OtpMode>(otp_->currentData().toInt()) == OtpMode::Totp;
    authForm_->setRowVisible(totpSecretRow_, totp);
    authForm_->setRowVisible(totpParamsRow_, totp);
    if (totp) {
        updateTotpPreview();
        totpTimer_->start();
    } else {
        totpTimer_->stop();
    }
}

totp::Settings ConnectionDialog::totpSettings() const
{
    totp::Settings settings;
    settings.secret = totpSecret_->text();
    settings.digits = totpDigits_->value();
    settings.period = totpPeriod_->value();
    settings.algorithm = totpAlgorithm_->currentText();
    return settings;
}

// Pasting the setup URI fills in secret and parameters.
void ConnectionDialog::readOtpAuthUri()
{
    const QString text = totpSecret_->text().trimmed();
    if (!text.startsWith(QLatin1String("otpauth://"), Qt::CaseInsensitive))
        return;
    totp::Settings settings = totpSettings();
    if (!totp::parse(text, &settings)) {
        totpPreview_->setText(tr("URI otpauth:// non valido"));
        return;
    }
    totpSecret_->setText(settings.secret);
    totpDigits_->setValue(settings.digits);
    totpPeriod_->setValue(settings.period);
    totpAlgorithm_->setCurrentText(settings.algorithm);
    updateTotpPreview();
}

// The current code, to compare with the authenticator app before saving.
void ConnectionDialog::updateTotpPreview()
{
    const QString text = totpSecret_->text().trimmed();
    if (text.isEmpty()) {
        totpPreview_->setText(tr("Incolla il segreto mostrato dal server alla configurazione."));
        return;
    }
    if (text.startsWith(QLatin1String("otpauth://"), Qt::CaseInsensitive)) {
        totpPreview_->clear();
        return;
    }
    totp::Settings settings = totpSettings();
    if (!totp::parse(text, &settings)) {
        totpPreview_->setText(tr("Segreto non valido (Base32: lettere A-Z e cifre 2-7)"));
        return;
    }
    const qint64 now = QDateTime::currentSecsSinceEpoch();
    QString code = totp::code(settings, now);
    // "123 456" like the authenticator apps.
    if (code.size() == 6)
        code.insert(3, QLatin1Char(' '));
    else if (code.size() == 8)
        code.insert(4, QLatin1Char(' '));
    totpPreview_->setText(tr("Codice attuale: <b>%1</b> (cambia tra %2 s)")
                              .arg(code)
                              .arg(totp::secondsLeft(settings, now)));
}

void ConnectionDialog::updateKeyStatus()
{
    if (privateKey_.isEmpty()) {
        keyStatus_->setText(tr("Nessuna chiave importata: verrà usato il file indicato sopra."));
        removeKeyButton_->setEnabled(false);
        return;
    }

    keyStatus_->setText(tr("%1 (%2 byte) cifrata nel database")
                            .arg(keyName_.isEmpty() ? tr("chiave privata") : keyName_)
                            .arg(privateKey_.size()));
    removeKeyButton_->setEnabled(true);
}

void ConnectionDialog::addTunnelRow(const TunnelConfig &tunnel)
{
    const int row = tunnels_->rowCount();
    tunnels_->insertRow(row);

    auto *active = new QTableWidgetItem();
    active->setFlags(Qt::ItemIsUserCheckable | Qt::ItemIsEnabled | Qt::ItemIsSelectable);
    active->setCheckState(tunnel.enabled ? Qt::Checked : Qt::Unchecked);
    tunnels_->setItem(row, TunnelEnabledColumn, active);

    auto *type = new QComboBox(tunnels_);
    type->addItem(tr("Locale (-L)"), int(TunnelType::Local));
    type->addItem(tr("Remoto (-R)"), int(TunnelType::Remote));
    type->addItem(tr("Dinamico (-D)"), int(TunnelType::Dynamic));
    type->setCurrentIndex(type->findData(int(tunnel.type)));
    tunnels_->setCellWidget(row, TunnelTypeColumn, type);

    tunnels_->setItem(row, TunnelLocalAddressColumn, new QTableWidgetItem(tunnel.localAddress));
    tunnels_->setItem(row, TunnelLocalPortColumn,
                      new QTableWidgetItem(QString::number(tunnel.localPort)));
    tunnels_->setItem(row, TunnelRemoteHostColumn, new QTableWidgetItem(tunnel.remoteHost));
    tunnels_->setItem(row, TunnelRemotePortColumn,
                      new QTableWidgetItem(QString::number(tunnel.remotePort)));

    // Rows move when others are removed: look the row up from the combo.
    connect(type, &QComboBox::currentIndexChanged, this, [this, type] {
        for (int r = 0; r < tunnels_->rowCount(); ++r) {
            if (tunnels_->cellWidget(r, TunnelTypeColumn) == type) {
                updateTunnelRow(r);
                return;
            }
        }
    });
    updateTunnelRow(row);
}

TunnelType ConnectionDialog::tunnelType(int row) const
{
    if (auto *combo = qobject_cast<QComboBox *>(tunnels_->cellWidget(row, TunnelTypeColumn)))
        return static_cast<TunnelType>(combo->currentData().toInt());
    return TunnelType::Local;
}

void ConnectionDialog::updateTunnelRow(int row)
{
    const TunnelType type = tunnelType(row);
    const bool usesRemote = type != TunnelType::Dynamic;
    for (int column : {int(TunnelRemoteHostColumn), int(TunnelRemotePortColumn)}) {
        QTableWidgetItem *item = tunnels_->item(row, column);
        if (!item)
            continue;
        item->setFlags(usesRemote ? (Qt::ItemIsEnabled | Qt::ItemIsSelectable | Qt::ItemIsEditable)
                                  : Qt::ItemIsSelectable);
    }

    QString localTip;
    QString remoteTip;
    switch (type) {
    case TunnelType::Local:
        localTip = tr("Indirizzo e porta su cui ascoltare su questo computer");
        remoteTip = tr("Destinazione raggiunta dal server");
        break;
    case TunnelType::Remote:
        localTip = tr("Destinazione raggiunta da questo computer");
        remoteTip = tr("Indirizzo e porta su cui ascoltare sul server (indirizzo vuoto = default "
                       "del server)");
        break;
    case TunnelType::Dynamic:
        localTip = tr("Indirizzo e porta del proxy SOCKS su questo computer");
        remoteTip = tr("Non usato dal proxy SOCKS");
        break;
    }
    for (int column : {int(TunnelLocalAddressColumn), int(TunnelLocalPortColumn)}) {
        if (QTableWidgetItem *item = tunnels_->item(row, column))
            item->setToolTip(localTip);
    }
    for (int column : {int(TunnelRemoteHostColumn), int(TunnelRemotePortColumn)}) {
        if (QTableWidgetItem *item = tunnels_->item(row, column))
            item->setToolTip(remoteTip);
    }
}

QVector<TunnelConfig> ConnectionDialog::readTunnels() const
{
    QVector<TunnelConfig> list;
    for (int row = 0; row < tunnels_->rowCount(); ++row) {
        TunnelConfig tunnel;
        tunnel.type = tunnelType(row);
        if (auto *active = tunnels_->item(row, TunnelEnabledColumn))
            tunnel.enabled = active->checkState() == Qt::Checked;
        if (auto *item = tunnels_->item(row, TunnelLocalAddressColumn))
            tunnel.localAddress = item->text().trimmed();
        if (auto *item = tunnels_->item(row, TunnelLocalPortColumn))
            tunnel.localPort = static_cast<quint16>(item->text().toUInt());
        if (auto *item = tunnels_->item(row, TunnelRemoteHostColumn))
            tunnel.remoteHost = item->text().trimmed();
        if (auto *item = tunnels_->item(row, TunnelRemotePortColumn))
            tunnel.remotePort = static_cast<quint16>(item->text().toUInt());
        list.append(tunnel);
    }
    return list;
}

void ConnectionDialog::setConnection(const Connection &connection)
{
    connectionId_ = connection.id;
    name_->setText(connection.name);
    host_->setText(connection.host);
    port_->setValue(connection.port > 0 ? connection.port : 22);
    if (!connection.user.isEmpty())
        user_->setText(connection.user);
    password_->setText(QString::fromUtf8(connection.password));
    keyPath_->setText(connection.keyPath);
    passphrase_->setText(QString::fromUtf8(connection.passphrase));
    privateKey_ = connection.privateKey;
    keyName_ = connection.keyName;
    updateKeyStatus();
    notes_->setPlainText(connection.notes);
    startupCommand_->setText(connection.startupCommand);
    logSession_->setChecked(connection.logSession);
    useTmux_->setChecked(connection.useTmux);
    if (followDirectory_)
        followDirectory_->setChecked(connection.followDirectory);
    favorite_->setChecked(connection.favorite);
    tags_->setText(connection.tags.join(QStringLiteral(", ")));
    terminal_ = connection.terminal;
    updateTerminalSummary();

    const int authIndex = auth_->findData(static_cast<int>(connection.auth));
    if (authIndex >= 0)
        auth_->setCurrentIndex(authIndex);

    totpSecret_->setText(QString::fromUtf8(connection.totpSecret));
    totpDigits_->setValue(connection.totpDigits);
    totpPeriod_->setValue(connection.totpPeriod);
    totpAlgorithm_->setCurrentText(connection.totpAlgorithm);
    const int otpIndex = otp_->findData(static_cast<int>(connection.otp));
    if (otpIndex >= 0)
        otp_->setCurrentIndex(otpIndex);

    tunnels_->setRowCount(0);
    for (const TunnelConfig &tunnel : connection.tunnels)
        addTunnelRow(tunnel);
    autoStartTunnels_->setChecked(connection.autoStartTunnels);
    compression_->setChecked(connection.ssh.compression);
    forwardAgent_->setChecked(connection.ssh.forwardAgent);
    x11_->setCurrentIndex(qMax(0, x11_->findData(int(connection.ssh.x11))));
    keepAlive_->setValue(connection.ssh.keepAliveSeconds);
    extraOptions_->setPlainText(connection.ssh.extra.join(QLatin1Char('\n')));

    jumpHost_->setChecked(connection.jumpHost);
    populateJumpHosts(connection.id, connection.jumpId);
    const int jumpIndex = jump_->findData(connection.jumpId);
    if (jumpIndex >= 0)
        jump_->setCurrentIndex(jumpIndex);

    updateAuthRows();
}

void ConnectionDialog::setFolderId(const QString &folderId)
{
    const int index = folder_->findData(folderId);
    if (index >= 0)
        folder_->setCurrentIndex(index);
}

QString ConnectionDialog::folderId() const
{
    return folder_->currentData().toString();
}

Connection ConnectionDialog::connection() const
{
    Connection connection;
    connection.id = connectionId_;
    connection.name = name_->text().trimmed();
    connection.host = host_->text().trimmed();
    connection.port = static_cast<quint16>(port_->value());
    connection.user = user_->text().trimmed();
    connection.auth = static_cast<AuthType>(auth_->currentData().toInt());
    connection.password = password_->text().toUtf8();
    connection.keyPath = keyPath_->text().trimmed();
    connection.passphrase = passphrase_->text().toUtf8();
    connection.privateKey = privateKey_;
    connection.keyName = keyName_;
    connection.otp = static_cast<OtpMode>(otp_->currentData().toInt());
    // The secret is kept when switching to "ask", so switching back works.
    totp::Settings settings = totpSettings();
    if (totp::parse(settings.secret, &settings)) {
        connection.totpSecret = settings.secret.toUtf8();
        connection.totpDigits = settings.digits;
        connection.totpPeriod = settings.period;
        connection.totpAlgorithm = settings.algorithm;
    }
    connection.jumpId = jump_->currentData().toString();
    connection.notes = notes_->toPlainText();
    connection.startupCommand = startupCommand_->text().trimmed();
    connection.logSession = logSession_->isChecked();
    connection.useTmux = useTmux_->isChecked();
    if (followDirectory_)
        connection.followDirectory = followDirectory_->isChecked();
    connection.favorite = favorite_->isChecked();
    connection.jumpHost = jumpHost_->isChecked();
    for (const QString &tag : tags_->text().split(QLatin1Char(','), Qt::SkipEmptyParts)) {
        const QString trimmed = tag.trimmed();
        if (!trimmed.isEmpty() && !connection.tags.contains(trimmed, Qt::CaseInsensitive))
            connection.tags.append(trimmed);
    }
    connection.tunnels = readTunnels();
    connection.autoStartTunnels = autoStartTunnels_->isChecked();
    connection.ssh.compression = compression_->isChecked();
    connection.ssh.forwardAgent = forwardAgent_->isChecked();
    connection.ssh.x11 = static_cast<SshOptions::X11>(x11_->currentData().toInt());
    connection.ssh.keepAliveSeconds = keepAlive_->value();
    for (const QString &line : extraOptions_->toPlainText().split(QLatin1Char('\n'))) {
        QString normalized;
        if (!line.trimmed().isEmpty() && sshoptions::validate(line, &normalized, nullptr))
            connection.ssh.extra << normalized;
    }
    connection.terminal = terminal_;
    if (connection.name.isEmpty())
        connection.name = connection.host;
    return connection;
}

void ConnectionDialog::accept()
{
    const QString host = host_->text().trimmed();
    const QString user = user_->text().trimmed();

    if (host.isEmpty() || user.isEmpty()) {
        QMessageBox::warning(this, tr("Dati mancanti"),
                             tr("Host e utente sono obbligatori."));
        return;
    }

    static const QRegularExpression unsafe(QStringLiteral("[\\s'\"`$;&|<>()]"));
    if (unsafe.match(host).hasMatch() || unsafe.match(user).hasMatch()) {
        QMessageBox::warning(this, tr("Dati non validi"),
                             tr("Host e utente non possono contenere spazi o caratteri speciali."));
        return;
    }

    const auto method = static_cast<AuthType>(auth_->currentData().toInt());
    if (method == AuthType::KeyFile && keyPath_->text().trimmed().isEmpty()
        && privateKey_.isEmpty()) {
        QMessageBox::warning(this, tr("Chiave mancante"),
                             tr("Seleziona un file di chiave o importala nel database."));
        return;
    }

    for (const QString &line : extraOptions_->toPlainText().split(QLatin1Char('\n'))) {
        QString problem;
        if (!line.trimmed().isEmpty() && !sshoptions::validate(line, nullptr, &problem)) {
            QMessageBox::warning(this, tr("Opzione SSH non valida"), problem);
            return;
        }
    }

    if (static_cast<OtpMode>(otp_->currentData().toInt()) == OtpMode::Totp) {
        readOtpAuthUri();
        totp::Settings settings = totpSettings();
        if (!totp::parse(settings.secret, &settings)) {
            QMessageBox::warning(this, tr("Segreto TOTP non valido"),
                                 tr("Inserisci la chiave Base32 o l'URI otpauth:// mostrati dal "
                                    "server quando hai attivato l'autenticazione a due fattori."));
            return;
        }
    }

    const auto cellText = [this](int row, int column) {
        QTableWidgetItem *item = tunnels_->item(row, column);
        return item ? item->text().trimmed() : QString();
    };
    const auto validPort = [](const QString &text) {
        bool ok = false;
        const uint value = text.toUInt(&ok);
        return ok && value > 0 && value <= 65535;
    };
    for (int row = 0; row < tunnels_->rowCount(); ++row) {
        auto *active = tunnels_->item(row, TunnelEnabledColumn);
        if (active && active->checkState() != Qt::Checked)
            continue;

        const bool localPortOk = validPort(cellText(row, TunnelLocalPortColumn));
        const bool remotePortOk = validPort(cellText(row, TunnelRemotePortColumn));
        QString problem;
        switch (tunnelType(row)) {
        case TunnelType::Local:
            if (!localPortOk || !remotePortOk || cellText(row, TunnelRemoteHostColumn).isEmpty())
                problem = tr("porte e host remoto sono obbligatori");
            break;
        case TunnelType::Remote:
            if (!localPortOk || !remotePortOk)
                problem = tr("porta locale e porta remota sono obbligatorie");
            break;
        case TunnelType::Dynamic:
            if (!localPortOk)
                problem = tr("la porta locale è obbligatoria");
            break;
        }
        if (!problem.isEmpty()) {
            QMessageBox::warning(this, tr("Tunnel non valido"),
                                 tr("Controlla la riga %1 dei tunnel: %2.").arg(row + 1).arg(problem));
            return;
        }
    }

    QDialog::accept();
}
