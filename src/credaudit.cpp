#include "credaudit.h"

#include "sshcommand.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDialogButtonBox>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QHash>
#include <QHeaderView>
#include <QLabel>
#include <QPushButton>
#include <QRegularExpression>
#include <QStyle>
#include <QTabWidget>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include <algorithm>
#include <functional>

namespace credaudit {

namespace {

QString tr(const char *text)
{
    return QCoreApplication::translate("credaudit", text);
}

// Big-endian length-prefixed fields of the SSH wire format.
class Reader {
public:
    explicit Reader(const QByteArray &data) : data_(data) {}
    bool ok() const { return ok_; }
    quint32 u32()
    {
        if (pos_ + 4 > data_.size()) {
            ok_ = false;
            return 0;
        }
        const auto *p = reinterpret_cast<const uchar *>(data_.constData() + pos_);
        pos_ += 4;
        return (quint32(p[0]) << 24) | (quint32(p[1]) << 16) | (quint32(p[2]) << 8) | quint32(p[3]);
    }
    QByteArray string()
    {
        const quint32 length = u32();
        if (!ok_ || length > quint32(data_.size() - pos_)) {
            ok_ = false;
            return QByteArray();
        }
        const QByteArray value = data_.mid(pos_, int(length));
        pos_ += int(length);
        return value;
    }

private:
    QByteArray data_;
    int pos_ = 0;
    bool ok_ = true;
};

int mpintBits(const QByteArray &mpint)
{
    int i = 0;
    while (i < mpint.size() && mpint.at(i) == 0)
        ++i;
    if (i == mpint.size())
        return 0;
    int bits = (mpint.size() - i) * 8;
    for (uchar top = uchar(mpint.at(i)); !(top & 0x80); top <<= 1)
        --bits;
    return bits;
}

// Type, size and fingerprint from a public key blob.
void describeBlob(const QByteArray &blob, KeyInfo *info)
{
    Reader reader(blob);
    const QByteArray type = reader.string();
    if (type == "ssh-ed25519") {
        info->type = QStringLiteral("Ed25519");
        info->bits = 256;
    } else if (type == "ssh-rsa") {
        info->type = QStringLiteral("RSA");
        reader.string(); // e
        info->bits = mpintBits(reader.string());
    } else if (type == "ssh-dss") {
        info->type = QStringLiteral("DSA");
        info->bits = mpintBits(reader.string()); // p
    } else if (type.startsWith("ecdsa-sha2-")) {
        info->type = QStringLiteral("ECDSA");
        const QByteArray curve = reader.string();
        info->bits = curve == "nistp256" ? 256 : curve == "nistp384" ? 384 : curve == "nistp521" ? 521 : 0;
    } else if (type.startsWith("sk-")) {
        info->type = type.contains("ed25519") ? QStringLiteral("Ed25519-SK") : QStringLiteral("ECDSA-SK");
        info->bits = 256;
    } else {
        info->type = QString::fromLatin1(type);
    }
    QByteArray digest = QCryptographicHash::hash(blob, QCryptographicHash::Sha256).toBase64();
    while (digest.endsWith('='))
        digest.chop(1);
    info->fingerprint = QStringLiteral("SHA256:") + QString::fromLatin1(digest);
}

QByteArray pemBody(const QByteArray &text, const QByteArray &label)
{
    const QByteArray begin = "-----BEGIN " + label + "-----";
    const QByteArray end = "-----END " + label + "-----";
    const qsizetype from = text.indexOf(begin);
    const qsizetype to = text.indexOf(end);
    if (from < 0 || to < 0 || to <= from)
        return QByteArray();
    QByteArray body = text.mid(from + begin.size(), to - from - begin.size());
    // Skip PEM headers ("Proc-Type: ...", "DEK-Info: ...").
    QByteArray base64;
    for (const QByteArray &line : body.split('\n')) {
        const QByteArray trimmed = line.trimmed();
        if (!trimmed.isEmpty() && !trimmed.contains(':'))
            base64 += trimmed;
    }
    return QByteArray::fromBase64(base64);
}

int noPassphrase(char *, int, int, void *)
{
    return 0; // never ask: an encrypted key just fails to load
}

} // namespace

QString publicKeyFingerprint(const QByteArray &publicKeyLine)
{
    const QList<QByteArray> fields = publicKeyLine.trimmed().split(' ');
    if (fields.size() < 2)
        return QString();
    KeyInfo info;
    describeBlob(QByteArray::fromBase64(fields.at(1)), &info);
    return info.fingerprint;
}

KeyInfo inspectKey(const QByteArray &privateKey, const QByteArray &publicKey)
{
    KeyInfo info;
    if (privateKey.contains("-----BEGIN OPENSSH PRIVATE KEY-----")) {
        const QByteArray data = pemBody(privateKey, "OPENSSH PRIVATE KEY");
        static const QByteArray magic("openssh-key-v1", 15); // with its NUL
        if (!data.startsWith(magic)) {
            info.error = tr("formato OpenSSH non valido");
            return info;
        }
        Reader reader(data.mid(magic.size()));
        const QByteArray cipher = reader.string();
        reader.string(); // kdf name
        reader.string(); // kdf options
        const quint32 keys = reader.u32();
        const QByteArray blob = reader.string();
        if (!reader.ok() || keys < 1 || blob.isEmpty()) {
            info.error = tr("formato OpenSSH non valido");
            return info;
        }
        info.readable = true;
        info.protection = cipher == "none" ? KeyInfo::Protection::None : KeyInfo::Protection::Passphrase;
        describeBlob(blob, &info);
        return info;
    }

    // Older PEM formats: type and protection from the header.
    static const QList<QPair<QByteArray, QString>> pemTypes = {
        {"RSA PRIVATE KEY", QStringLiteral("RSA")},
        {"DSA PRIVATE KEY", QStringLiteral("DSA")},
        {"EC PRIVATE KEY", QStringLiteral("ECDSA")},
        {"ENCRYPTED PRIVATE KEY", QString()},
        {"PRIVATE KEY", QString()},
    };
    for (const auto &pem : pemTypes) {
        if (!privateKey.contains("-----BEGIN " + pem.first + "-----"))
            continue;
        info.readable = true;
        info.type = pem.second;
        const bool encrypted = privateKey.contains("Proc-Type: 4,ENCRYPTED")
                               || pem.first == "ENCRYPTED PRIVATE KEY";
        info.protection = encrypted ? KeyInfo::Protection::Passphrase : KeyInfo::Protection::None;
        if (!encrypted) {
            // Size (and the type of PKCS#8 keys) without asking anything.
            BIO *bio = BIO_new_mem_buf(privateKey.constData(), int(privateKey.size()));
            if (EVP_PKEY *key = PEM_read_bio_PrivateKey(bio, nullptr, noPassphrase, nullptr)) {
                switch (EVP_PKEY_get_base_id(key)) {
                case EVP_PKEY_RSA: info.type = QStringLiteral("RSA"); break;
                case EVP_PKEY_DSA: info.type = QStringLiteral("DSA"); break;
                case EVP_PKEY_EC: info.type = QStringLiteral("ECDSA"); break;
                case EVP_PKEY_ED25519: info.type = QStringLiteral("Ed25519"); break;
                default: break;
                }
                info.bits = EVP_PKEY_get_bits(key);
                EVP_PKEY_free(key);
            }
            BIO_free(bio);
        }
        if (!publicKey.isEmpty()) {
            KeyInfo fromPublic;
            const QList<QByteArray> fields = publicKey.trimmed().split(' ');
            if (fields.size() >= 2) {
                describeBlob(QByteArray::fromBase64(fields.at(1)), &fromPublic);
                info.fingerprint = fromPublic.fingerprint;
                if (info.type.isEmpty())
                    info.type = fromPublic.type;
                if (info.bits == 0)
                    info.bits = fromPublic.bits;
            }
        }
        return info;
    }
    if (privateKey.contains("PuTTY-User-Key-File"))
        info.error = tr("chiave PuTTY (.ppk): OpenSSH non la usa, convertila con PuTTYgen");
    else
        info.error = tr("formato della chiave non riconosciuto");
    return info;
}

namespace {

struct Located {
    const Connection *connection;
    QString label; // "Folder / Name"
};

void collect(const Node &node, const QStringList &path, QList<Located> *out)
{
    for (const Node &child : node.children) {
        if (child.kind == Node::Kind::Folder) {
            QStringList next = path;
            if (!child.name.isEmpty())
                next << child.name;
            collect(child, next, out);
        } else {
            QStringList parts = path;
            parts << child.conn.displayName();
            out->append({&child.conn, parts.join(QStringLiteral(" / "))});
        }
    }
}

int characterClasses(const QString &text)
{
    bool lower = false, upper = false, digit = false, other = false;
    for (const QChar c : text) {
        if (c.isLower()) lower = true;
        else if (c.isUpper()) upper = true;
        else if (c.isDigit()) digit = true;
        else other = true;
    }
    return int(lower) + int(upper) + int(digit) + int(other);
}

} // namespace

Report audit(const ConnectionStore &store, const Options &options)
{
    Report report;
    QList<Located> all;
    collect(store.root, QStringList(), &all);
    report.connections = all.size();

    // --- Passwords ---------------------------------------------------------
    QHash<QByteArray, QList<Located>> byPassword; // by hash, never the text
    for (const Located &item : std::as_const(all)) {
        const Connection &c = *item.connection;
        if (c.password.isEmpty())
            continue;
        ++report.passwords;
        if (c.auth != AuthType::Password) {
            report.findings.append({Severity::Info, c.id, item.label,
                                    tr("Password salvata ma non usata: la connessione accede con una chiave o l'agent"),
                                    tr("Se non serve più, cancellala dalla connessione")});
            continue;
        }
        byPassword[QCryptographicHash::hash(c.password, QCryptographicHash::Sha256)].append(item);

        const QString text = QString::fromUtf8(c.password);
        if (text.size() < 8) {
            report.findings.append({Severity::Danger, c.id, item.label,
                                    tr("Password molto corta (meno di 8 caratteri)"),
                                    tr("Cambiala sul server con una lunga e casuale, o passa a una chiave")});
        } else if (text.size() < 12 || characterClasses(text) < 3) {
            report.findings.append({Severity::Warning, c.id, item.label,
                                    tr("Password debole (meno di 12 caratteri o pochi tipi di carattere)"),
                                    tr("Usa almeno 12 caratteri con maiuscole, minuscole, cifre e simboli, o una chiave")});
        }
        if (!c.passwordChanged.isValid()) {
            ++report.passwordsWithoutDate;
        } else {
            const qint64 days = c.passwordChanged.daysTo(options.now);
            if (days > options.maxPasswordAgeDays) {
                report.findings.append({Severity::Warning, c.id, item.label,
                                        tr("Password non cambiata da %1 giorni").arg(days),
                                        tr("Cambiala sul server e aggiornala qui")});
            }
        }
    }
    for (auto it = byPassword.cbegin(); it != byPassword.cend(); ++it) {
        if (it.value().size() < 2)
            continue;
        QStringList names;
        for (const Located &item : it.value())
            names << item.label;
        for (const Located &item : it.value()) {
            QStringList others = names;
            others.removeOne(item.label);
            report.findings.append({Severity::Warning, item.connection->id, item.label,
                                    tr("Stessa password di: %1").arg(others.join(QStringLiteral(", "))),
                                    tr("Una password scoperta apre tutti questi server: usane una diversa per ciascuno")});
        }
    }

    // --- Keys ----------------------------------------------------------------
    QHash<QString, int> keyIndex; // fingerprint (or path/content hash) -> report.keys
    for (const Located &item : std::as_const(all)) {
        const Connection &c = *item.connection;
        if (c.auth != AuthType::KeyFile)
            continue;
        KeyEntry entry;
        if (!c.privateKey.isEmpty()) {
            entry.embedded = true;
            entry.label = tr("nell'archivio: %1").arg(c.keyName.isEmpty() ? c.displayName() : c.keyName);
            entry.info = inspectKey(c.privateKey);
        } else if (!c.keyPath.isEmpty()) {
            const QString path = expandUserPath(c.keyPath);
            entry.label = QDir::toNativeSeparators(path);
            QFile file(path);
            if (!QFileInfo::exists(path)) {
                report.findings.append({Severity::Danger, c.id, item.label,
                                        tr("Il file della chiave non esiste: %1").arg(entry.label),
                                        tr("Ripristina il file o scegli un'altra chiave nella connessione")});
                continue;
            }
            if (!file.open(QIODevice::ReadOnly)) {
                report.findings.append({Severity::Warning, c.id, item.label,
                                        tr("Il file della chiave non si può leggere: %1").arg(entry.label),
                                        tr("Controlla i permessi del file")});
                continue;
            }
            QByteArray publicKey;
            QFile pub(path + QStringLiteral(".pub"));
            if (pub.open(QIODevice::ReadOnly))
                publicKey = pub.readLine();
            entry.info = inspectKey(file.readAll(), publicKey);
        } else {
            report.findings.append({Severity::Danger, c.id, item.label,
                                    tr("Accesso con chiave ma nessuna chiave indicata"),
                                    tr("Scegli il file della chiave o importala nella connessione")});
            continue;
        }

        const QString identity = !entry.info.fingerprint.isEmpty()
                                     ? entry.info.fingerprint
                                     : entry.embedded ? QString::fromLatin1(QCryptographicHash::hash(c.privateKey, QCryptographicHash::Sha256).toHex())
                                                      : entry.label;
        const bool firstUse = !keyIndex.contains(identity);
        if (firstUse) {
            keyIndex.insert(identity, report.keys.size());
            report.keys.append(entry);
        }
        KeyEntry &key = report.keys[keyIndex.value(identity)];
        key.connectionIds << c.id;
        key.connections << item.label;

        const KeyInfo &info = entry.info;
        if (!info.readable) {
            report.findings.append({Severity::Warning, c.id, item.label,
                                    tr("Chiave non leggibile: %1").arg(info.error),
                                    tr("Controlla il file o rigenera la chiave")});
            continue;
        }
        if (info.type == QLatin1String("DSA")) {
            report.findings.append({Severity::Danger, c.id, item.label,
                                    tr("Chiave DSA: algoritmo obsoleto, rifiutato da OpenSSH recente"),
                                    tr("Genera una chiave Ed25519 (Archivio › OpenSSH › Genera chiave)")});
        } else if (info.type == QLatin1String("RSA") && info.bits > 0 && info.bits < 2048) {
            report.findings.append({Severity::Danger, c.id, item.label,
                                    tr("Chiave RSA a %1 bit: troppo corta").arg(info.bits),
                                    tr("Genera una chiave Ed25519, o RSA di almeno 3072 bit")});
        } else if (info.type == QLatin1String("RSA") && info.bits > 0 && info.bits < 3072) {
            report.findings.append({Severity::Info, c.id, item.label,
                                    tr("Chiave RSA a %1 bit").arg(info.bits),
                                    tr("Ancora accettata, ma per le chiavi nuove preferisci Ed25519")});
        }
        if (info.protection == KeyInfo::Protection::None && !entry.embedded && firstUse) {
            report.findings.append({Severity::Warning, c.id, item.label,
                                    tr("Chiave su disco senza passphrase: chi copia il file può usarla"),
                                    tr("Aggiungi una passphrase (ssh-keygen -p -f <file>) e salvala nella connessione")});
        }
    }
    for (const KeyEntry &key : std::as_const(report.keys)) {
        if (key.connections.size() > 1) {
            report.findings.append({Severity::Info, QString(), key.connections.join(QStringLiteral(", ")),
                                    tr("Stessa chiave in %1 connessioni (%2)").arg(key.connections.size()).arg(key.label),
                                    tr("Normale per server dello stesso gruppo; se la chiave viene compromessa vanno sostituite tutte")});
        }
    }

    std::stable_sort(report.findings.begin(), report.findings.end(),
                     [](const Finding &a, const Finding &b) {
                         if (a.severity != b.severity)
                             return int(a.severity) > int(b.severity);
                         return a.connection.localeAwareCompare(b.connection) < 0;
                     });
    return report;
}

} // namespace credaudit

// ---------------------------------------------------------------------------

CredentialAuditDialog::CredentialAuditDialog(const ConnectionStore &store, QWidget *parent)
    : QDialog(parent), store_(store)
{
    setWindowTitle(tr("Controllo delle credenziali"));
    resize(900, 480);
    auto *layout = new QVBoxLayout(this);

    summary_ = new QLabel(this);
    summary_->setWordWrap(true);
    layout->addWidget(summary_);

    tabs_ = new QTabWidget(this);
    problems_ = new QTreeWidget(tabs_);
    problems_->setHeaderLabels({tr("Gravità"), tr("Connessione"), tr("Problema"), tr("Cosa fare")});
    problems_->setRootIsDecorated(false);
    problems_->setUniformRowHeights(true);
    problems_->setWordWrap(true);
    problems_->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    problems_->header()->resizeSection(1, 200);
    problems_->header()->resizeSection(2, 320);
    keys_ = new QTreeWidget(tabs_);
    keys_->setHeaderLabels({tr("Chiave"), tr("Tipo"), tr("Impronta"), tr("Passphrase"), tr("Usata da")});
    keys_->setRootIsDecorated(false);
    keys_->header()->resizeSection(0, 220);
    keys_->header()->resizeSection(1, 110);
    keys_->header()->resizeSection(2, 330);
    tabs_->addTab(problems_, QString());
    tabs_->addTab(keys_, QString());
    layout->addWidget(tabs_, 1);

    auto *buttons = new QDialogButtonBox(this);
    edit_ = buttons->addButton(tr("Modifica connessione"), QDialogButtonBox::ActionRole);
    auto *again = buttons->addButton(tr("Controlla di nuovo"), QDialogButtonBox::ActionRole);
    buttons->addButton(QDialogButtonBox::Close);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(edit_, &QPushButton::clicked, this, &CredentialAuditDialog::requestEdit);
    connect(again, &QPushButton::clicked, this, &CredentialAuditDialog::refresh);
    connect(problems_, &QTreeWidget::itemDoubleClicked, this, &CredentialAuditDialog::requestEdit);
    connect(problems_, &QTreeWidget::currentItemChanged, this, [this](QTreeWidgetItem *item) {
        edit_->setEnabled(item && !item->data(0, Qt::UserRole).toString().isEmpty());
    });
    layout->addWidget(buttons);

    refresh();
}

void CredentialAuditDialog::refresh()
{
    const credaudit::Report report = credaudit::audit(store_);
    int danger = 0, warning = 0, info = 0;
    problems_->clear();
    for (const credaudit::Finding &finding : report.findings) {
        QString level;
        QIcon icon;
        switch (finding.severity) {
        case credaudit::Severity::Danger:
            ++danger;
            level = tr("Grave");
            icon = style()->standardIcon(QStyle::SP_MessageBoxCritical);
            break;
        case credaudit::Severity::Warning:
            ++warning;
            level = tr("Da sistemare");
            icon = style()->standardIcon(QStyle::SP_MessageBoxWarning);
            break;
        case credaudit::Severity::Info:
            ++info;
            level = tr("Nota");
            icon = style()->standardIcon(QStyle::SP_MessageBoxInformation);
            break;
        }
        auto *item = new QTreeWidgetItem(problems_, {level, finding.connection, finding.problem, finding.advice});
        item->setIcon(0, icon);
        item->setData(0, Qt::UserRole, finding.connectionId);
        for (int column = 1; column < 4; ++column)
            item->setToolTip(column, item->text(column));
    }
    keys_->clear();
    for (const credaudit::KeyEntry &key : report.keys) {
        QString protection;
        switch (key.info.protection) {
        case credaudit::KeyInfo::Protection::Passphrase: protection = tr("sì"); break;
        case credaudit::KeyInfo::Protection::None: protection = tr("no"); break;
        case credaudit::KeyInfo::Protection::Unknown: protection = tr("?"); break;
        }
        const QString type = key.info.readable
                                 ? (key.info.bits > 0 ? QStringLiteral("%1 %2").arg(key.info.type).arg(key.info.bits)
                                                      : key.info.type)
                                 : tr("non leggibile");
        auto *item = new QTreeWidgetItem(
            keys_, {key.label, type,
                    key.info.fingerprint.isEmpty() ? tr("non disponibile") : key.info.fingerprint,
                    protection, key.connections.join(QStringLiteral(", "))});
        item->setToolTip(4, key.connections.join(QLatin1Char('\n')));
        item->setToolTip(2, tr("Come la stampa ssh-keygen -l: confrontala con quella del server"));
    }
    tabs_->setTabText(0, tr("Problemi (%1)").arg(report.findings.size()));
    tabs_->setTabText(1, tr("Chiavi (%1)").arg(report.keys.size()));
    QString summary = report.findings.isEmpty()
                          ? tr("Nessun problema nelle %n connessioni.", nullptr, report.connections)
                          : tr("%1 gravi, %2 da sistemare, %3 note su %4 connessioni.")
                                .arg(danger).arg(warning).arg(info).arg(report.connections);
    if (report.passwordsWithoutDate > 0) {
        summary += QLatin1Char(' ')
                   + tr("L'età di %n password non è nota: viene registrata da ora in poi a ogni modifica.",
                        nullptr, report.passwordsWithoutDate);
    }
    summary += QLatin1Char(' ') + tr("Nessuna password o chiave viene mostrata.");
    summary_->setText(summary);
    edit_->setEnabled(false);
}

void CredentialAuditDialog::requestEdit()
{
    QTreeWidgetItem *item = problems_->currentItem();
    const QString id = item ? item->data(0, Qt::UserRole).toString() : QString();
    if (!id.isEmpty())
        emit editRequested(id);
}
