#pragma once

#include "model.h"

#include <QByteArray>
#include <QDateTime>
#include <QDialog>
#include <QList>
#include <QString>
#include <QStringList>

class QLabel;
class QPushButton;
class QTabWidget;
class QTreeWidget;

// Credential hygiene of the archive: reused, weak, old or unused passwords;
// missing, obsolete, unprotected or shared keys, with their fingerprints.
// Nothing secret is ever shown. Keys are read in-process (the OpenSSH key
// format keeps the public key in clear even when the private part has a
// passphrase), so nothing is asked and no tool is started.
namespace credaudit {

struct KeyInfo {
    enum class Protection { Unknown, None, Passphrase };
    bool readable = false;
    QString error;           // why the key could not be read
    QString type;            // "Ed25519", "RSA", "ECDSA", "DSA"
    int bits = 0;            // 0: unknown
    QString fingerprint;     // "SHA256:..." (as ssh-keygen -l prints it); empty: unknown
    Protection protection = Protection::Unknown;
};

// `privateKey`: the private key file (OpenSSH or PEM); `publicKey`: the
// matching .pub line, if any (gives the fingerprint of PEM keys).
KeyInfo inspectKey(const QByteArray &privateKey, const QByteArray &publicKey = QByteArray());

// "SHA256:..." of an OpenSSH public key line ("ssh-ed25519 AAAA... comment").
QString publicKeyFingerprint(const QByteArray &publicKeyLine);

enum class Severity { Info, Warning, Danger };

struct Finding {
    Severity severity = Severity::Info;
    QString connectionId;   // empty: about several connections
    QString connection;     // "Folder / Name"
    QString problem;
    QString advice;
};

struct KeyEntry {
    QString label;              // file path, or "nell'archivio: <name>"
    bool embedded = false;
    KeyInfo info;
    QStringList connectionIds;
    QStringList connections;    // "Folder / Name"
};

struct Report {
    QList<Finding> findings;    // most severe first
    QList<KeyEntry> keys;
    int connections = 0;
    int passwords = 0;
    int passwordsWithoutDate = 0;
};

struct Options {
    int maxPasswordAgeDays = 365;
    QDateTime now = QDateTime::currentDateTimeUtc();
};

Report audit(const ConnectionStore &store, const Options &options = Options());

} // namespace credaudit

// The report: problems (double click or "Edit connection" opens it) and the
// keys with their fingerprints.
class CredentialAuditDialog : public QDialog {
    Q_OBJECT

public:
    explicit CredentialAuditDialog(const ConnectionStore &store, QWidget *parent = nullptr);

    // Re-runs the audit (after a connection was edited).
    void refresh();

signals:
    void editRequested(const QString &connectionId);

private:
    void requestEdit();

    const ConnectionStore &store_;
    QLabel *summary_ = nullptr;
    QTabWidget *tabs_ = nullptr;
    QTreeWidget *problems_ = nullptr;
    QTreeWidget *keys_ = nullptr;
    QPushButton *edit_ = nullptr;
};
