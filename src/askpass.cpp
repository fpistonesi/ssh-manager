#include "askpass.h"

#include "crypto.h"
#include "totp.h"

#include <QApplication>
#include <QCheckBox>
#include <QCoreApplication>
#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFile>
#include <QFontDatabase>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QLockFile>
#include <QPushButton>
#include <QRegularExpression>
#include <QStyle>
#include <QTimer>
#include <QVBoxLayout>

#include <cstdio>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <tlhelp32.h>
#else
#include <unistd.h>
#endif

namespace askpass {

namespace {

QString tr(const char *text)
{
    return QCoreApplication::translate("Askpass", text);
}

// The ssh process that runs us: each ssh of a jump host chain is a separate
// process, and a tunnel restart is a new one, so attempts are counted per
// parent process.
qint64 parentPid()
{
#ifdef _WIN32
    const DWORD self = GetCurrentProcessId();
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
        return 0;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    qint64 parent = 0;
    if (Process32FirstW(snapshot, &entry)) {
        do {
            if (entry.th32ProcessID == self) {
                parent = entry.th32ParentProcessID;
                break;
            }
        } while (Process32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
    return parent;
#else
    return qint64(getppid());
#endif
}

// Attempt counters shared by the helper runs of one session, keyed by ssh
// process. Holds no secrets; deleted with the session's temporary files.
class AttemptState {
public:
    explicit AttemptState(const QString &askpassFile)
        : path_(askpassFile.isEmpty() ? QString() : askpassFile + QStringLiteral(".state")),
          process_(QString::number(parentPid()))
    {
    }

    // Increments and returns the counter `key` of this ssh process.
    int bump(const QString &key)
    {
        int value = 1;
        update([&](QJsonObject &process) {
            value = process.value(key).toInt() + 1;
            process[key] = value;
        });
        return value;
    }

    bool cancelled()
    {
        bool result = false;
        update([&](QJsonObject &process) {
            result = process.value(QStringLiteral("cancelled")).toBool();
        });
        return result;
    }

    void setCancelled()
    {
        update([](QJsonObject &process) { process[QStringLiteral("cancelled")] = true; });
    }

private:
    template <typename F>
    void update(F change)
    {
        if (path_.isEmpty()) {
            QJsonObject scratch;
            change(scratch);
            return;
        }
        QLockFile lock(path_ + QStringLiteral(".lock"));
        lock.setStaleLockTime(10000);
        lock.tryLock(3000); // best effort: a missed lock only risks a counter

        QJsonObject all;
        QFile in(path_);
        if (in.open(QIODevice::ReadOnly))
            all = QJsonDocument::fromJson(in.readAll()).object();
        in.close();

        // Forget processes older than a day (long-running tunnel services
        // restart many times).
        const qint64 now = QDateTime::currentSecsSinceEpoch();
        for (auto it = all.begin(); it != all.end();) {
            if (now - it.value().toObject().value(QStringLiteral("t")).toInteger() > 86400)
                it = all.erase(it);
            else
                ++it;
        }

        QJsonObject process = all.value(process_).toObject();
        change(process);
        process[QStringLiteral("t")] = now;
        all[process_] = process;

        QFile out(path_);
        if (out.open(QIODevice::WriteOnly | QIODevice::Truncate))
            out.write(QJsonDocument(all).toJson(QJsonDocument::Compact));
    }

    QString path_;
    QString process_;
};

QString normalizedPath(QString text)
{
    return text.replace(QLatin1Char('\\'), QLatin1Char('/'));
}

// `token` appears in `text` as a whole host name, not as part of a longer one
// (10.0.0.1 inside 10.0.0.10, web inside web2.example).
bool containsHost(const QString &text, const QString &token)
{
    if (token.isEmpty())
        return false;
    const auto hostChar = [](QChar c) {
        return c.isLetterOrNumber() || c == QLatin1Char('-') || c == QLatin1Char('_');
    };
    int from = 0;
    while (true) {
        const int at = text.indexOf(token, from, Qt::CaseInsensitive);
        if (at < 0)
            return false;
        const int end = at + token.size();
        const bool startOk = at == 0 || (!hostChar(text.at(at - 1)) && text.at(at - 1) != QLatin1Char('.'));
        bool endOk = end >= text.size() || !hostChar(text.at(end));
        if (endOk && end < text.size() && text.at(end) == QLatin1Char('.') && end + 1 < text.size()
            && hostChar(text.at(end + 1)))
            endOk = false;
        if (startOk && endOk)
            return true;
        from = at + 1;
    }
}

// Picks the host of the chain the prompt is about: the key file for a
// passphrase, then "user@host", then the longest matching host name, then
// the destination (first entry).
QJsonObject chooseEntry(const QJsonArray &entries, const QString &prompt, PromptKind kind)
{
    if (kind == PromptKind::Passphrase) {
        const QString text = normalizedPath(prompt);
        for (const QJsonValue &value : entries) {
            const QString key = normalizedPath(value.toObject().value(QStringLiteral("key")).toString());
            if (!key.isEmpty() && text.contains(key, Qt::CaseInsensitive))
                return value.toObject();
        }
    }

    QJsonObject best;
    int bestScore = 0;
    for (const QJsonValue &value : entries) {
        const QJsonObject entry = value.toObject();
        const QString host = entry.value(QStringLiteral("host")).toString();
        const QString user = entry.value(QStringLiteral("user")).toString();
        int score = 0;
        if (!user.isEmpty() && containsHost(prompt, user + QLatin1Char('@') + host))
            score = 1000 + host.size();
        else if (containsHost(prompt, host))
            score = host.size();
        if (score > bestScore) {
            best = entry;
            bestScore = score;
        }
    }
    if (best.isEmpty() && !entries.isEmpty())
        best = entries.first().toObject();
    return best;
}

QString storedTotp(const QJsonObject &entry)
{
    totp::Settings settings;
    settings.secret = entry.value(QStringLiteral("totpSecret")).toString();
    settings.digits = entry.value(QStringLiteral("totpDigits")).toInt(6);
    settings.period = entry.value(QStringLiteral("totpPeriod")).toInt(30);
    settings.algorithm = entry.value(QStringLiteral("totpAlgorithm")).toString(QStringLiteral("SHA1"));
    return totp::code(settings, QDateTime::currentSecsSinceEpoch());
}

bool askUser(PromptKind kind, const QJsonObject &entry, const QString &prompt, bool retry,
             QString *answer)
{
    QString title;
    QString intro;
    switch (kind) {
    case PromptKind::Passphrase:
        title = tr("Passphrase della chiave");
        intro = retry ? tr("La passphrase non è stata accettata. Inseriscila di nuovo.")
                      : tr("Inserisci la passphrase della chiave privata.");
        break;
    case PromptKind::Password:
        title = tr("Password");
        intro = retry ? tr("Il server ha rifiutato la password. Inseriscila di nuovo.")
                      : tr("Il server chiede la password.");
        break;
    case PromptKind::Otp:
        title = tr("Codice di verifica");
        intro = retry ? tr("Il codice non è stato accettato. Inserisci un nuovo codice.")
                      : tr("Il server chiede un secondo fattore di autenticazione: inserisci il "
                           "codice dell'app di autenticazione o la risposta richiesta.");
        break;
    case PromptKind::Other:
        title = tr("Richiesta del server");
        intro = tr("Il server chiede un'informazione aggiuntiva per completare l'accesso.");
        break;
    }

    const QString name = entry.value(QStringLiteral("name")).toString();
    const QString user = entry.value(QStringLiteral("user")).toString();
    const QString host = entry.value(QStringLiteral("host")).toString();
    QString heading = name.isEmpty() ? QStringLiteral("SSH") : name;
    if (!host.isEmpty())
        heading += QStringLiteral(" (%1@%2)").arg(user, host);

    QDialog dialog;
    dialog.setWindowTitle(title);
    dialog.setWindowFlag(Qt::WindowStaysOnTopHint, true);
    dialog.setMinimumWidth(460);
    auto *layout = new QVBoxLayout(&dialog);

    auto *header = new QHBoxLayout();
    auto *icon = new QLabel(&dialog);
    icon->setPixmap(dialog.style()
                        ->standardIcon(retry ? QStyle::SP_MessageBoxWarning
                                             : QStyle::SP_MessageBoxQuestion)
                        .pixmap(40, 40));
    icon->setAlignment(Qt::AlignTop);
    header->addWidget(icon);
    auto *introLabel = new QLabel(&dialog);
    introLabel->setWordWrap(true);
    introLabel->setTextFormat(Qt::RichText);
    introLabel->setText(QStringLiteral("<b>%1</b><br>%2").arg(heading.toHtmlEscaped(),
                                                             intro.toHtmlEscaped()));
    header->addWidget(introLabel, 1);
    layout->addLayout(header);

    // ssh's own text: Duo and PAM put the instructions there.
    auto *promptLabel = new QLabel(prompt.trimmed(), &dialog);
    promptLabel->setWordWrap(true);
    promptLabel->setTextFormat(Qt::PlainText);
    promptLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
    promptLabel->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    promptLabel->setContentsMargins(8, 6, 8, 6);
    promptLabel->setFrameShape(QFrame::StyledPanel);
    layout->addWidget(promptLabel);

    auto *edit = new QLineEdit(&dialog);
    const bool secret = kind != PromptKind::Otp;
    edit->setEchoMode(secret ? QLineEdit::Password : QLineEdit::Normal);
    auto *editRow = new QHBoxLayout();
    editRow->addWidget(edit, 1);
    if (secret) {
        auto *show = new QCheckBox(tr("Mostra"), &dialog);
        QObject::connect(show, &QCheckBox::toggled, edit, [edit](bool shown) {
            edit->setEchoMode(shown ? QLineEdit::Normal : QLineEdit::Password);
        });
        editRow->addWidget(show);
    }
    layout->addLayout(editRow);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    buttons->button(QDialogButtonBox::Ok)->setDefault(true);
    QObject::connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    layout->addWidget(buttons);

    // Started from a background ssh: make sure the dialog gets the keyboard.
    QTimer::singleShot(0, &dialog, [&dialog, edit] {
        dialog.raise();
        dialog.activateWindow();
        edit->setFocus();
    });

    edit->setFocus();
    if (dialog.exec() != QDialog::Accepted)
        return false;
    *answer = edit->text();
    edit->clear();
    return true;
}

void writeAnswer(const QString &answer)
{
    QByteArray output = answer.toUtf8();
    output.append('\n');
    fwrite(output.constData(), 1, size_t(output.size()), stdout);
    fflush(stdout);
    crypto::cleanse(output);
}

} // namespace

PromptKind classify(const QString &prompt)
{
    static const QRegularExpression pin(QStringLiteral("\\bPIN\\b"));
    static const QRegularExpression newPassword(
        QStringLiteral("new password|retype|re-enter|reenter|confirm (new )?password"),
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression otp(
        QStringLiteral("verification code|one[- ]?time|\\botp\\b|\\btotp\\b|\\boath\\b|token|"
                       "passcode|authenticator|two[- ]factor|\\b2fa\\b|\\bmfa\\b|security code|"
                       "duo|codice"),
        QRegularExpression::CaseInsensitiveOption);

    if (pin.match(prompt).hasMatch() || newPassword.match(prompt).hasMatch())
        return PromptKind::Other;
    if (otp.match(prompt).hasMatch())
        return PromptKind::Otp;
    if (prompt.contains(QLatin1String("passphrase"), Qt::CaseInsensitive))
        return PromptKind::Passphrase;
    if (prompt.contains(QLatin1String("password"), Qt::CaseInsensitive))
        return PromptKind::Password;
    return PromptKind::Other;
}

int run(const QString &prompt, int &argc, char **argv, void (*setupGui)(QApplication &))
{
    // Notifications only ("Confirm user presence for key..."): nothing to answer.
    if (qEnvironmentVariable("SSH_ASKPASS_PROMPT") == QLatin1String("none"))
        return 0;

    const QString path = qEnvironmentVariable("SSHMANAGER_ASKPASS_FILE");
    QJsonArray entries;
    if (!path.isEmpty()) {
        QFile file(path);
        if (file.open(QIODevice::ReadOnly)) {
            QByteArray contents = file.readAll();
            entries = QJsonDocument::fromJson(contents)
                          .object()
                          .value(QStringLiteral("entries"))
                          .toArray();
            crypto::cleanse(contents);
        }
    }

    AttemptState state(path);
    // The user cancelled an earlier prompt of this connection attempt: do not
    // pop up the remaining ones, let ssh fail.
    if (state.cancelled())
        return 1;

    const PromptKind kind = classify(prompt);
    const QJsonObject entry = chooseEntry(entries, prompt, kind);
    const QString host = entry.value(QStringLiteral("host")).toString();

    bool retry = false;
    switch (kind) {
    case PromptKind::Passphrase:
    case PromptKind::Password: {
        const QString field = kind == PromptKind::Passphrase ? QStringLiteral("passphrase")
                                                              : QStringLiteral("password");
        const QString stored = entry.value(field).toString();
        const int attempt = state.bump(field + QLatin1Char(':') + host);
        if (attempt == 1 && !stored.isEmpty()) {
            writeAnswer(stored);
            return 0;
        }
        retry = attempt > 1;
        break;
    }
    case PromptKind::Otp: {
        const int attempt = state.bump(QStringLiteral("otp:") + host);
        if (attempt == 1 && entry.value(QStringLiteral("otp")).toString() == QLatin1String("totp")) {
            const QString code = storedTotp(entry);
            if (!code.isEmpty()) {
                writeAnswer(code);
                return 0;
            }
        }
        retry = attempt > 1;
        break;
    }
    case PromptKind::Other:
        break;
    }

    QApplication app(argc, argv);
    setupGui(app);
    QString answer;
    if (!askUser(kind, entry, prompt, retry, &answer)) {
        state.setCancelled();
        return 1;
    }
    writeAnswer(answer);
    answer.fill(QLatin1Char(' '));
    return 0;
}

} // namespace askpass
